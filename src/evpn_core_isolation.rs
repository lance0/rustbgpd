//! ADR-0140 core-isolation hold for bound Ethernet Segments.
//!
//! A PE that loses every L2VPN/EVPN session, or every configured uplink,
//! takes the CE-facing members of each bound segment administratively
//! down so the CE removes them from its LAG; at startup it holds them
//! down until EVPN has synced. Opt-in through `[evpn_core_isolation]`.
//!
//! ## Shape
//!
//! - [`HoldPlanner`] is the pure decision core: session and uplink
//!   observations plus `Instant`s in, per-binding hold decisions out
//!   (startup hold, isolation with the decision 4 peer check, recovery
//!   with the settle hold and the backstop). Paused-clock unit tests
//!   drive it directly.
//! - [`Controller`] owns the kernel side: it polls the RIB every
//!   [`POLL_INTERVAL`] for the session counts and the Type 4 rows in one
//!   actor turn (O(Type 4) through the RIB's ES index, so the
//!   last-session-down flush cannot fall between them),
//!   rediscovers bond members on every `RTNLGRP_LINK` event and poll, and
//!   applies the plan with fresh per-link checks, publishing the
//!   write-ahead [`receipt`] before every admin-down.
//! - [`release_core_isolation`] is the out-of-process
//!   `--release-core-isolation` helper: no config, the lock, the safe
//!   rule, and a loud exit status.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn_linux::{AdminLinkState, AdminLinks, DataplaneError};
use rustbgpd_rib::{EvpnEsSnapshot, EvpnSessionsSync, RibUpdate, route::EvpnRibRoute};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::EvpnRoute;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{CoreIsolationBinding, CoreIsolationSnapshot, EvpnCoreIsolationConfig};

pub(crate) mod receipt;

use receipt::{Guard, HostIdentity, LinkIdentity, OpenError, OwnedLink, ReceiptStore};

/// RIB poll cadence for the session signal and the peer latch. The same
/// 1 s cadence as the segment actor's boot-sync poll; uplink carrier is
/// event-driven.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Bound on one RIB query, below the poll interval, so a stalled RIB never
/// delays link events and member discovery by more than this. A query
/// that times out is no reading at all, never a replay of the last one.
const RIB_QUERY_TIMEOUT: Duration = Duration::from_millis(900);

/// Published by the daemon on every committed config advance.
pub(crate) type CoreIsolationConfig = Arc<CoreIsolationSnapshot>;

// ─── planner ─────────────────────────────────────────────────────────

/// Global hold phase (ADR-0140 decision 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Armed at daemon start; holds every bound segment.
    Startup { since: Instant, core_seen_up: bool },
    /// The PE is core-isolated.
    Isolated,
    /// The core is back; waiting for sync plus the settle hold, or the
    /// backstop from `since`.
    Recovering { since: Instant },
    /// No hold.
    Released,
}

/// What one RIB poll and link scan observed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Observation {
    pub sessions: EvpnSessionsSync,
    /// Every effective uplink lacks carrier.
    pub uplinks_down: bool,
    /// Remote ES peers per bound interface, from the Type 4 rows read in
    /// the same RIB turn as `sessions`; latched only while EVPN is synced.
    /// Interfaces without a resolved ESI are absent and keep their latch.
    pub peers: Option<BTreeMap<String, BTreeSet<IpAddr>>>,
}

impl Observation {
    fn sessions_isolated(&self) -> bool {
        self.sessions.established == 0 && self.sessions.stale == 0
    }

    fn isolated(&self) -> bool {
        self.sessions_isolated() || self.uplinks_down
    }
}

/// Per-binding hold decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldDecision {
    /// Members must be held down; carries the metric state.
    Hold(&'static str),
    /// Members must be up; carries the metric state.
    Release(&'static str),
}

/// Pure decision core.
#[derive(Debug)]
pub(crate) struct HoldPlanner {
    hold_after_sync: Duration,
    backstop: Duration,
    phase: Phase,
    /// Bindings held in the current phase.
    held: BTreeSet<String>,
    /// Bindings an isolation did not hold (decision 4).
    suppressed: BTreeSet<String>,
    /// Remote ES peers latched while the core was up (decision 4).
    peers: BTreeMap<String, BTreeSet<IpAddr>>,
    /// Since when EVPN has been continuously synced and not isolated.
    synced_since: Option<Instant>,
    /// Released by the backstop; cleared once sync is observed.
    backstop_unsynced: bool,
    /// Since when the RIB has given no session reading.
    unanswered_since: Option<Instant>,
}

impl HoldPlanner {
    /// A planner armed with the startup hold at `start`.
    pub(crate) fn startup(settings: &EvpnCoreIsolationConfig, start: Instant) -> Self {
        let mut planner = Self::released(settings);
        planner.phase = Phase::Startup {
            since: start,
            core_seen_up: false,
        };
        planner
    }

    /// A planner with no hold, for a feature enabled after startup.
    pub(crate) fn released(settings: &EvpnCoreIsolationConfig) -> Self {
        Self {
            hold_after_sync: Duration::from_secs(settings.hold_after_sync_seconds),
            backstop: Duration::from_secs(settings.backstop_seconds),
            phase: Phase::Released,
            held: BTreeSet::new(),
            suppressed: BTreeSet::new(),
            peers: BTreeMap::new(),
            synced_since: None,
            backstop_unsynced: false,
            unanswered_since: None,
        }
    }

    /// A binding's segment identity changed: drop its peer latch and its
    /// hold. Its members are then released through the guarded path, and
    /// it is held again only after a Type 4 is seen for the new identity
    /// (or by a startup hold, which covers every binding).
    pub(crate) fn forget(&mut self, binding: &str) {
        self.peers.remove(binding);
        self.held.remove(binding);
        if matches!(self.phase, Phase::Isolated) {
            self.suppressed.insert(binding.to_string());
        }
    }

    /// Apply new timers; the phase and its clocks are kept.
    pub(crate) fn retime(&mut self, settings: &EvpnCoreIsolationConfig) {
        self.hold_after_sync = Duration::from_secs(settings.hold_after_sync_seconds);
        self.backstop = Duration::from_secs(settings.backstop_seconds);
    }

    /// Fold one observation for the current binding set at `now`.
    /// Returns a log line for each phase transition.
    pub(crate) fn observe(
        &mut self,
        bindings: &BTreeSet<String>,
        observation: &Observation,
        now: Instant,
    ) -> Vec<(&'static str, String)> {
        let mut events = Vec::new();
        self.unanswered_since = None;
        self.held.retain(|b| bindings.contains(b));
        self.suppressed.retain(|b| bindings.contains(b));
        self.peers.retain(|b, _| bindings.contains(b));
        let isolated = observation.isolated();
        // A peer counts only if seen while the core was up by both signals
        // and EVPN was synced (ADR-0140 decision 4 and its amendment).
        if observation.sessions.synced
            && !isolated
            && let Some(peers) = &observation.peers
        {
            for (binding, set) in peers {
                if bindings.contains(binding) {
                    self.peers.insert(binding.clone(), set.clone());
                }
            }
        }
        if isolated || !observation.sessions.synced {
            self.synced_since = None;
        } else {
            self.synced_since.get_or_insert(now);
        }
        let settled = self
            .synced_since
            .is_some_and(|since| now.saturating_duration_since(since) >= self.hold_after_sync);

        match self.phase {
            Phase::Startup {
                since,
                core_seen_up,
            } => {
                // The startup hold covers every bound segment, including
                // one added while it is armed.
                self.held.clone_from(bindings);
                if isolated && core_seen_up {
                    events.push(self.enter_isolation(bindings));
                } else if settled {
                    events.push(self.release("released", "startup hold released after EVPN sync"));
                } else if now.saturating_duration_since(since) >= self.backstop {
                    events.push(self.release_backstop("startup"));
                } else if !isolated
                    && observation.sessions.synced
                    && bindings.iter().all(|b| self.peers.contains_key(b))
                {
                    // The core counts as seen only once EVPN has synced and
                    // every binding has latched (an empty latch counts). A
                    // binding that could not latch, such as an `auto-lacp`
                    // bond left unresolved by this very hold, has no peer
                    // record yet, so a core lost before then leaves the
                    // startup hold in place.
                    self.phase = Phase::Startup {
                        since,
                        core_seen_up: true,
                    };
                }
            }
            Phase::Isolated => {
                if !isolated {
                    self.suppressed.clear();
                    self.phase = Phase::Recovering { since: now };
                    events.push((
                        "recovering",
                        "core reachable again; holding until EVPN syncs and settles".to_string(),
                    ));
                }
            }
            Phase::Recovering { since } => {
                if isolated {
                    events.push(self.enter_isolation(bindings));
                } else if settled {
                    events
                        .push(self.release("released", "isolation hold released after EVPN sync"));
                } else if now.saturating_duration_since(since) >= self.backstop {
                    events.push(self.release_backstop("isolation"));
                }
            }
            Phase::Released => {
                if isolated {
                    events.push(self.enter_isolation(bindings));
                } else if self.backstop_unsynced && observation.sessions.synced {
                    self.backstop_unsynced = false;
                    events.push((
                        "released",
                        "EVPN synced after a backstop release".to_string(),
                    ));
                }
            }
        }
        events
    }

    /// No session reading (none yet, or the RIB did not answer this poll):
    /// no transition is taken on stale data, and only a backstop can move a
    /// hold. The startup and recovery holds keep their own backstop clocks;
    /// an isolation hold is released once the RIB has given no reading for
    /// `backstop_seconds`. A stalled RIB therefore never pins links down.
    pub(crate) fn expire(
        &mut self,
        bindings: &BTreeSet<String>,
        now: Instant,
    ) -> Vec<(&'static str, String)> {
        self.held.retain(|b| bindings.contains(b));
        let unanswered = *self.unanswered_since.get_or_insert(now);
        match self.phase {
            Phase::Isolated if now.saturating_duration_since(unanswered) >= self.backstop => {
                return vec![self.release_backstop("isolation")];
            }
            Phase::Startup { since, .. } => {
                self.held.clone_from(bindings);
                if now.saturating_duration_since(since) >= self.backstop {
                    return vec![self.release_backstop("startup")];
                }
            }
            Phase::Recovering { since }
                if now.saturating_duration_since(since) >= self.backstop =>
            {
                return vec![self.release_backstop("isolation")];
            }
            _ => {}
        }
        Vec::new()
    }

    fn enter_isolation(&mut self, bindings: &BTreeSet<String>) -> (&'static str, String) {
        self.phase = Phase::Isolated;
        self.backstop_unsynced = false;
        self.synced_since = None;
        self.held = bindings
            .iter()
            .filter(|b| self.peers.get(*b).is_some_and(|p| !p.is_empty()))
            .cloned()
            .collect();
        self.suppressed = bindings.difference(&self.held).cloned().collect();
        (
            "isolated",
            format!(
                "PE is core-isolated; holding {} bound segment(s), {} without a remote ES peer \
                 left up",
                self.held.len(),
                self.suppressed.len()
            ),
        )
    }

    fn release(&mut self, code: &'static str, message: &str) -> (&'static str, String) {
        self.phase = Phase::Released;
        self.held.clear();
        self.suppressed.clear();
        (code, message.to_string())
    }

    fn release_backstop(&mut self, which: &str) -> (&'static str, String) {
        let event = self.release(
            "backstop_unsynced",
            &format!(
                "{which} hold released by the {}s backstop before EVPN synced; the CE may \
                 send traffic this PE has no routes for",
                self.backstop.as_secs()
            ),
        );
        self.backstop_unsynced = true;
        event
    }

    /// The decision for `binding`.
    pub(crate) fn decision(&self, binding: &str) -> HoldDecision {
        if matches!(self.phase, Phase::Startup { .. }) {
            return HoldDecision::Hold("startup_hold");
        }
        if self.held.contains(binding) {
            return HoldDecision::Hold(match self.phase {
                Phase::Startup { .. } => "startup_hold",
                Phase::Isolated => "isolated",
                Phase::Recovering { .. } | Phase::Released => "recovering",
            });
        }
        if self.suppressed.contains(binding) {
            return HoldDecision::Release("suppressed_no_peer");
        }
        if self.backstop_unsynced {
            return HoldDecision::Release("backstop_released");
        }
        HoldDecision::Release("released")
    }
}

// ─── controller ──────────────────────────────────────────────────────

/// Kernel and daemon dependencies.
pub(crate) struct CoreIsolationDeps {
    pub rib_tx: mpsc::Sender<RibUpdate>,
    pub metrics: BgpMetrics,
    /// The pinned runtime-state directory; `None` disables every action.
    pub directory: Option<std::fs::File>,
    /// Daemon start, where the startup hold's backstop clock begins.
    pub start: Instant,
}

/// Handle to the controller task.
pub(crate) struct CoreIsolationHandle {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<Controller>,
}

impl CoreIsolationHandle {
    /// Stop deciding. Held links stay down until [`Self::release`].
    pub(crate) fn freeze(&self) {
        self.stop.cancel();
    }

    /// Clean-shutdown release (ADR-0140 decision 6): wait for the frozen
    /// task, raise every held link through the fresh checks, and remove
    /// the receipt unless ambiguous entries remain.
    pub(crate) async fn release(self) {
        self.stop.cancel();
        match self.task.await {
            Ok(mut controller) => controller.release_all().await,
            Err(error) => error!(%error, "core-isolation controller task failed before release"),
        }
    }
}

/// Spawn the controller.
pub(crate) fn spawn(
    config_rx: watch::Receiver<CoreIsolationConfig>,
    deps: CoreIsolationDeps,
) -> CoreIsolationHandle {
    let stop = CancellationToken::new();
    let controller = Controller::new(deps);
    let task = tokio::spawn(controller.run(config_rx, stop.clone()));
    CoreIsolationHandle { stop, task }
}

/// Owned kernel-side state for one binding.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent per-binding report flags, each mapped to one metric state"
)]
struct BindingRuntime {
    /// Members seen raised by another writer during this hold.
    overridden: BTreeSet<(u32, String)>,
    /// Owned members seen outside the bound bond during this hold. One
    /// that is enslaved again comes back admin-up from the kernel, not
    /// from another writer, so it is taken down again.
    left_bond: BTreeSet<(u32, String)>,
    /// Take-down writes whose result was never confirmed. The member is
    /// taken down again on the next poll that sees it up.
    unconfirmed: BTreeSet<(u32, String)>,
    action_failed: bool,
    ambiguous: bool,
    ambiguous_logged: bool,
    uplink_overlap: bool,
    reported: Option<&'static str>,
}

pub(crate) struct Controller {
    deps: CoreIsolationDeps,
    snapshot: CoreIsolationConfig,
    planner: Option<HoldPlanner>,
    /// Whether the startup hold may still arm (only for the first
    /// enabled snapshot at daemon start).
    startup: bool,
    store: Option<ReceiptStore>,
    host: Option<HostIdentity>,
    links: Option<AdminLinks>,
    link_events: Option<watch::Receiver<u64>>,
    receipt: Vec<OwnedLink>,
    /// The receipt was read, or never existed, and may be rewritten.
    receipt_loaded: bool,
    reconciled: bool,
    runtime: BTreeMap<String, BindingRuntime>,
    last_sessions: Option<EvpnSessionsSync>,
    store_error: Option<String>,
    /// Last resolved ESI per bound interface, kept across an `auto-lacp`
    /// bond going unresolved, so a CE replaced behind it is still seen as a
    /// new segment identity.
    resolved: BTreeMap<String, rustbgpd_wire::EthernetSegmentIdentifier>,
}

impl Controller {
    fn new(deps: CoreIsolationDeps) -> Self {
        Self {
            deps,
            snapshot: Arc::default(),
            planner: None,
            startup: true,
            store: None,
            host: None,
            links: None,
            link_events: None,
            receipt: Vec::new(),
            receipt_loaded: false,
            reconciled: false,
            runtime: BTreeMap::new(),
            last_sessions: None,
            store_error: None,
            resolved: BTreeMap::new(),
        }
    }

    fn enabled(&self) -> Option<&EvpnCoreIsolationConfig> {
        self.snapshot.settings.as_ref().filter(|s| s.enabled)
    }

    async fn run(
        mut self,
        mut config_rx: watch::Receiver<CoreIsolationConfig>,
        stop: CancellationToken,
    ) -> Self {
        let mut tick = tokio::time::interval(POLL_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.apply_config(config_rx.borrow_and_update().clone());
        loop {
            let poll = tokio::select! {
                biased;
                () = stop.cancelled() => return self,
                changed = config_rx.changed() => {
                    if changed.is_err() {
                        stop.cancelled().await;
                        return self;
                    }
                    self.apply_config(config_rx.borrow_and_update().clone());
                    false
                }
                _ = tick.tick() => true,
                changed = async {
                    match self.link_events.as_mut() {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if changed.is_err() {
                        warn!("core-isolation link subscription closed; reopening the link connection");
                        self.link_events = None;
                        self.links = None;
                    }
                    false
                }
            };
            self.step(poll).await;
        }
    }

    fn apply_config(&mut self, snapshot: CoreIsolationConfig) {
        let previous = std::mem::replace(&mut self.snapshot, snapshot);
        self.resolved
            .retain(|interface, _| self.snapshot.bindings.contains_key(interface));
        for (interface, old) in &previous.bindings {
            let Some(new) = self.snapshot.bindings.get(interface) else {
                if let Some(planner) = self.planner.as_mut() {
                    planner.peers.remove(interface);
                    planner.held.remove(interface);
                    planner.suppressed.remove(interface);
                }
                continue;
            };
            let mut changed = identity_changed(old, new);
            if changed {
                self.resolved.remove(interface);
            }
            if let Some(esi) = new.esi
                && self
                    .resolved
                    .insert(interface.clone(), esi)
                    .is_some_and(|last| last != esi)
            {
                changed = true;
            }
            if changed {
                info!(
                    reason = "binding_changed",
                    interface = %interface,
                    "core-isolation binding changed segment identity; its peer latch and hold \
                     are dropped until a Type 4 is seen for the new identity"
                );
                if let Some(planner) = self.planner.as_mut() {
                    planner.forget(interface);
                }
                if let Some(runtime) = self.runtime.get_mut(interface) {
                    runtime.overridden.clear();
                    runtime.left_bond.clear();
                    runtime.unconfirmed.clear();
                }
            }
        }
        for (interface, binding) in &self.snapshot.bindings {
            if let Some(esi) = binding.esi {
                self.resolved.entry(interface.clone()).or_insert(esi);
            }
        }
        if self.enabled().is_none() {
            self.deps.metrics.clear_evpn_core_isolated();
        }
        match (self.enabled().cloned(), self.planner.as_mut()) {
            (Some(settings), Some(planner)) => planner.retime(&settings),
            (Some(settings), None) => {
                self.planner = Some(if self.startup {
                    HoldPlanner::startup(&settings, self.deps.start)
                } else {
                    HoldPlanner::released(&settings)
                });
            }
            (None, _) => self.planner = None,
        }
        self.startup = false;
        for gone in self
            .runtime
            .keys()
            .filter(|b| !self.snapshot.bindings.contains_key(*b))
            .cloned()
            .collect::<Vec<_>>()
        {
            self.runtime.remove(&gone);
            self.deps.metrics.remove_evpn_es_core_isolation_state(&gone);
        }
    }

    /// Open the store, host identity and netlink handles once there is
    /// anything to own: the feature is enabled or a receipt exists.
    fn ensure_kernel(&mut self) -> bool {
        if self.store.is_some() && self.links.is_some() && self.host.is_some() {
            return true;
        }
        let wanted = self.enabled().is_some()
            || self
                .deps
                .directory
                .as_ref()
                .is_some_and(ReceiptStore::receipt_exists);
        if !wanted {
            // Nothing to own, so nothing can be failing.
            self.store_error = None;
            return false;
        }
        let result = (|| -> Result<(), String> {
            if self.store.is_none() {
                let directory = self
                    .deps
                    .directory
                    .as_ref()
                    .ok_or("the runtime-state directory is unavailable")?
                    .try_clone()
                    .map_err(|e| e.to_string())?;
                self.store = Some(ReceiptStore::lock(directory).map_err(|e| match e {
                    OpenError::Locked => format!("{e}; retrying"),
                    OpenError::Other(message) => message,
                })?);
            }
            if self.host.is_none() {
                self.host = Some(HostIdentity::current()?);
            }
            if self.links.is_none() {
                let (links, events) = AdminLinks::open_with_events().map_err(|e| e.to_string())?;
                self.links = Some(links);
                self.link_events = Some(events);
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.store_error = None;
                true
            }
            Err(message) => {
                if self.store_error.as_deref() != Some(message.as_str()) {
                    error!(
                        reason = "action_failed",
                        error = %message,
                        "core-isolation hold cannot own link admin state"
                    );
                }
                self.store_error = Some(message);
                false
            }
        }
    }

    async fn step(&mut self, poll: bool) {
        if !self.ensure_kernel() {
            self.publish_states();
            return;
        }
        if !self.load_receipt() {
            self.publish_states();
            return;
        }
        let peers = if poll && self.enabled().is_some() {
            self.poll_rib().await
        } else {
            None
        };
        let Some(links) = self.dump().await else {
            self.publish_states();
            return;
        };
        if !self.reconciled {
            if let Err(error) = self.reconcile_at_start(&links).await {
                warn!(%error, "core-isolation receipt check failed; retrying on the next poll");
                self.publish_states();
                return;
            }
            self.reconciled = true;
        }
        self.plan(&links, peers);
        self.act(&links).await;
        self.publish_states();
    }

    /// Read the receipt once. A read error is reported and retried on the
    /// next pass; a later successful read clears it, so a repaired receipt
    /// does not leave every binding at `action_failed`.
    fn load_receipt(&mut self) -> bool {
        if self.receipt_loaded {
            return true;
        }
        match self.store.as_ref().map(ReceiptStore::read) {
            Some(Ok(entries)) => {
                self.receipt = entries.unwrap_or_default();
                self.receipt_loaded = true;
                self.store_error = None;
                true
            }
            Some(Err(message)) => {
                if self.store_error.as_deref() != Some(message.as_str()) {
                    error!(
                        reason = "action_failed",
                        error = %message,
                        "core-isolation receipt unreadable; no link is touched — repair or move the receipt aside after raising any held links"
                    );
                }
                self.store_error = Some(message);
                false
            }
            None => false,
        }
    }

    async fn dump(&mut self) -> Option<Vec<AdminLinkState>> {
        match self.links.as_ref()?.dump().await {
            Ok(links) => Some(links),
            Err(error) => {
                warn!(%error, "core-isolation link scan failed; retrying on the next poll");
                None
            }
        }
    }

    /// One RIB turn answers both the sessions and the Type 4 rows, so the
    /// last-session-down flush can never land between them. The peer set
    /// is used only while EVPN is synced: a reconnecting session that has
    /// not sent End-of-RIB cannot present a partial Type 4 set.
    async fn poll_rib(&mut self) -> Option<BTreeMap<String, BTreeSet<IpAddr>>> {
        let Some(snapshot) = query_es_snapshot(&self.deps.rib_tx).await else {
            // A missed reading breaks continuous sync, even if the link scan fails.
            if let Some(planner) = self.planner.as_mut() {
                planner.synced_since = None;
            }
            if self.last_sessions.take().is_some() {
                warn!(
                    "core-isolation RIB read timed out; holding the current decision until the \
                     RIB answers or a backstop releases"
                );
            }
            return None;
        };
        self.last_sessions = Some(snapshot.sessions);
        snapshot
            .sessions
            .synced
            .then(|| peers_by_binding(&self.snapshot.bindings, &snapshot.es_routes))
    }

    /// Run the planner with the latest sessions and the uplink signal
    /// computed from `links`.
    fn plan(
        &mut self,
        links: &[AdminLinkState],
        peers: Option<BTreeMap<String, BTreeSet<IpAddr>>>,
    ) {
        let Some(settings) = self.enabled().cloned() else {
            return;
        };
        let (uplinks_down, overlaps) =
            uplink_signal(&settings.uplinks, &self.snapshot, links, &self.receipt);
        for binding in self.snapshot.bindings.keys() {
            let overlapping: Vec<&String> = overlaps
                .iter()
                .filter(|(_, b)| b == binding)
                .map(|(uplink, _)| uplink)
                .collect();
            let runtime = self.runtime.entry(binding.clone()).or_default();
            if !overlapping.is_empty() && !runtime.uplink_overlap {
                error!(
                    reason = "uplink_overlap",
                    interface = %binding,
                    uplinks = ?overlapping,
                    "core-isolation uplink is, is enslaved under, or is stacked on a bound \
                     interface; it is excluded from the uplink signal"
                );
            }
            runtime.uplink_overlap = !overlapping.is_empty();
        }
        let bindings: BTreeSet<String> = self.snapshot.bindings.keys().cloned().collect();
        let now = Instant::now();
        let Some(planner) = self.planner.as_mut() else {
            return;
        };
        let mut sessions_isolated = false;
        let events = match self.last_sessions {
            None => planner.expire(&bindings, now),
            Some(sessions) => {
                let observation = Observation {
                    sessions,
                    uplinks_down,
                    peers,
                };
                sessions_isolated = observation.sessions_isolated();
                self.deps
                    .metrics
                    .set_evpn_core_isolated(sessions_isolated, uplinks_down);
                planner.observe(&bindings, &observation, now)
            }
        };
        for (code, message) in events {
            match code {
                "isolated" | "backstop_unsynced" => {
                    warn!(reason = code, sessions_isolated, uplinks_down, "{message}");
                }
                _ => info!(reason = code, "{message}"),
            }
        }
    }

    /// Bindings that must be held right now.
    fn held_bindings(&self) -> BTreeSet<String> {
        let Some(planner) = self.planner.as_ref() else {
            return BTreeSet::new();
        };
        self.snapshot
            .bindings
            .keys()
            .filter(|b| matches!(planner.decision(b), HoldDecision::Hold(_)))
            .cloned()
            .collect()
    }

    /// Receipt entries that still belong to a configured, enabled binding.
    fn entry_is_current(&self, entry: &OwnedLink) -> bool {
        self.enabled().is_some()
            && self
                .snapshot
                .bindings
                .get(&entry.binding)
                .is_some_and(|b| b.esi_text == entry.esi)
    }

    /// Startup reconcile (decision 6, "Next start"): drop entries from
    /// another boot and entries whose link is admin-up (a crash between
    /// publication and the write); raise entries whose binding is gone or
    /// whose feature is off. Matching admin-down entries are adopted into
    /// the startup hold by the first hold pass.
    ///
    /// # Errors
    /// The kernel did not answer for one link; the receipt is unchanged.
    async fn reconcile_at_start(&mut self, links: &[AdminLinkState]) -> Result<(), String> {
        let Some(host) = self.host.clone() else {
            return Ok(());
        };
        let mut kept = Vec::new();
        for entry in &self.receipt {
            match classify_entry(entry, &host, links) {
                Guard::ForeignBoot => {
                    info!(
                        interface = %entry.link.name,
                        "core-isolation receipt entry from an earlier boot discarded"
                    );
                }
                Guard::Matched { admin_up: true, .. } => {}
                Guard::Ambiguous(_)
                    if entry.netns == host.netns
                        && receipt::ambiguous_entry_is_stale(entry, links)
                        && receipt::link_is_gone_or_up(
                            entry,
                            self.links.as_ref().ok_or("netlink unavailable")?,
                        )
                        .await? =>
                {
                    info!(
                        interface = %entry.link.name,
                        "core-isolation ambiguous entry dropped: its link is gone or was raised"
                    );
                }
                _ => kept.push(entry.clone()),
            }
        }
        if self.receipt.len() != kept.len() {
            self.receipt = kept;
            self.persist();
        }
        if !self.receipt.is_empty() {
            info!(
                entries = self.receipt.len(),
                "core-isolation receipt found at startup; reconciling owned links"
            );
        }
        Ok(())
    }

    async fn act(&mut self, links: &[AdminLinkState]) {
        let held = self.held_bindings();
        let enabled = self.enabled().is_some();
        let bindings: Vec<(String, CoreIsolationBinding)> = self
            .snapshot
            .bindings
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // Every pass re-derives failures, enabled or not: a release that
        // fails after a disable must stay visible.
        for runtime in self.runtime.values_mut() {
            runtime.action_failed = false;
        }
        let mut pass_stopped = false;
        if enabled {
            for (interface, binding) in &bindings {
                if held.contains(interface) {
                    if !self.hold_pass(interface, binding, links).await {
                        pass_stopped = true;
                        break;
                    }
                } else {
                    let runtime = self.runtime.entry(interface.clone()).or_default();
                    runtime.overridden.clear();
                    runtime.left_bond.clear();
                    runtime.unconfirmed.clear();
                }
            }
        }
        // Release every entry that is not held: bindings out of hold, and
        // entries whose binding left the config or whose feature is off.
        let release: Vec<OwnedLink> = self
            .receipt
            .iter()
            .filter(|e| !self.entry_is_current(e) || !held.contains(&e.binding))
            .cloned()
            .collect();
        if !pass_stopped {
            for entry in release {
                if !self.release_entry(&entry, links).await {
                    break;
                }
            }
        }
        // Ambiguity is a property of the receipt against current links.
        let Some(host) = self.host.clone() else {
            return;
        };
        let mut ambiguous: BTreeMap<String, Vec<(String, u32, String)>> = BTreeMap::new();
        for entry in &self.receipt {
            if let Guard::Ambiguous(reason) = classify_entry(entry, &host, links) {
                ambiguous.entry(entry.binding.clone()).or_default().push((
                    entry.link.name.clone(),
                    entry.link.ifindex,
                    reason,
                ));
            }
        }
        for (binding, runtime) in &mut self.runtime {
            runtime.ambiguous = false;
            if !ambiguous.contains_key(binding) {
                runtime.ambiguous_logged = false;
            }
        }
        for (binding, entries) in ambiguous {
            let runtime = self.runtime.entry(binding.clone()).or_default();
            runtime.ambiguous = true;
            if !runtime.ambiguous_logged {
                for (member, ifindex, reason) in entries {
                    error!(
                        reason = "ownership_ambiguous",
                        interface = %binding,
                        member = %member,
                        ifindex,
                        detail = %reason,
                        "core-isolation receipt entry no longer matches its link; it is left \
                         down. Raise (or delete) the link by hand; the stop hook or the next \
                         start then drops the entry"
                    );
                }
                runtime.ambiguous_logged = true;
            }
        }
    }

    /// Level-triggered member discovery for one held binding.
    async fn hold_pass(
        &mut self,
        interface: &str,
        binding: &CoreIsolationBinding,
        links: &[AdminLinkState],
    ) -> bool {
        let Some(host) = self.host.clone() else {
            return true;
        };
        if let Some(bound) = links.iter().find(|l| l.name == interface && l.is_bond) {
            let runtime = self.runtime.entry(interface.to_string()).or_default();
            for entry in self.receipt.iter().filter(|e| e.binding == interface) {
                if let Some(link) = links
                    .iter()
                    .find(|l| l.ifindex == entry.link.ifindex && l.name == entry.link.name)
                    && link.master != Some(bound.ifindex)
                {
                    runtime.left_bond.insert((link.ifindex, link.name.clone()));
                }
            }
        }
        let bound = links
            .iter()
            .find(|link| link.name == interface && link.is_bond);
        if let Some(runtime) = self.runtime.get_mut(interface) {
            for entry in self.receipt.iter().filter(|e| e.binding == interface) {
                let Some(link) = links.iter().find(|link| {
                    link.ifindex == entry.link.ifindex && link.name == entry.link.name
                }) else {
                    continue;
                };
                let back_in_bond = match bound {
                    Some(bound) => link.master == Some(bound.ifindex),
                    None => true,
                };
                if !link.admin_up && back_in_bond {
                    let key = (entry.link.ifindex, entry.link.name.clone());
                    runtime.unconfirmed.remove(&key);
                    runtime.left_bond.remove(&key);
                }
            }
        }
        let (overridden, left_bond, unconfirmed) = self
            .runtime
            .get(interface)
            .map(|r| {
                (
                    r.overridden.clone(),
                    r.left_bond.clone(),
                    r.unconfirmed.clone(),
                )
            })
            .unwrap_or_default();
        for action in discover(
            interface,
            binding,
            links,
            &self.receipt,
            &overridden,
            &left_bond,
            &unconfirmed,
            &host,
        ) {
            match action {
                MemberAction::Redown { entry, key } => {
                    if !self.redown(interface, &entry, key).await {
                        return false;
                    }
                }
                MemberAction::Overridden { entry, key } => {
                    // Another writer raised a held member: report it, stop
                    // owning it, and never take it down again this hold.
                    warn!(
                        reason = "overridden",
                        interface,
                        member = %entry.link.name,
                        "a held core-isolation member was raised by another writer; it is no \
                         longer owned for this hold"
                    );
                    self.receipt.retain(|e| *e != entry);
                    self.persist();
                    self.runtime
                        .entry(interface.to_string())
                        .or_default()
                        .overridden
                        .insert(key);
                }
                MemberAction::TakeDown(entry) => {
                    if !self.take_down(entry).await {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Take an owned member that was re-enslaved during the hold down
    /// again. Its receipt entry already exists and matches.
    async fn redown(&mut self, interface: &str, entry: &OwnedLink, key: (u32, String)) -> bool {
        let (result, ambiguous, stop) = match self.fresh(&entry.link).await {
            Ok(Some((identity, false))) if identity == entry.link => {
                // The dump saw it up, but it is already down now. No write is
                // needed, and the success path ends both retry reasons.
                (Ok(()), false, false)
            }
            Ok(Some((identity, true))) if identity == entry.link => {
                let write = self
                    .links
                    .as_ref()
                    .expect("kernel handles are open")
                    .set_admin_up(entry.link.ifindex, false)
                    .await;
                let ambiguous = matches!(&write, Err(DataplaneError::Unconfirmed(_)));
                (write.map_err(|e| e.to_string()), ambiguous, ambiguous)
            }
            Ok(_) => (
                Err("link changed before the write".to_string()),
                false,
                false,
            ),
            Err(error) => {
                let stop = matches!(error, DataplaneError::Unconfirmed(_));
                (Err(error.to_string()), false, stop)
            }
        };
        match result {
            Ok(()) => {
                info!(
                    reason = "held",
                    interface,
                    member = %entry.link.name,
                    "core-isolation hold took a re-enslaved member down again"
                );
                if let Some(runtime) = self.runtime.get_mut(interface) {
                    runtime.left_bond.remove(&key);
                    runtime.unconfirmed.remove(&key);
                }
                true
            }
            Err(error) => {
                if ambiguous {
                    self.runtime
                        .entry(interface.to_string())
                        .or_default()
                        .unconfirmed
                        .insert(key);
                }
                self.fail(interface, &entry.link.name, &error);
                !stop
            }
        }
    }

    /// Publish the entry, re-read the link, then clear `IFF_UP`.
    async fn take_down(&mut self, entry: OwnedLink) -> bool {
        self.receipt.push(entry.clone());
        if !self.persist() {
            self.receipt.pop();
            self.fail(
                &entry.binding,
                &entry.link.name,
                "receipt publication failed",
            );
            return true;
        }
        let fresh = self.fresh(&entry.link).await;
        let (result, ambiguous, stop) = match fresh {
            Ok(Some((identity, true))) if identity == entry.link => {
                let write = self
                    .links
                    .as_ref()
                    .expect("kernel handles are open")
                    .set_admin_up(entry.link.ifindex, false)
                    .await;
                let ambiguous = matches!(&write, Err(DataplaneError::Unconfirmed(_)));
                (write.map_err(|e| e.to_string()), ambiguous, ambiguous)
            }
            Ok(_) => (
                Err("link changed before the write".to_string()),
                false,
                false,
            ),
            Err(error) => {
                let stop = matches!(error, DataplaneError::Unconfirmed(_));
                (Err(error.to_string()), false, stop)
            }
        };
        match result {
            Ok(()) => {
                if let Some(runtime) = self.runtime.get_mut(&entry.binding) {
                    runtime
                        .unconfirmed
                        .remove(&(entry.link.ifindex, entry.link.name.clone()));
                }
                info!(
                    reason = "held",
                    interface = %entry.binding,
                    member = %entry.link.name,
                    "core-isolation hold took a CE-facing member administratively down"
                );
                true
            }
            Err(error) => {
                if ambiguous {
                    self.runtime
                        .entry(entry.binding.clone())
                        .or_default()
                        .unconfirmed
                        .insert((entry.link.ifindex, entry.link.name.clone()));
                } else {
                    self.receipt.retain(|e| *e != entry);
                    self.persist();
                }
                self.fail(&entry.binding, &entry.link.name, &error);
                !stop
            }
        }
    }

    /// Raise one entry through the safe rule and the fresh check; drop it
    /// once raised or found already up; keep it when ambiguous.
    async fn release_entry(&mut self, entry: &OwnedLink, links: &[AdminLinkState]) -> bool {
        let Some(host) = self.host.clone() else {
            return true;
        };
        match classify_entry(entry, &host, links) {
            Guard::ForeignBoot | Guard::Matched { admin_up: true, .. } => {
                self.receipt.retain(|e| e != entry);
                self.persist();
                true
            }
            Guard::Matched {
                admin_up: false,
                ifindex,
            } => {
                let (raised, stop) = match self.fresh(&entry.link).await {
                    Ok(Some((identity, false))) if identity == entry.link => {
                        let raised = self
                            .links
                            .as_ref()
                            .expect("kernel handles are open")
                            .set_admin_up(ifindex, true)
                            .await;
                        let stop = matches!(&raised, Err(DataplaneError::Unconfirmed(_)));
                        (raised.map_err(|e| e.to_string()), stop)
                    }
                    Ok(Some((identity, true))) if identity == entry.link => (Ok(()), false),
                    Ok(_) => (Err("link changed before the write".to_string()), false),
                    Err(error) => {
                        let stop = matches!(error, DataplaneError::Unconfirmed(_));
                        (Err(error.to_string()), stop)
                    }
                };
                match raised {
                    Ok(()) => {
                        info!(
                            reason = "released",
                            interface = %entry.binding,
                            member = %entry.link.name,
                            "core-isolation hold raised a CE-facing member"
                        );
                        self.receipt.retain(|e| e != entry);
                        self.persist();
                        true
                    }
                    Err(error) => {
                        self.fail(&entry.binding, &entry.link.name, &error);
                        !stop
                    }
                }
            }
            // Kept; `act` reports it.
            Guard::Ambiguous(_) => true,
        }
    }

    /// Re-read `link` (and its master) immediately before a write.
    async fn fresh(
        &self,
        link: &LinkIdentity,
    ) -> Result<Option<(LinkIdentity, bool)>, DataplaneError> {
        let handle = self
            .links
            .as_ref()
            .ok_or_else(|| DataplaneError::Other("netlink unavailable".to_string()))?;
        let Some(state) = handle.get(link.ifindex).await? else {
            return Ok(None);
        };
        let master = match state.master {
            Some(index) => handle.get(index).await?,
            None => None,
        };
        Ok(Some((
            LinkIdentity::of(&state, master.as_ref()),
            state.admin_up,
        )))
    }

    fn fail(&mut self, binding: &str, member: &str, error: &str) {
        let runtime = self.runtime.entry(binding.to_string()).or_default();
        if !runtime.action_failed {
            error!(
                reason = "action_failed",
                interface = binding,
                member,
                error,
                "core-isolation admin-state action failed; retrying on the next poll"
            );
        }
        runtime.action_failed = true;
    }

    /// Publish the in-memory receipt; `false` on failure.
    fn persist(&mut self) -> bool {
        let Some(store) = self.store.as_ref() else {
            return false;
        };
        match store.publish(&self.receipt) {
            Ok(()) => true,
            Err(error) => {
                error!(
                    reason = "action_failed",
                    %error,
                    "core-isolation receipt publication failed; check the runtime-state directory and free space"
                );
                false
            }
        }
    }

    fn publish_states(&mut self) {
        // A binding that left the config is still reported while one of its
        // receipt entries is failing; otherwise its series go.
        let gone: Vec<(String, bool)> = self
            .runtime
            .iter()
            .filter(|(interface, _)| !self.snapshot.bindings.contains_key(*interface))
            .map(|(interface, r)| (interface.clone(), r.ambiguous || r.action_failed))
            .collect();
        let mut interfaces: Vec<String> = self.snapshot.bindings.keys().cloned().collect();
        for (interface, failing) in gone {
            if failing {
                interfaces.push(interface);
            } else {
                self.runtime.remove(&interface);
                self.deps
                    .metrics
                    .remove_evpn_es_core_isolation_state(&interface);
            }
        }
        if self.snapshot.settings.is_none() && self.receipt.is_empty() {
            for interface in self.snapshot.bindings.keys() {
                self.deps
                    .metrics
                    .remove_evpn_es_core_isolation_state(interface);
            }
            return;
        }
        let enabled = self.enabled().is_some();
        let store_failed = self.store_error.is_some();
        for interface in interfaces {
            let decision = self.planner.as_ref().map(|p| p.decision(&interface));
            let runtime = self.runtime.entry(interface.clone()).or_default();
            // Failures outrank `disabled`: disabling must not hide a link
            // a failed release left down.
            let state = if runtime.ambiguous {
                "ownership_ambiguous"
            } else if runtime.action_failed || store_failed {
                "action_failed"
            } else if !enabled {
                "disabled"
            } else if runtime.uplink_overlap {
                "uplink_overlap"
            } else if !runtime.overridden.is_empty() {
                "overridden"
            } else {
                match decision {
                    Some(HoldDecision::Hold(state) | HoldDecision::Release(state)) => state,
                    None => "disabled",
                }
            };
            if runtime.reported != Some(state) {
                match state {
                    "isolated" | "suppressed_no_peer" | "backstop_released" | "overridden" => {
                        warn!(reason = state, interface = %interface, "core-isolation state changed");
                    }
                    "ownership_ambiguous" | "action_failed" | "uplink_overlap" => {
                        error!(reason = state, interface = %interface, "core-isolation state changed");
                    }
                    _ => {
                        info!(reason = state, interface = %interface, "core-isolation state changed");
                    }
                }
                runtime.reported = Some(state);
            }
            self.deps
                .metrics
                .set_evpn_es_core_isolation_state(&interface, state);
        }
    }

    /// Clean-shutdown release: every entry through the guarded path.
    async fn release_all(&mut self) {
        if self.store.is_none() || !self.receipt_loaded || self.receipt.is_empty() {
            return;
        }
        if !self.ensure_kernel() {
            warn!(
                "core-isolation shutdown release could not reopen the link connection; the stop hook or next start releases them"
            );
            return;
        }
        let Some(links) = self.dump().await else {
            warn!(
                "core-isolation shutdown release could not scan links; the stop hook or next start releases them"
            );
            return;
        };
        info!(
            entries = self.receipt.len(),
            "releasing core-isolation holds for shutdown"
        );
        for entry in self.receipt.clone() {
            self.release_entry(&entry, &links).await;
        }
        if !self.receipt.is_empty() {
            warn!(
                remaining = self.receipt.len(),
                "core-isolation receipt keeps ambiguous entries after shutdown release"
            );
        }
    }
}

/// One member-discovery outcome for a held binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemberAction {
    /// Admin-up and not owned: publish this entry, then take it down.
    TakeDown(OwnedLink),
    /// Owned but admin-up: another writer raised it.
    Overridden {
        entry: OwnedLink,
        key: (u32, String),
    },
    /// Owned, admin-up, and seen outside the bond during this hold: it was
    /// re-enslaved, which raises it, so it is taken down again.
    Redown {
        entry: OwnedLink,
        key: (u32, String),
    },
}

/// ADR-0140 decision 3, level-triggered discovery: classify every
/// current member of the bound bond (or the bound link itself) against
/// the receipt. Owned and down: held. Owned and up: overridden, unless it
/// was seen outside the bond during this hold, when re-enslaving raised it
/// and it is taken down again. Not owned and up, not overridden this hold:
/// take down. Not owned and down: left alone and not recorded.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per independent piece of discovery state"
)]
pub(crate) fn discover(
    interface: &str,
    binding: &CoreIsolationBinding,
    links: &[AdminLinkState],
    receipt: &[OwnedLink],
    overridden: &BTreeSet<(u32, String)>,
    left_bond: &BTreeSet<(u32, String)>,
    unconfirmed: &BTreeSet<(u32, String)>,
    host: &HostIdentity,
) -> Vec<MemberAction> {
    let members: Vec<&AdminLinkState> = match links.iter().find(|l| l.name == interface) {
        Some(bound) if bound.is_bond => links
            .iter()
            .filter(|l| l.master == Some(bound.ifindex))
            .collect(),
        Some(bound) => vec![bound],
        None => Vec::new(),
    };
    members
        .into_iter()
        .filter(|member| member.admin_up)
        .filter_map(|member| {
            let identity = LinkIdentity::in_dump(member, links);
            let key = (member.ifindex, member.name.clone());
            let owned = receipt.iter().find(|e| {
                e.binding == interface
                    && e.boot_id == host.boot_id
                    && e.netns == host.netns
                    && e.link == identity
            });
            match owned {
                Some(entry) if left_bond.contains(&key) || unconfirmed.contains(&key) => {
                    Some(MemberAction::Redown {
                        entry: entry.clone(),
                        key,
                    })
                }
                Some(entry) => Some(MemberAction::Overridden {
                    entry: entry.clone(),
                    key,
                }),
                None if overridden.contains(&key) => None,
                None => Some(MemberAction::TakeDown(OwnedLink {
                    boot_id: host.boot_id.clone(),
                    netns: host.netns,
                    esi: binding.esi_text.clone(),
                    binding: interface.to_string(),
                    link: identity,
                })),
            }
        })
        .collect()
}

/// A new configured identity or a ready bond losing ESI ownership
/// invalidates the peer latch. Compare resolved ESIs against the
/// last resolved value in `apply_config`, because an `auto-lacp` ESI that
/// is merely unresolved, as it is while its own members are held down, is
/// not a change, but a different ESI resolved afterwards (a replaced CE)
/// is.
fn identity_changed(old: &CoreIsolationBinding, new: &CoreIsolationBinding) -> bool {
    old.esi_text != new.esi_text
        || old.originator_ip != new.originator_ip
        || (new.collision && !old.collision)
}

fn classify_entry(entry: &OwnedLink, host: &HostIdentity, links: &[AdminLinkState]) -> Guard {
    receipt::classify(entry, host, links)
}

/// Lower-device hops followed from an uplink: the kernel's own stacking
/// limit (`MAX_NEST_DEV`). It also ends a veth pair's `IFLA_LINK` cycle.
const MAX_UPLINK_LOWER_HOPS: usize = 8;

/// ADR-0140 decision 2: whether every effective uplink lacks carrier,
/// and the (uplink, binding) pairs excluded because the uplink, or a
/// lower device it is stacked on (`IFLA_LINK`, such as the bond under a
/// VLAN), is a bound link, a member of a bound bond, or an owned member.
fn uplink_signal(
    uplinks: &[String],
    snapshot: &CoreIsolationSnapshot,
    links: &[AdminLinkState],
    receipt: &[OwnedLink],
) -> (bool, Vec<(String, String)>) {
    let mut overlaps = Vec::new();
    let mut effective = Vec::new();
    for uplink in uplinks {
        let link = links.iter().find(|l| &l.name == uplink);
        match uplink_owner(uplink, link, snapshot, links, receipt) {
            Some(binding) => overlaps.push((uplink.clone(), binding)),
            None => effective.push(link.is_some_and(|l| l.carrier)),
        }
    }
    let down = !effective.is_empty() && effective.iter().all(|up| !up);
    (down, overlaps)
}

/// The binding whose hold can take `uplink`'s carrier away, walking its
/// lower devices. A lower device missing from the dump (deleted, or in
/// another namespace) ends the walk as not overlapping, as an unreadable
/// master does: the hold cannot take down a link it cannot see, so that
/// carrier loss is not the hold's doing.
fn uplink_owner<'a>(
    uplink: &'a str,
    mut link: Option<&'a AdminLinkState>,
    snapshot: &CoreIsolationSnapshot,
    links: &'a [AdminLinkState],
    receipt: &[OwnedLink],
) -> Option<String> {
    let mut name = uplink;
    for _ in 0..=MAX_UPLINK_LOWER_HOPS {
        let bound_master = link
            .and_then(|l| l.master)
            .and_then(|m| links.iter().find(|l| l.ifindex == m))
            .filter(|m| snapshot.bindings.contains_key(&m.name));
        if snapshot.bindings.contains_key(name) {
            return Some(name.to_string());
        } else if let Some(bond) = bound_master {
            return Some(bond.name.clone());
        } else if let Some(entry) = receipt.iter().find(|e| e.link.name == name) {
            return Some(entry.binding.clone());
        }
        let lower = link?.lower?;
        let next = links.iter().find(|l| l.ifindex == lower)?;
        name = &next.name;
        link = Some(next);
    }
    None
}

/// Remote ES peers per bound interface: Type 4 routes for the binding's
/// ESI from another originator that carry the matching ES-Import RT.
fn peers_by_binding(
    bindings: &BTreeMap<String, CoreIsolationBinding>,
    routes: &[EvpnRibRoute],
) -> BTreeMap<String, BTreeSet<IpAddr>> {
    bindings
        .iter()
        .filter_map(|(interface, binding)| {
            let esi = binding.esi?;
            let peers = routes
                .iter()
                .filter_map(|r| match &r.route {
                    EvpnRoute::Es(es)
                        if es.esi == esi
                            && Some(es.originator_ip) != binding.originator_ip
                            && crate::evpn_segment::has_matching_es_import_rt(
                                &r.attributes,
                                esi,
                            ) =>
                    {
                        Some(es.originator_ip)
                    }
                    _ => None,
                })
                .collect();
            Some((interface.clone(), peers))
        })
        .collect()
}

/// Session counts and Type 4 rows from one RIB actor turn: the RIB reads
/// Type 4 through an index, so this costs O(Type 4), never a walk of the
/// EVPN Loc-RIB.
async fn query_es_snapshot(rib_tx: &mpsc::Sender<RibUpdate>) -> Option<EvpnEsSnapshot> {
    let (reply, rx) = oneshot::channel();
    tokio::time::timeout(RIB_QUERY_TIMEOUT, async {
        rib_tx
            .send(RibUpdate::QueryEvpnEsSnapshot { reply })
            .await
            .ok()?;
        rx.await.ok()
    })
    .await
    .ok()
    .flatten()
}

// ─── out-of-process release ──────────────────────────────────────────

/// `rustbgpd --release-core-isolation --runtime-state-dir DIR`. Returns
/// the process exit status: 0 only when nothing owned is left down.
pub(crate) fn release_core_isolation(directory: &Path) -> u8 {
    let store = match ReceiptStore::open_path(directory) {
        Ok(store) => store,
        Err(OpenError::Locked) => {
            eprintln!(
                "error: a running rustbgpd holds {}/{}; it releases its own holds on shutdown",
                directory.display(),
                receipt::LOCK_FILE
            );
            return 1;
        }
        Err(OpenError::Other(message)) => {
            eprintln!("error: {message}");
            return 1;
        }
    };
    let entries = match store.read() {
        Ok(None) => {
            println!(
                "no core-isolation receipt in {}; nothing to release",
                directory.display()
            );
            return 0;
        }
        Ok(Some(entries)) => entries,
        Err(message) => {
            eprintln!(
                "error: {message}; raise any links held by the receipt by hand, then repair or move the receipt aside and run this command again"
            );
            return 1;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start the release runtime: {error}");
            return 1;
        }
    };
    let result: Result<(), String> = runtime.block_on(async {
        let host = HostIdentity::current()?;
        let links = AdminLinks::open().map_err(|e| e.to_string())?;
        let dump = links.dump().await.map_err(|e| e.to_string())?;
        let kept = release_entries(&links, &host, &dump, entries).await?;
        store.publish(&kept)?;
        if kept.is_empty() {
            Ok(())
        } else {
            Err(format!("{} owned link(s) remain down", kept.len()))
        }
    });
    match result {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("error: {message}");
            1
        }
    }
}

/// The helper's guarded release of every receipt entry; returns the
/// entries that stay (ambiguous, changed, or not raised).
async fn release_entries(
    links: &AdminLinks,
    host: &HostIdentity,
    dump: &[AdminLinkState],
    entries: Vec<OwnedLink>,
) -> Result<Vec<OwnedLink>, String> {
    let mut kept = Vec::new();
    for entry in entries {
        match receipt::classify(&entry, host, dump) {
            Guard::ForeignBoot | Guard::Matched { admin_up: true, .. } => {}
            Guard::Matched {
                admin_up: false,
                ifindex,
            } => {
                let fresh = links.get(ifindex).await.map_err(|e| e.to_string())?;
                let master = match fresh.as_ref().and_then(|s| s.master) {
                    Some(index) => links.get(index).await.map_err(|e| e.to_string())?,
                    None => None,
                };
                let unchanged = fresh
                    .as_ref()
                    .is_some_and(|state| LinkIdentity::of(state, master.as_ref()) == entry.link);
                if !unchanged {
                    eprintln!(
                        "ownership_ambiguous: {} (ifindex {}) changed before the write; left down",
                        entry.link.name, entry.link.ifindex
                    );
                    kept.push(entry);
                    continue;
                }
                if fresh.is_some_and(|s| !s.admin_up)
                    && let Err(error) = links.set_admin_up(ifindex, true).await
                {
                    eprintln!("error: cannot raise {}: {error}", entry.link.name);
                    kept.push(entry);
                    continue;
                }
                println!("raised {} (binding {})", entry.link.name, entry.binding);
            }
            Guard::Ambiguous(_)
                if entry.netns == host.netns && receipt::ambiguous_entry_is_stale(&entry, dump) =>
            {
                let (name, ifindex) = (&entry.link.name, entry.link.ifindex);
                match receipt::link_is_gone_or_up(&entry, links).await {
                    Ok(true) => println!(
                        "dropped the entry for {name} (ifindex {ifindex}, binding {}): its link \
                         is gone or already up",
                        entry.binding
                    ),
                    Ok(false) => {
                        eprintln!(
                            "{name} (ifindex {ifindex}, binding {}) was missing from the \
                             interface list but is still down; run this again to raise it",
                            entry.binding
                        );
                        kept.push(entry);
                    }
                    Err(error) => {
                        eprintln!("error: cannot check {name}: {error}; its entry is kept");
                        kept.push(entry);
                    }
                }
            }
            Guard::Ambiguous(reason) => {
                eprintln!(
                    "ownership_ambiguous: {} (ifindex {}, binding {}): {reason}; left down. \
                     Raise it (or delete it) by hand and run this again to drop the entry",
                    entry.link.name, entry.link.ifindex, entry.binding
                );
                kept.push(entry);
            }
        }
    }
    Ok(kept)
}

#[cfg(test)]
mod tests;
