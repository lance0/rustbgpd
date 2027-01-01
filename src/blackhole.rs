//! RFC 7999 BLACKHOLE kernel-discard reconciler.
//!
//! This module is deliberately daemon-owned rather than folded into
//! `crates/evpn-linux`: RTBH is a unicast/RIB feature, not part of the
//! EVPN dataplane boundary. The actor subscribes to unicast best-route
//! events, periodically re-queries the Loc-RIB as a level-triggered
//! backstop, and owns the kernel blackhole routes it installed during
//! this daemon lifetime plus marker-matching rows it adopted at startup.
//!
//! Crash-restart reconciliation follows ADR-0079: the first reconcile
//! pass intersects marker rows with a durable exact-prefix receipt. They
//! keep discarding traffic and no longer block re-installation as
//! foreign. Only private receipt evidence authorizes
//! adoption, withdrawal, or reaping; an operator marker remains foreign.

mod limits;
mod owned_state;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustbgpd_rib::{RibUpdate, Route, RouteOrigin};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::Prefix;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::PinnedRuntimeStateDirectory;
use crate::kernel_route_notify::{
    KernelRouteEvent, KernelRouteEventKind, KernelRouteType, recv_kernel_route_event,
};
#[cfg(test)]
use crate::route_event_window::ROUTE_EVENT_DEBOUNCE;
use crate::route_event_window::RouteEventWindow;
use owned_state::OwnershipState;

/// Linux `RT_TABLE_MAIN` — the only table this actor writes (the
/// ADR-0079 ownership marker is scoped to it).
const RT_TABLE_MAIN: u32 = 254;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
const RIB_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const PLANNING_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Ceiling on one BLACKHOLE kernel request. The planning deadline covers the
/// RIB queries, not the kernel steps that follow, so each dump, install and
/// remove needs its own bound or a lost reply stalls the actor.
const BLACKHOLE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const BLACKHOLE_DUMP_TIMEOUT: Duration = PLANNING_TIMEOUT;
/// One deadline covers an in-flight request already running at shutdown,
/// the drain's kernel read, and every delete. The remaining grace lets the
/// actor publish empty status and return before `SHUTDOWN_TIMEOUT`.
const SHUTDOWN_CLEANUP_TIMEOUT: Duration =
    SHUTDOWN_TIMEOUT.saturating_sub(Duration::from_millis(250));
// How long adopted-but-unclaimed rows keep discarding before the reap
// (ADR-0079 rule 3: reap only after reconvergence). There is no explicit
// converged-intent signal in this actor, so the bound matches FRR
// zebra's graceful-restart route-sweep deferral default (`-K`, 500 s) —
// long enough for peers to re-establish and re-announce a still-desired
// blackhole, which re-claims the row and exempts it.
const ADOPTION_REAP_DEFERRAL: Duration = Duration::from_secs(500);
/// Linux can leave a live route out of a dump while routes before it are
/// deleted, and it does not report that. So a receipted row counts as gone
/// only after this many dumps in a row without it, each at least
/// [`MISS_SPACING`] after the one before. Under heavy route changes up to one
/// dump in four leaves a row out.
const MAX_MISSES: u8 = 5;
const MISS_SPACING: Duration = Duration::from_secs(20);
/// Dumps at shutdown for a row that the first one does not show. If none
/// shows it, its receipt stays for the next start.
const SHUTDOWN_DUMPS: u8 = 3;
const SHUTDOWN_DUMP_PAUSE: Duration = Duration::from_millis(500);

/// Test / operational escape hatch for the ADR-0079 blackhole
/// adoption-reap deferral. When set to a valid `u64` number of
/// seconds, the deferral is overridden at actor startup — the M62
/// kill-and-restart interop proof needs a deferral short enough to
/// observe the reap inside a CI job. Unset or invalid values keep
/// the production default of 500 s (FRR zebra `-K` parity).
const ADOPTION_REAP_DEFERRAL_ENV: &str = "RUSTBGPD_BLACKHOLE_ADOPTION_REAP_DEFERRAL_SECS";

fn non_spinning_limit_wake(wake: tokio::time::Instant) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    if wake <= now {
        now + RECONCILE_INTERVAL
    } else {
        wake
    }
}

/// Pure core of the [`ADOPTION_REAP_DEFERRAL_ENV`] override with the
/// environment value injected, so the parse rule (valid u64 seconds →
/// override, anything else → keep the default) is unit-testable
/// without touching process-global env state.
fn blackhole_reap_deferral_override(env: Option<&str>) -> Option<Duration> {
    let raw = env?;
    if let Ok(secs) = raw.trim().parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    warn!(
        value = %raw,
        "ignoring invalid {ADOPTION_REAP_DEFERRAL_ENV} (expected seconds as a u64)"
    );
    None
}

/// Resolve the effective adoption-reap deferral, reading
/// [`ADOPTION_REAP_DEFERRAL_ENV`] once at actor startup.
fn adoption_reap_deferral() -> Duration {
    let env = match std::env::var(ADOPTION_REAP_DEFERRAL_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            warn!("ignoring non-unicode {ADOPTION_REAP_DEFERRAL_ENV}");
            None
        }
    };
    if let Some(deferral) = blackhole_reap_deferral_override(env.as_deref()) {
        warn!(
            deferral_secs = deferral.as_secs(),
            "{ADOPTION_REAP_DEFERRAL_ENV} overrides the ADR-0079 blackhole adoption-reap deferral"
        );
        return deferral;
    }
    ADOPTION_REAP_DEFERRAL
}

/// Runtime knobs resolved from `[global]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlackholeConfig {
    /// Whether the BLACKHOLE FIB reconciler should run. The daemon
    /// passes `honor_blackhole && install_blackhole_discard` here so
    /// this runtime field represents the effective opt-in, not just
    /// the raw TOML value.
    pub enabled: bool,
    /// Permit non-host prefixes. When false, only IPv4 `/32` and IPv6
    /// `/128` are eligible.
    pub allow_broad_prefixes: bool,
    pub max_active: Option<u32>,
    pub install_rate_per_minute: Option<u32>,
    pub install_burst: Option<u32>,
}

impl BlackholeConfig {
    /// Returns true when the actor should be started.
    #[must_use]
    pub fn enabled(self) -> bool {
        self.enabled
    }
}

/// Operator-visible state for one BLACKHOLE-marked best route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackholeStatus {
    pub prefix: Prefix,
    pub peer: IpAddr,
    /// Interface of a scoped (IPv6 link-local) `peer`, recorded with its route.
    pub peer_interface: Option<Arc<str>>,
    pub state: BlackholeState,
    pub reason: String,
}

/// High-level install state surfaced through gRPC/CLI and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlackholeState {
    Installed,
    Rejected,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedBlackhole {
    peer: IpAddr,
    peer_interface: Option<Arc<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RejectedBlackhole {
    prefix: Prefix,
    reason: &'static str,
}

/// What the per-pass kernel dump says about one prefix in the main table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelRoutePresence {
    Absent,
    /// A row carrying our ownership marker (`RTPROT_BGP` +
    /// `RTN_BLACKHOLE`) matches the prefix, possibly beside foreign
    /// rows at other metrics. Whether the row is *owned* is the
    /// reconciler's call, not the kernel's — a marker row may be ours
    /// from this lifetime, a crash leftover, or operator-installed
    /// `proto bgp` state (indistinguishable by design, ADR-0079).
    Marker,
    /// Only non-marker rows match the prefix.
    Foreign,
}

/// One main-table kernel route, as parsed from the per-pass dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KernelRouteEntry {
    prefix: Prefix,
    /// True when the row carries the ownership marker.
    marker: bool,
}

/// ADR-0079 startup adoption sweep state.
struct AdoptionSweep {
    /// Whether the one-shot sweep over the first successful kernel dump
    /// has run. Never reset within a process lifetime — marker rows
    /// appearing later are claimed only if desired, never queued for
    /// reaping (sweeps must not depend on prior-process state, and a
    /// co-resident writer's rows are not ours to expire).
    swept: bool,
    /// Adopted marker rows not yet re-claimed by a desired prefix.
    pending: HashSet<Prefix>,
    /// When adopted-but-unclaimed rows become reapable.
    reap_after: tokio::time::Instant,
}

impl AdoptionSweep {
    fn new(reap_after: tokio::time::Instant) -> Self {
        Self {
            swept: false,
            pending: HashSet::new(),
            reap_after,
        }
    }
}

/// A receipted row that the last complete dump did not show.
struct MissedRow {
    /// Dumps in a row without the row that count toward [`MAX_MISSES`].
    misses: u8,
    counted_at: tokio::time::Instant,
}

/// One kernel request whose reply never arrived. A pass stops kernel work
/// after it, so at most one can be pending; the next fresh dump settles it
/// before any ownership receipt is released. An install carries the source
/// its status row would report; a delete needs none.
enum UnconfirmedRequest {
    Install(Prefix, OwnedBlackhole),
    Remove(Prefix),
}

impl UnconfirmedRequest {
    fn prefix(&self) -> Prefix {
        match self {
            Self::Install(prefix, _) | Self::Remove(prefix) => *prefix,
        }
    }
}

/// The reconciler's mutable per-lifetime state, threaded through every
/// pass together.
struct ReconcilerState {
    owned: HashMap<Prefix, OwnedBlackhole>,
    rejected: HashSet<RejectedBlackhole>,
    adoption: AdoptionSweep,
    ownership: OwnershipState,
    limits: limits::InstallLimits,
    /// The pass-stopping request whose outcome only a fresh dump can settle.
    unconfirmed: Option<UnconfirmedRequest>,
    /// The rows of `owned` and `adoption.pending` that the last complete dump
    /// did not show. They keep their receipts.
    missed: HashMap<Prefix, MissedRow>,
}

impl ReconcilerState {
    fn new(
        config: BlackholeConfig,
        reap_after: tokio::time::Instant,
        ownership: OwnershipState,
    ) -> Self {
        Self {
            owned: HashMap::new(),
            rejected: HashSet::new(),
            adoption: AdoptionSweep::new(reap_after),
            ownership,
            limits: limits::InstallLimits::new(
                config.max_active,
                config.install_rate_per_minute,
                config.install_burst,
            ),
            unconfirmed: None,
            missed: HashMap::new(),
        }
    }

    /// Rows that hold a slot under the active cap. A missing one still does:
    /// it can be in the kernel until its receipt is released.
    fn held_count(&self) -> usize {
        self.owned.len() + self.adoption.pending.len()
    }

    /// Only receipt-authorized rows count as active, even while we hold slots.
    fn active_count(&self) -> usize {
        if !self.ownership.available {
            return 0;
        }
        self.held_count().saturating_sub(self.missed.len())
    }
}

/// What one reconcile pass or shutdown drain changed, for one summary line
/// and one warning per distinct failure cause.
#[derive(Default)]
struct DiscardPassLog {
    installed: u64,
    removed: u64,
    adopted: u64,
    claimed: u64,
    reaped: u64,
    released: u64,
    missing: Option<(Prefix, IpAddr, u64)>,
    gone: [Option<(Prefix, u64)>; 2],
    failed_installs: BTreeMap<String, InstallFailures>,
    failed_removes: BTreeMap<String, (Prefix, u64)>,
}

#[derive(Default)]
struct InstallFailures {
    routes: u64,
    changed: Option<(Prefix, IpAddr)>,
}

impl DiscardPassLog {
    fn install_failed(&mut self, candidate: &Candidate, error: &str, previous: &[BlackholeStatus]) {
        let group = match self.failed_installs.get_mut(error) {
            Some(group) => group,
            None => self.failed_installs.entry(error.to_owned()).or_default(),
        };
        group.routes += 1;
        // Both complete and degraded passes publish in prefix order. Only
        // install failures retain the kernel error, not just a status code.
        let prefix = candidate.prefix;
        if group.changed.is_none()
            && !previous
                .binary_search_by_key(&prefix, |row| row.prefix)
                .is_ok_and(|i| {
                    previous[i].state == BlackholeState::Failed && previous[i].reason == error
                })
        {
            group.changed = Some((prefix, candidate.route.peer.addr()));
        }
    }

    fn emit(self) {
        if let Some((prefix, peer, routes)) = self.missing {
            warn!(
                %prefix, %peer, routes,
                "daemon-owned BLACKHOLE discard route is missing from the kernel dump; reinstalling"
            );
        }
        for (foreign, group) in [false, true].into_iter().zip(self.gone) {
            if let Some((prefix, routes)) = group {
                warn!(
                    %prefix, foreign, routes, dumps = MAX_MISSES,
                    "BLACKHOLE discard route is gone from the kernel; releasing ownership without delete"
                );
            }
        }
        for (error, group) in self.failed_installs {
            if let Some((prefix, peer)) = group.changed {
                warn!(
                    %prefix, %peer, %error, routes = group.routes,
                    "failed to install BLACKHOLE discard route"
                );
            }
        }
        for (error, (prefix, routes)) in self.failed_removes {
            warn!(
                %prefix, %error, routes,
                "failed to remove BLACKHOLE discard route; keeping it owned"
            );
        }
        if self.installed + self.removed + self.adopted + self.claimed + self.reaped + self.released
            > 0
        {
            info!(
                installed = self.installed,
                removed = self.removed,
                adopted = self.adopted,
                claimed = self.claimed,
                reaped = self.reaped,
                released = self.released,
                "changed BLACKHOLE discard routes"
            );
        }
    }
}

/// Collapse the dump into per-prefix presence. A marker row dominates:
/// the kernel can hold several routes for one prefix (different
/// metrics), and a foreign row beside our marker row does not make that
/// row any less ours. Treating the pair as foreign would drop the
/// receipt while the discard route stays in the kernel, past withdrawal
/// and restart. Ownership still needs receipt evidence, and installs
/// still refuse a prefix that holds only foreign rows.
fn presence_by_prefix(entries: &[KernelRouteEntry]) -> HashMap<Prefix, KernelRoutePresence> {
    let mut map = HashMap::with_capacity(entries.len());
    for entry in entries {
        let presence = if entry.marker {
            KernelRoutePresence::Marker
        } else {
            KernelRoutePresence::Foreign
        };
        map.entry(entry.prefix)
            .and_modify(|existing| {
                if presence == KernelRoutePresence::Marker {
                    *existing = KernelRoutePresence::Marker;
                }
            })
            .or_insert(presence);
    }
    map
}

/// Join handle wrapper used by main shutdown.
pub struct BlackholeHandle {
    shutdown: CancellationToken,
    deadline: Arc<OnceLock<tokio::time::Instant>>,
    task: tokio::task::JoinHandle<()>,
}

impl BlackholeHandle {
    /// Request shutdown and wait for bounded cleanup of owned routes.
    pub async fn shutdown(self) {
        let deadline = tokio::time::Instant::now() + SHUTDOWN_CLEANUP_TIMEOUT;
        let _ = self.deadline.set(deadline);
        self.shutdown.cancel();
        match tokio::time::timeout(SHUTDOWN_TIMEOUT, self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                error!(error = %e, "BLACKHOLE discard task panicked during shutdown");
            }
            Err(_) => {
                warn!(
                    timeout_ms = SHUTDOWN_TIMEOUT.as_millis(),
                    "BLACKHOLE discard task did not finish before shutdown timeout"
                );
            }
        }
    }
}

/// Spawn the Linux-backed BLACKHOLE discard reconciler. Returns `None`
/// when disabled or when the platform has no Linux route primitive.
#[must_use]
pub(crate) fn spawn(
    config: BlackholeConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Vec<BlackholeStatus>>,
    shutdown: CancellationToken,
    runtime_state_directory: Option<Arc<PinnedRuntimeStateDirectory>>,
) -> Option<BlackholeHandle> {
    if !config.enabled() {
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        match LinuxBlackholeFib::connect(metrics.clone()) {
            Ok(fib) => Some(spawn_with_fib(
                config,
                rib_tx,
                rib_query_tx,
                fib,
                metrics,
                status_tx,
                shutdown,
                OwnershipState::load(runtime_state_directory),
            )),
            Err(e) => {
                metrics.record_blackhole_discard_kernel_failure("setup");
                warn!(error = %e, "BLACKHOLE discard install requested, but netlink setup failed");
                None
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "actor spawn keeps event and query RIB lanes distinct"
)]
fn spawn_with_fib<F>(
    config: BlackholeConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    fib: F,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Vec<BlackholeStatus>>,
    shutdown: CancellationToken,
    ownership: OwnershipState,
) -> BlackholeHandle
where
    F: BlackholeFib + Send + 'static,
{
    let task_shutdown = shutdown.clone();
    let deadline = Arc::new(OnceLock::new());
    let task_deadline = Arc::clone(&deadline);
    let task = tokio::spawn(async move {
        run_loop(
            config,
            rib_tx,
            rib_query_tx,
            fib,
            metrics,
            status_tx,
            task_shutdown,
            task_deadline,
            ownership,
        )
        .await;
    });
    BlackholeHandle {
        shutdown,
        deadline,
        task,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "actor loop keeps event and query RIB lanes distinct"
)]
async fn run_loop<F>(
    config: BlackholeConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    mut fib: F,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Vec<BlackholeStatus>>,
    shutdown: CancellationToken,
    shutdown_deadline: Arc<OnceLock<tokio::time::Instant>>,
    ownership: OwnershipState,
) where
    F: BlackholeFib,
{
    enum Notice {
        Route(Option<()>),
        Kernel(Option<KernelRouteEvent>),
    }

    let mut state = ReconcilerState::new(
        config,
        tokio::time::Instant::now() + adoption_reap_deferral(),
        ownership,
    );
    let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    let mut window = RouteEventWindow::new();
    let mut limit_wake = Box::pin(tokio::time::sleep(Duration::from_hours(8760)));

    let mut route_events = subscribe_route_events(&rib_tx, &shutdown).await;
    let mut kernel_route_events = fib.take_kernel_route_events();
    let started = tokio::time::Instant::now();
    reconcile_once_with_shutdown(
        config,
        &rib_query_tx,
        &mut fib,
        &metrics,
        &status_tx,
        &mut state,
        &shutdown,
    )
    .await;
    window.completed(started);
    if let Some(wake) = state.limits.next_wake {
        limit_wake.as_mut().reset(non_spinning_limit_wake(wake));
    }

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                // Adopted-but-unclaimed rows are deliberately left in
                // place: a clean shutdown inside the deferral window must
                // not reap rows BGP never got the chance to re-claim. The
                // next start re-adopts them (ADR-0079 rule 4).
                let deadline = shutdown_deadline.get().copied().unwrap_or_else(|| {
                    tokio::time::Instant::now() + SHUTDOWN_CLEANUP_TIMEOUT
                });
                drain_owned_until(&mut fib, &metrics, &mut state, deadline).await;
                status_tx.send_replace(Vec::new());
                return;
            }
            _ = interval.tick() => {}
            () = &mut limit_wake, if state.limits.next_wake.is_some() => {}
            () = window.ready() => {}
            notice = async {
                tokio::select! {
                    event = recv_route_event(&mut route_events) => Notice::Route(event),
                    drift = recv_kernel_route_event(&mut kernel_route_events) => Notice::Kernel(drift),
                }
            } => {
                match notice {
                    Notice::Route(Some(())) => window.changed(),
                    Notice::Route(None) => {
                        route_events = subscribe_route_events(&rib_tx, &shutdown).await;
                    }
                    Notice::Kernel(None) => kernel_route_events = None,
                    Notice::Kernel(Some(event)) => {
                        if kernel_route_drift_wakes(&event, &state.owned) {
                            debug!(
                                prefix = event.prefix.map(tracing::field::display),
                                "kernel route drift on the BLACKHOLE discard surface; coalesced reconcile follows"
                            );
                            window.changed();
                        }
                    }
                }
                continue;
            }
        }
        let started = tokio::time::Instant::now();
        reconcile_once_with_shutdown(
            config,
            &rib_query_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut state,
            &shutdown,
        )
        .await;
        window.completed(started);
        if let Some(wake) = state.limits.next_wake {
            limit_wake.as_mut().reset(non_spinning_limit_wake(wake));
        }
    }
}

/// Kernel route-event drift classifier — should this
/// `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` notification wake the
/// reconciler ahead of the 30 s periodic backstop?
///
/// The actor's ownership marker is `RTPROT_BGP` + `RTN_BLACKHOLE` in
/// the main table (ADR-0079), so:
///
/// - **`RTM_DELROUTE`** of a marker row wakes — external interference
///   (`ip route del` / a flush) swept a discard row, whether owned or
///   an adopted-but-unclaimed crash leftover; the pass re-diffs both.
///   Our own withdraw echoes the same message and costs one coalesced
///   no-op pass.
/// - **`RTM_NEWROUTE`** wakes only when a *non*-marker row lands on an
///   owned prefix — an `ip route replace` clobbering a discard row
///   emits exactly this (the kernel sends no `DELROUTE` for the
///   replaced row). Marker-row `NEWROUTE`s never wake: every install
///   echoes one. A foreign row at a different metric does not actually
///   displace the discard row, but owned prefixes are RTBH host routes
///   so a colliding foreign add is rare enough that the extra
///   coalesced pass is cheaper than tracking kernel metrics here.
///
/// Everything outside the main table, and all unrelated main-table
/// churn (connected/static/host routes on non-owned prefixes), must
/// not wake the actor.
fn kernel_route_drift_wakes(
    event: &KernelRouteEvent,
    owned: &HashMap<Prefix, OwnedBlackhole>,
) -> bool {
    if event.table_id != RT_TABLE_MAIN {
        return false;
    }
    let marker = event.protocol == 186 && event.route_type == KernelRouteType::BlackHole;
    match event.kind {
        KernelRouteEventKind::Del => marker,
        KernelRouteEventKind::New => {
            !marker
                && event
                    .prefix
                    .is_some_and(|prefix| owned.contains_key(&prefix))
        }
        KernelRouteEventKind::LinkUp => false,
    }
}

async fn subscribe_route_events(
    rib_tx: &mpsc::Sender<RibUpdate>,
    shutdown: &CancellationToken,
) -> Option<broadcast::Receiver<Arc<rustbgpd_rib::RouteEvent>>> {
    let subscribe = async {
        let (reply, rx) = oneshot::channel();
        if rib_tx
            .send(RibUpdate::SubscribeRouteEvents { reply })
            .await
            .is_err()
        {
            warn!("BLACKHOLE discard task could not subscribe to RIB events");
            return None;
        }
        if let Ok(events) = rx.await {
            Some(events)
        } else {
            warn!("BLACKHOLE discard task subscription reply dropped");
            None
        }
    };
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        events = subscribe => events,
    }
}

async fn recv_route_event(
    rx: &mut Option<broadcast::Receiver<Arc<rustbgpd_rib::RouteEvent>>>,
) -> Option<()> {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return None;
    };
    match rx.recv().await {
        Ok(_event) => Some(()),
        Err(broadcast::error::RecvError::Lagged(n)) => {
            debug!(
                lagged = n,
                "BLACKHOLE discard task lagged RIB event stream; full reconcile follows"
            );
            Some(())
        }
        Err(broadcast::error::RecvError::Closed) => None,
    }
}

fn planning_request_deadline(planning_deadline: tokio::time::Instant) -> tokio::time::Instant {
    planning_deadline.min(tokio::time::Instant::now() + RIB_QUERY_TIMEOUT)
}

#[cfg(test)]
async fn query_best_routes(rib_tx: &mpsc::Sender<RibUpdate>) -> Option<Vec<Route>> {
    let deadline = tokio::time::Instant::now() + RIB_QUERY_TIMEOUT;
    let (reply, rx) = oneshot::channel();
    let query = async {
        rib_tx
            .send(RibUpdate::QueryBestRoutes { deadline, reply })
            .await
            .ok()?;
        rx.await.ok()
    };
    tokio::time::timeout_at(deadline, query)
        .await
        .ok()
        .flatten()
}

async fn query_best_route_pages(
    rib_tx: &mpsc::Sender<RibUpdate>,
    config: BlackholeConfig,
    planning_deadline: tokio::time::Instant,
) -> Result<(Vec<Candidate>, rustbgpd_rib::RoutePageVersion, bool), &'static str> {
    let mut after = None;
    let mut derived = Vec::new();
    let mut first_version = None;
    let mut churned = false;
    loop {
        let deadline = planning_request_deadline(planning_deadline);
        if tokio::time::Instant::now() >= deadline {
            return Err("timeout");
        }
        let (reply, rx) = oneshot::channel();
        let query = async {
            rib_tx
                .send(RibUpdate::QueryBestRoutesPage {
                    after,
                    deadline,
                    reply,
                })
                .await
                .map_err(|_| "send_failed")?;
            rx.await
                .map_err(|_| "reply_dropped")?
                .map_err(|_| "query_failed")
        };
        let page = tokio::time::timeout_at(deadline, query)
            .await
            .map_err(|_| "timeout")??;
        if let Some(first) = first_version {
            churned |= first != page.observed_version;
        } else {
            first_version = Some(page.observed_version);
        }
        derived.extend(derive_desired(config, &page.routes));
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => return Ok((derived, first_version.ok_or("query_failed")?, churned)),
        }
    }
}

async fn exact_best_routes(
    rib_tx: &mpsc::Sender<RibUpdate>,
    prefixes: Vec<Prefix>,
    planning_deadline: tokio::time::Instant,
) -> Result<(Vec<Option<Route>>, rustbgpd_rib::RoutePageVersion, bool), &'static str> {
    let mut routes = Vec::with_capacity(prefixes.len());
    let mut version = None;
    let mut churned = false;
    for chunk in prefixes.chunks(1_000) {
        let deadline = planning_request_deadline(planning_deadline);
        let (reply, rx) = oneshot::channel();
        let query = async {
            rib_tx
                .send(RibUpdate::QueryBestRoutesExact {
                    prefixes: chunk.to_vec(),
                    deadline,
                    reply,
                })
                .await
                .map_err(|_| "send_failed")?;
            rx.await
                .map_err(|_| "reply_dropped")?
                .map_err(|_| "query_failed")
        };
        let exact = tokio::time::timeout_at(deadline, query)
            .await
            .map_err(|_| "timeout")??;
        if let Some(first) = version {
            churned |= first != exact.observed_version;
        } else {
            version = Some(exact.observed_version);
        }
        routes.extend(exact.routes);
    }
    Ok((routes, version.ok_or("query_failed")?, churned))
}

async fn query_dataplane_versions(
    rib_tx: &mpsc::Sender<RibUpdate>,
    planning_deadline: tokio::time::Instant,
) -> Result<rustbgpd_rib::DataplaneVersions, &'static str> {
    let deadline = planning_request_deadline(planning_deadline);
    let (reply, rx) = oneshot::channel();
    let query = async {
        rib_tx
            .send(RibUpdate::QueryDataplaneVersions { deadline, reply })
            .await
            .map_err(|_| "send_failed")?;
        rx.await
            .map_err(|_| "reply_dropped")?
            .map_err(|_| "query_failed")
    };
    tokio::time::timeout_at(deadline, query)
        .await
        .map_err(|_| "timeout")?
}

#[cfg(test)]
async fn reconcile_once<F>(
    config: BlackholeConfig,
    rib_tx: &mpsc::Sender<RibUpdate>,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Vec<BlackholeStatus>>,
    state: &mut ReconcilerState,
) where
    F: BlackholeFib,
{
    reconcile_once_with_shutdown(
        config,
        rib_tx,
        fib,
        metrics,
        status_tx,
        state,
        &CancellationToken::new(),
    )
    .await;
}

#[expect(
    clippy::too_many_lines,
    reason = "single level-triggered reconcile pass keeps owned-status publication, install preflight, adoption claim/reap, and counter transition accounting in one auditable order"
)]
async fn reconcile_once_with_shutdown<F>(
    config: BlackholeConfig,
    rib_tx: &mpsc::Sender<RibUpdate>,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Vec<BlackholeStatus>>,
    state: &mut ReconcilerState,
    shutdown: &CancellationToken,
) where
    F: BlackholeFib,
{
    let planning_deadline = tokio::time::Instant::now() + PLANNING_TIMEOUT;
    let (mut derived, first_version, mut churned) = match tokio::select! {
        biased;
        () = shutdown.cancelled() => return,
        result = query_best_route_pages(rib_tx, config, planning_deadline) => result,
    } {
        Ok(result) => result,
        Err(reason) => {
            metrics.record_dataplane_reconcile_planning_failure("blackhole_discard", reason);
            warn!(
                actor = "blackhole_discard",
                reason,
                stage = "route_pages",
                "dataplane reconcile planning failed"
            );
            return;
        }
    };
    let provisional_desired: HashSet<Prefix> = derived
        .iter()
        .filter(|candidate| candidate.installable)
        .map(|candidate| candidate.prefix)
        .collect();
    let protected: Vec<Prefix> = state
        .owned
        .keys()
        .chain(state.adoption.pending.iter())
        .chain(state.ownership.prefixes.iter())
        .copied()
        .filter(|prefix| !provisional_desired.contains(prefix))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !protected.is_empty() {
        let (exact, exact_version, exact_churn) = match tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            result = exact_best_routes(rib_tx, protected, planning_deadline) => result,
        } {
            Ok(result) => result,
            Err(reason) => {
                metrics.record_dataplane_reconcile_planning_failure("blackhole_discard", reason);
                warn!(
                    actor = "blackhole_discard",
                    reason,
                    stage = "exact_routes",
                    "dataplane reconcile planning failed"
                );
                return;
            }
        };
        churned |= exact_churn || exact_version != first_version;
        for route in exact.into_iter().flatten() {
            if let Some(candidate) = derive_desired(config, std::slice::from_ref(&route))
                .into_iter()
                .next()
                .filter(|candidate| candidate.installable)
            {
                derived.push(candidate);
            }
        }
    }
    let seal = match tokio::select! {
        biased;
        () = shutdown.cancelled() => return,
        result = query_dataplane_versions(rib_tx, planning_deadline) => result,
    } {
        Ok(seal) => seal,
        Err(reason) => {
            metrics.record_dataplane_reconcile_planning_failure("blackhole_discard", reason);
            warn!(
                actor = "blackhole_discard",
                reason,
                stage = "version_seal",
                "dataplane reconcile planning failed"
            );
            return;
        }
    };
    churned |= seal.routes != first_version;
    let guarded_churn = churned
        && (config.max_active.is_some()
            || config.install_rate_per_minute.is_some()
            || config.install_burst.is_some());
    if !guarded_churn {
        state.limits.begin_pass();
    }
    state
        .limits
        .order(&mut derived, |candidate| candidate.prefix);
    let desired: HashSet<Prefix> = derived
        .iter()
        .filter_map(|candidate| candidate.installable.then_some(candidate.prefix))
        .collect();

    let mut statuses = Vec::with_capacity(derived.len() + state.owned.len());
    let mut current_rejected = HashSet::new();
    let mut eligible = Vec::new();

    if tokio::time::Instant::now() >= planning_deadline {
        metrics.record_dataplane_reconcile_planning_failure("blackhole_discard", "timeout");
        warn!(
            actor = "blackhole_discard",
            reason = "timeout",
            stage = "post_seal",
            "dataplane reconcile planning failed"
        );
        return;
    }

    // One kernel dump per pass replaces the previous per-candidate
    // full-table lookups: presence for every candidate, the adoption
    // sweep, and the reap all read this snapshot. Shutdown interrupts an
    // in-flight dump and retires the request socket so drain_owned starts
    // immediately on a clean socket.
    let dump = tokio::select! {
        biased;
        () = shutdown.cancelled() => {
            fib.reset_after_timeout();
            return;
        }
        result = tokio::time::timeout(BLACKHOLE_DUMP_TIMEOUT, fib.dump()) => match result {
            Ok(result) => result,
            Err(_) => Err(BlackholeFibError::Unconfirmed(format!(
                "kernel route dump timeout: reply did not arrive within {}s",
                BLACKHOLE_DUMP_TIMEOUT.as_secs()
            ))),
        },
    };
    let presences = match dump {
        Ok(entries) => presence_by_prefix(&entries),
        Err(e) => {
            metrics.record_blackhole_discard_kernel_failure("dump");
            // Without a snapshot the pass cannot tell an uncertain install
            // from an absent one, and an unconfirmed dump means the request
            // socket must be retired. Either way, no kernel request may run
            // on that evidence: removals of no-longer-desired rows wait for
            // the next successful dump.
            let kernel_unresponsive = matches!(e, BlackholeFibError::Unconfirmed(_));
            if kernel_unresponsive {
                fib.reset_after_timeout();
            }
            warn!(
                error = %e,
                kernel_unresponsive,
                "failed to dump kernel routes for BLACKHOLE reconcile; pass degraded"
            );
            degraded_pass_without_dump(metrics, status_tx, state, derived);
            return;
        }
    };

    // A request whose reply was lost keeps its receipt but is not confirmed;
    // this fresh snapshot is the first evidence that can settle it.
    settle_unconfirmed(state, &presences);

    let mut log = DiscardPassLog::default();
    if !state.adoption.swept && state.ownership.available {
        state.adoption.swept = true;
        for &prefix in &state.ownership.prefixes {
            // A row that this dump does not show can still be there.
            if state.adoption.pending.insert(prefix)
                && presences.get(&prefix) == Some(&KernelRoutePresence::Marker)
            {
                metrics.record_blackhole_discard_adopted();
                log.adopted += 1;
                debug!(
                    %prefix,
                    "adopted receipt-backed BLACKHOLE discard route from a previous daemon lifetime"
                );
            }
        }
    }
    count_missed_rows(state, &presences, &desired, &mut log);

    let mut kernel_unresponsive = withdraw_undesired(
        fib,
        metrics,
        state,
        &desired,
        &mut statuses,
        shutdown,
        &mut log,
    )
    .await;

    for candidate in derived {
        if !candidate.installable {
            let rejected_key = RejectedBlackhole {
                prefix: candidate.prefix,
                reason: candidate.reason,
            };
            current_rejected.insert(rejected_key);
            if !state.rejected.contains(&rejected_key) {
                metrics.record_blackhole_discard_rejected(candidate.reason);
            }
            statuses.push(BlackholeStatus {
                prefix: candidate.prefix,
                peer: candidate.route.peer.addr(),
                peer_interface: candidate.route.peer_interface(),
                state: BlackholeState::Rejected,
                reason: candidate.reason.to_string(),
            });
            continue;
        }

        if !state.ownership.available {
            statuses.push(BlackholeStatus {
                prefix: candidate.prefix,
                peer: candidate.route.peer.addr(),
                peer_interface: candidate.route.peer_interface(),
                state: BlackholeState::Failed,
                reason: "ownership_state_unavailable".to_string(),
            });
            continue;
        }

        let presence = presences
            .get(&candidate.prefix)
            .copied()
            .unwrap_or(KernelRoutePresence::Absent);

        if state.owned.contains_key(&candidate.prefix) {
            match presence {
                KernelRoutePresence::Marker => {
                    // The best route can move to another source while the
                    // discard stays installed; keep the retained source
                    // current so a later failed removal names it.
                    let source = OwnedBlackhole {
                        peer: candidate.route.peer.addr(),
                        peer_interface: candidate.route.peer_interface(),
                    };
                    statuses.push(BlackholeStatus {
                        prefix: candidate.prefix,
                        peer: source.peer,
                        peer_interface: source.peer_interface.clone(),
                        state: BlackholeState::Installed,
                        reason: "owned".to_string(),
                    });
                    if let Some(retained) = state.owned.get_mut(&candidate.prefix) {
                        *retained = source;
                    }
                    continue;
                }
                KernelRoutePresence::Absent => {
                    log.missing
                        .get_or_insert((candidate.prefix, candidate.route.peer.addr(), 0))
                        .2 += 1;
                    debug!(prefix = %candidate.prefix, peer = %candidate.route.peer,
                        "daemon-owned BLACKHOLE discard route is missing from the kernel dump; reinstalling");
                }
                KernelRoutePresence::Foreign => {}
            }
        }

        match presence {
            KernelRoutePresence::Marker => {
                if !state.ownership.prefixes.contains(&candidate.prefix) {
                    statuses.push(BlackholeStatus {
                        prefix: candidate.prefix,
                        peer: candidate.route.peer.addr(),
                        peer_interface: candidate.route.peer_interface(),
                        state: BlackholeState::Failed,
                        reason: "foreign_route_exists".to_string(),
                    });
                    continue;
                }
                state.adoption.pending.remove(&candidate.prefix);
                debug_assert!(!state.adoption.pending.contains(&candidate.prefix));
                state.owned.insert(
                    candidate.prefix,
                    OwnedBlackhole {
                        peer: candidate.route.peer.addr(),
                        peer_interface: candidate.route.peer_interface(),
                    },
                );
                log.claimed += 1;
                debug!(
                    prefix = %candidate.prefix,
                    peer = %candidate.route.peer,
                    "claimed adopted BLACKHOLE discard route for desired prefix"
                );
                statuses.push(BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Installed,
                    reason: "adopted".to_string(),
                });
                continue;
            }
            KernelRoutePresence::Foreign => {
                statuses.push(BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Failed,
                    reason: "foreign_route_exists".to_string(),
                });
                continue;
            }
            KernelRoutePresence::Absent => {
                // Install at once, but keep the receipt of the missing row:
                // the kernel refuses the install if that row is still there.
                if state.ownership.prefixes.contains(&candidate.prefix) {
                    state.owned.insert(
                        candidate.prefix,
                        OwnedBlackhole {
                            peer: candidate.route.peer.addr(),
                            peer_interface: candidate.route.peer_interface(),
                        },
                    );
                }
                state.adoption.pending.remove(&candidate.prefix);
            }
        }

        if guarded_churn {
            statuses.push(BlackholeStatus {
                prefix: candidate.prefix,
                peer: candidate.route.peer.addr(),
                peer_interface: candidate.route.peer_interface(),
                state: BlackholeState::Rejected,
                reason: "route_churn_deferred".to_string(),
            });
            continue;
        }
        eligible.push(candidate);
    }

    if shutdown.is_cancelled() {
        state.ownership.flush();
        log.emit();
        return;
    }
    if kernel_unresponsive {
        // The withdrawal retired the request socket, so no install may run.
        // Surface the candidates the pass would otherwise silently omit.
        for candidate in eligible {
            statuses.push(BlackholeStatus {
                prefix: candidate.prefix,
                peer: candidate.route.peer.addr(),
                peer_interface: candidate.route.peer_interface(),
                state: BlackholeState::Failed,
                reason: "kernel_unresponsive".to_string(),
            });
        }
    } else {
        kernel_unresponsive = install_eligible(
            fib,
            metrics,
            state,
            eligible,
            &mut statuses,
            &mut current_rejected,
            shutdown,
            status_tx,
            &mut log,
        )
        .await;
        // An install that did not succeed says nothing about the old row.
        state.ownership.prefixes.extend(state.missed.keys());
    }
    if !kernel_unresponsive && !shutdown.is_cancelled() {
        reap_or_report_adopted(
            fib,
            metrics,
            &state.owned,
            &mut state.adoption,
            &mut state.ownership,
            &desired,
            &presences,
            &mut state.unconfirmed,
            &mut statuses,
            shutdown,
            &mut log,
        )
        .await;
    }

    // Drop unattempted prefixes from the batch receipt. A process stop
    // before this flush, or a failed flush, can leave them on disk; restart
    // cannot distinguish another writer's matching discard at such a prefix.
    state.ownership.flush();
    log.emit();
    state.rejected = current_rejected;
    metrics.set_blackhole_discard_active(state.active_count());
    statuses.sort_by_key(|status| status.prefix);
    status_tx.send_replace(statuses);
}

/// Settle the one request whose acknowledgement was lost, now that a fresh
/// snapshot exists: an install becomes an owned row, and a delete leaves the
/// row owned. If the snapshot does not show the row, [`count_missed_rows`]
/// decides, as for any other owned row.
fn settle_unconfirmed(
    state: &mut ReconcilerState,
    presences: &HashMap<Prefix, KernelRoutePresence>,
) {
    let Some(pending) = state.unconfirmed.take() else {
        return;
    };
    info!(
        prefix = %pending.prefix(),
        presence = ?presences.get(&pending.prefix()),
        "fresh kernel snapshot settles an unacknowledged BLACKHOLE request"
    );
    if let UnconfirmedRequest::Install(prefix, source) = pending {
        state.owned.insert(prefix, source);
    }
}

/// Track the receipted rows that a complete dump did not show, and release the
/// ones that count as gone. A foreign row at the prefix proves no more than an
/// empty place: the dump can leave out our row beside it.
///
/// A wanted prefix without any row is not counted. Its install in this pass
/// tells whether the row is gone.
fn count_missed_rows(
    state: &mut ReconcilerState,
    presences: &HashMap<Prefix, KernelRoutePresence>,
    desired: &HashSet<Prefix>,
    log: &mut DiscardPassLog,
) {
    let mut missed = std::mem::take(&mut state.missed);
    if !state.ownership.available {
        return;
    }
    let now = tokio::time::Instant::now();
    for prefix in state.ownership.prefixes.clone() {
        let foreign = match presences.get(&prefix) {
            Some(KernelRoutePresence::Marker) => continue,
            Some(KernelRoutePresence::Foreign) => true,
            Some(KernelRoutePresence::Absent) | None => false,
        };
        let mut row = missed.remove(&prefix).unwrap_or(MissedRow {
            misses: 0,
            counted_at: now,
        });
        if !foreign && desired.contains(&prefix) {
            row.misses = 0;
        } else if row.misses == 0 || now >= row.counted_at + MISS_SPACING {
            row.misses += 1;
            row.counted_at = now;
        }
        if row.misses < MAX_MISSES {
            state.missed.insert(prefix, row);
            continue;
        }
        state.ownership.remove(prefix);
        state.owned.remove(&prefix);
        state.adoption.pending.remove(&prefix);
        log.released += 1;
        log.gone[usize::from(foreign)].get_or_insert((prefix, 0)).1 += 1;
        debug!(%prefix, foreign, dumps = MAX_MISSES,
            "BLACKHOLE discard route is gone from the kernel; releasing ownership without delete");
    }
}

/// Status reason for an install refused because the receipt could not be
/// written ahead of it; the next pass retries.
const RECEIPT_WRITE_FAILED: &str = "receipt_write_failed";

/// Report a candidate the install limits refused this pass.
fn reject_for_limit(
    state: &ReconcilerState,
    metrics: &BgpMetrics,
    statuses: &mut Vec<BlackholeStatus>,
    current_rejected: &mut HashSet<RejectedBlackhole>,
    candidate: &Candidate,
    reason: &'static str,
) {
    let rejected_key = RejectedBlackhole {
        prefix: candidate.prefix,
        reason,
    };
    current_rejected.insert(rejected_key);
    if !state.rejected.contains(&rejected_key) {
        metrics.record_blackhole_discard_rejected(reason);
    }
    statuses.push(BlackholeStatus {
        prefix: candidate.prefix,
        peer: candidate.route.peer.addr(),
        peer_interface: candidate.route.peer_interface(),
        state: BlackholeState::Rejected,
        reason: reason.to_string(),
    });
}

/// Await one kernel install under the shared request deadline. A deadline is
/// an unconfirmed outcome, never a success: the caller retires the request
/// socket and issues no further kernel work this pass.
async fn install_with_deadline<F>(fib: &mut F, prefix: Prefix) -> Result<(), BlackholeFibError>
where
    F: BlackholeFib,
{
    match tokio::time::timeout(BLACKHOLE_REQUEST_TIMEOUT, fib.install(prefix)).await {
        Ok(result) => result,
        Err(_) => Err(BlackholeFibError::Unconfirmed(format!(
            "kernel route add timeout: reply did not arrive within {}s",
            BLACKHOLE_REQUEST_TIMEOUT.as_secs()
        ))),
    }
}

/// [`install_with_deadline`] for one kernel delete, additionally capped by
/// the shared shutdown deadline when present.
async fn remove_with_deadline<F>(
    fib: &mut F,
    prefix: Prefix,
    deadline: Option<tokio::time::Instant>,
) -> Result<(), BlackholeFibError>
where
    F: BlackholeFib,
{
    let request_deadline = tokio::time::Instant::now() + BLACKHOLE_REQUEST_TIMEOUT;
    let request_deadline = deadline.map_or(request_deadline, |limit| request_deadline.min(limit));
    match tokio::time::timeout_at(request_deadline, fib.remove(prefix)).await {
        Ok(result) => result,
        Err(_) => Err(BlackholeFibError::Unconfirmed(
            "kernel route del timeout: reply did not arrive within the request deadline"
                .to_string(),
        )),
    }
}

/// Install the pass's eligible candidates. The receipt names them first,
/// in one write, so it is a superset of the kernel rows the actor owns at
/// every instant: a crash after any install leaves a receipt that adopts
/// the row. The pass's closing flush drops every candidate that was not
/// installed.
///
/// Only candidates that could be installed are written ahead: as many as
/// the active cap still allows, and no more than the receipt can hold, in
/// admission order. A prefix that the receipt names already has its place
/// under both. The rest are refused as `active_limit_exceeded` and retried
/// next pass, which is also when a slot freed by a failed install is used.
#[expect(
    clippy::too_many_lines,
    reason = "write-ahead bound, admission, shutdown cancellation and install outcomes stay in one ordered pass"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "install outcomes need the previous status for repeat suppression and the pass log"
)]
async fn install_eligible<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    state: &mut ReconcilerState,
    candidates: Vec<Candidate>,
    statuses: &mut Vec<BlackholeStatus>,
    current_rejected: &mut HashSet<RejectedBlackhole>,
    shutdown: &CancellationToken,
    status_tx: &watch::Sender<Vec<BlackholeStatus>>,
    log: &mut DiscardPassLog,
) -> bool
where
    F: BlackholeFib,
{
    let receipt_room = owned_state::MAX_PREFIXES.saturating_sub(state.ownership.prefixes.len());
    let mut room = state
        .limits
        .headroom(state.held_count())
        .map_or(receipt_room, |headroom| headroom.min(receipt_room));
    let mut eligible = Vec::new();
    for candidate in candidates {
        let new_row = usize::from(!state.ownership.prefixes.contains(&candidate.prefix));
        if new_row <= room {
            room -= new_row;
            eligible.push(candidate);
        } else {
            reject_for_limit(
                state,
                metrics,
                statuses,
                current_rejected,
                &candidate,
                "active_limit_exceeded",
            );
        }
    }
    if eligible.is_empty() {
        return false;
    }
    state
        .ownership
        .prefixes
        .extend(eligible.iter().map(|candidate| candidate.prefix));
    if !state.ownership.flush_verified() {
        let reason = if state.ownership.available {
            RECEIPT_WRITE_FAILED
        } else {
            "ownership_state_unavailable"
        };
        for candidate in eligible {
            state.ownership.prefixes.remove(&candidate.prefix);
            statuses.push(BlackholeStatus {
                prefix: candidate.prefix,
                peer: candidate.route.peer.addr(),
                peer_interface: candidate.route.peer_interface(),
                state: BlackholeState::Failed,
                reason: reason.to_string(),
            });
        }
        return false;
    }
    let mut candidates = eligible.into_iter();
    while let Some(candidate) = candidates.next() {
        if shutdown.is_cancelled() {
            state.ownership.prefixes.remove(&candidate.prefix);
            for unsent in candidates {
                state.ownership.prefixes.remove(&unsent.prefix);
            }
            return false;
        }
        // A missing row takes its own slot again, also above the cap.
        let held = if state.owned.contains_key(&candidate.prefix) {
            0
        } else {
            state.held_count()
        };
        if let Err(reason) = state.limits.admit(held, tokio::time::Instant::now()) {
            state.ownership.prefixes.remove(&candidate.prefix);
            reject_for_limit(
                state,
                metrics,
                statuses,
                current_rejected,
                &candidate,
                reason,
            );
            continue;
        }

        state.limits.attempted(candidate.prefix);
        match install_with_deadline(fib, candidate.prefix).await {
            Ok(()) => {
                debug_assert!(!state.adoption.pending.contains(&candidate.prefix));
                state.owned.insert(
                    candidate.prefix,
                    OwnedBlackhole {
                        peer: candidate.route.peer.addr(),
                        peer_interface: candidate.route.peer_interface(),
                    },
                );
                state.missed.remove(&candidate.prefix);
                metrics.record_blackhole_discard_installed();
                log.installed += 1;
                debug!(
                    prefix = %candidate.prefix,
                    peer = %candidate.route.peer,
                    "installed BLACKHOLE discard route"
                );
                statuses.push(BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Installed,
                    reason: "installed".to_string(),
                });
            }
            Err(BlackholeFibError::Known(e)) => {
                state.ownership.prefixes.remove(&candidate.prefix);
                metrics.record_blackhole_discard_kernel_failure("install");
                debug!(prefix = %candidate.prefix, peer = %candidate.route.peer, error = %e,
                    "failed to install BLACKHOLE discard route");
                log.install_failed(&candidate, &e, &status_tx.borrow());
                statuses.push(BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Failed,
                    reason: e,
                });
            }
            Err(BlackholeFibError::Unconfirmed(e)) => {
                // The request may have taken effect. Keep the write-ahead
                // receipt for the next fresh dump to settle, but stop the
                // pass: the request socket is retired, so every further
                // request would wait out its own deadline.
                fib.reset_after_timeout();
                state.unconfirmed = Some(UnconfirmedRequest::Install(
                    candidate.prefix,
                    OwnedBlackhole {
                        peer: candidate.route.peer.addr(),
                        peer_interface: candidate.route.peer_interface(),
                    },
                ));
                metrics.record_blackhole_discard_kernel_failure("install");
                warn!(
                    prefix = %candidate.prefix,
                    peer = %candidate.route.peer,
                    error = %e,
                    "BLACKHOLE discard install outcome is unknown; stopping kernel work for this pass"
                );
                statuses.push(BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Failed,
                    reason: "install_unknown".to_string(),
                });
                for unsent in candidates {
                    // Never sent, so the kernel cannot have applied it. Drop
                    // it from the write-ahead receipt rather than leaving it
                    // for a snapshot that would only find it absent.
                    state.ownership.prefixes.remove(&unsent.prefix);
                    statuses.push(BlackholeStatus {
                        prefix: unsent.prefix,
                        peer: unsent.route.peer.addr(),
                        peer_interface: unsent.route.peer_interface(),
                        state: BlackholeState::Failed,
                        reason: "kernel_unresponsive".to_string(),
                    });
                }
                return true;
            }
        }
    }
    false
}

/// Remove owned rows no longer desired, reporting failed removals. Only a row
/// that the pass's dump showed may be deleted: Linux IPv6 can apply the delete
/// to another program's row.
async fn withdraw_undesired<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    state: &mut ReconcilerState,
    desired: &HashSet<Prefix>,
    statuses: &mut Vec<BlackholeStatus>,
    shutdown: &CancellationToken,
    log: &mut DiscardPassLog,
) -> bool
where
    F: BlackholeFib,
{
    let mut to_remove = Vec::new();
    for (&prefix, installed) in &state.owned {
        if desired.contains(&prefix) {
            continue;
        }
        if !state.missed.contains_key(&prefix) {
            to_remove.push(prefix);
            continue;
        }
        statuses.push(BlackholeStatus {
            prefix,
            peer: installed.peer,
            peer_interface: installed.peer_interface.clone(),
            state: BlackholeState::Failed,
            reason: "remove_deferred".to_string(),
        });
    }
    if to_remove.is_empty() {
        return false;
    }
    let mut kernel_unresponsive = false;
    let (removals, unconfirmed) = remove_then_release(
        fib,
        metrics,
        &mut state.ownership,
        to_remove,
        Some(shutdown),
        log,
    )
    .await;
    if let Some(prefix) = unconfirmed {
        state.unconfirmed = Some(UnconfirmedRequest::Remove(prefix));
    }
    for (prefix, removal) in removals {
        match removal {
            Removal::Removed => {
                state.owned.remove(&prefix);
                metrics.record_blackhole_discard_withdrawn();
                log.removed += 1;
                debug!(%prefix, "removed BLACKHOLE discard route");
            }
            Removal::KernelFailed => {
                let installed = &state.owned[&prefix];
                statuses.push(BlackholeStatus {
                    prefix,
                    peer: installed.peer,
                    peer_interface: installed.peer_interface.clone(),
                    state: BlackholeState::Failed,
                    reason: "remove_failed".to_string(),
                });
            }
            Removal::Unknown => {
                kernel_unresponsive = true;
                let installed = &state.owned[&prefix];
                statuses.push(BlackholeStatus {
                    prefix,
                    peer: installed.peer,
                    peer_interface: installed.peer_interface.clone(),
                    state: BlackholeState::Failed,
                    reason: "remove_unknown".to_string(),
                });
            }
            Removal::Unresponsive => {
                kernel_unresponsive = true;
                let installed = &state.owned[&prefix];
                statuses.push(BlackholeStatus {
                    prefix,
                    peer: installed.peer,
                    peer_interface: installed.peer_interface.clone(),
                    state: BlackholeState::Failed,
                    reason: "kernel_unresponsive".to_string(),
                });
            }
            Removal::OwnershipUnavailable => {
                let installed = &state.owned[&prefix];
                statuses.push(BlackholeStatus {
                    prefix,
                    peer: installed.peer,
                    peer_interface: installed.peer_interface.clone(),
                    state: BlackholeState::Failed,
                    reason: "ownership_state_unavailable".to_string(),
                });
            }
        }
    }
    kernel_unresponsive
}

enum Removal {
    Removed,
    KernelFailed,
    /// The request may have reached the kernel but no confirmation
    /// arrived. Ownership and its receipt are retained for the next fresh
    /// dump to settle.
    Unknown,
    /// Not attempted because an earlier request in this pass retired the
    /// request socket or the shutdown deadline left no time to verify the
    /// receipt; ownership and the receipt are unchanged.
    Unresponsive,
    OwnershipUnavailable,
}

/// Delete the kernel rows for `prefixes`, then drop the deleted ones from
/// the receipt in one write. The receipt keeps naming a row until it is
/// gone, so a crash between the two leaves a receipted prefix with no row,
/// which the next start forgets. A failed delete keeps the prefix owned.
async fn remove_then_release<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    ownership: &mut OwnershipState,
    prefixes: Vec<Prefix>,
    shutdown: Option<&CancellationToken>,
    log: &mut DiscardPassLog,
) -> (Vec<(Prefix, Removal)>, Option<Prefix>)
where
    F: BlackholeFib,
{
    remove_then_release_until(fib, metrics, ownership, prefixes, shutdown, None, log).await
}

/// [`remove_then_release`] for shutdown cleanup, capped by one absolute
/// deadline shared across the whole drain.
async fn remove_then_release_with_deadline<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    ownership: &mut OwnershipState,
    prefixes: Vec<Prefix>,
    deadline: tokio::time::Instant,
    log: &mut DiscardPassLog,
) -> (Vec<(Prefix, Removal)>, Option<Prefix>)
where
    F: BlackholeFib,
{
    remove_then_release_until(fib, metrics, ownership, prefixes, None, Some(deadline), log).await
}

async fn remove_then_release_until<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    ownership: &mut OwnershipState,
    prefixes: Vec<Prefix>,
    shutdown: Option<&CancellationToken>,
    deadline: Option<tokio::time::Instant>,
    log: &mut DiscardPassLog,
) -> (Vec<(Prefix, Removal)>, Option<Prefix>)
where
    F: BlackholeFib,
{
    if prefixes.is_empty() {
        return (Vec::new(), None);
    }
    if !ownership.available {
        return (
            prefixes
                .into_iter()
                .map(|prefix| (prefix, Removal::OwnershipUnavailable))
                .collect(),
            None,
        );
    }
    if !ensure_receipts_present(ownership, &prefixes) {
        return (
            prefixes
                .into_iter()
                .map(|prefix| (prefix, Removal::OwnershipUnavailable))
                .collect(),
            None,
        );
    }
    if !receipt_io_fits_before(deadline) {
        warn!(
            "BLACKHOLE shutdown deadline left too little time to verify the ownership receipt; keeping the previous receipt"
        );
        return (
            prefixes
                .into_iter()
                .map(|prefix| (prefix, Removal::Unresponsive))
                .collect(),
            None,
        );
    }
    if !ownership.verify_authority() {
        warn!("BLACKHOLE ownership authority lost; refusing destructive batch");
        return (
            prefixes
                .into_iter()
                .map(|prefix| (prefix, Removal::OwnershipUnavailable))
                .collect(),
            None,
        );
    }
    let mut removals = Vec::with_capacity(prefixes.len());
    let mut unconfirmed = None;
    let mut pending = prefixes.into_iter();
    while let Some(prefix) = pending.next() {
        if shutdown.is_some_and(CancellationToken::is_cancelled)
            || deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            break;
        }
        let removal = match remove_with_deadline(fib, prefix, deadline).await {
            Ok(()) => {
                ownership.remove(prefix);
                Removal::Removed
            }
            Err(BlackholeFibError::Known(error)) => {
                metrics.record_blackhole_discard_kernel_failure("remove");
                debug!(%prefix, %error, "failed to remove BLACKHOLE discard route; keeping it owned");
                log.failed_removes.entry(error).or_insert((prefix, 0)).1 += 1;
                Removal::KernelFailed
            }
            Err(BlackholeFibError::Unconfirmed(error)) => {
                // The delete may have taken effect. Keep the prefix owned and
                // receipted for the next dump to settle, retire the request
                // socket, and stop: each further delete would wait out its
                // own deadline against a connection with no reply stream.
                fib.reset_after_timeout();
                metrics.record_blackhole_discard_kernel_failure("remove");
                warn!(
                    %prefix,
                    %error,
                    "BLACKHOLE discard remove outcome is unknown; keeping it owned and stopping kernel work"
                );
                removals.push((prefix, Removal::Unknown));
                unconfirmed = Some(prefix);
                removals.extend(pending.map(|prefix| (prefix, Removal::Unresponsive)));
                break;
            }
        };
        removals.push((prefix, removal));
    }
    if receipt_io_fits_before(deadline) {
        ownership.flush();
    } else {
        warn!(
            "BLACKHOLE shutdown deadline left too little time to publish the ownership receipt; keeping the previous receipt"
        );
    }
    (removals, unconfirmed)
}

/// Receipt verification and publication are synchronous filesystem calls,
/// including `sync_all`, and cannot be cancelled or interrupted once started.
/// Start neither unless at least one per-delete request bound remains before
/// the shutdown deadline. Skipping verification keeps the owned rows and the
/// previous receipt untouched; skipping publication leaves the previous
/// receipt naming already-deleted rows, which restart reconciles by marker.
fn receipt_io_fits_before(deadline: Option<tokio::time::Instant>) -> bool {
    deadline.is_none_or(|deadline| {
        deadline
            .checked_duration_since(tokio::time::Instant::now())
            .is_some_and(|remaining| remaining >= BLACKHOLE_REQUEST_TIMEOUT)
    })
}

fn ensure_receipts_present(ownership: &mut OwnershipState, prefixes: &[Prefix]) -> bool {
    if let Some(prefix) = prefixes
        .iter()
        .find(|prefix| !ownership.prefixes.contains(prefix))
    {
        warn!(%prefix, reason = "receipt lacks owned prefix", "BLACKHOLE ownership disabled");
        ownership.available = false;
        return false;
    }
    true
}

/// Reap adopted-but-unclaimed rows after the deferral, or surface them
/// as pending so a crash leftover is never invisible to the status
/// surfaces while it keeps discarding traffic.
#[expect(
    clippy::too_many_arguments,
    reason = "ownership inputs keep the reap order explicit"
)]
async fn reap_or_report_adopted<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    owned: &HashMap<Prefix, OwnedBlackhole>,
    adoption: &mut AdoptionSweep,
    ownership: &mut OwnershipState,
    desired: &HashSet<Prefix>,
    presences: &HashMap<Prefix, KernelRoutePresence>,
    unconfirmed: &mut Option<UnconfirmedRequest>,
    statuses: &mut Vec<BlackholeStatus>,
    shutdown: &CancellationToken,
    log: &mut DiscardPassLog,
) where
    F: BlackholeFib,
{
    if adoption.pending.is_empty() {
        return;
    }
    let mut adopted = Vec::new();
    if !ownership.available {
        for &prefix in &adoption.pending {
            if desired.contains(&prefix) || owned.contains_key(&prefix) {
                continue;
            }
            adopted.push(adopted_failure_status(
                prefix,
                "ownership_state_unavailable",
            ));
        }
        replace_statuses(statuses, adopted);
        return;
    }
    let reapable = tokio::time::Instant::now() >= adoption.reap_after;
    let mut reap = Vec::new();
    for prefix in adoption.pending.clone() {
        if owned.contains_key(&prefix) {
            adoption.pending.remove(&prefix);
            continue;
        }
        if desired.contains(&prefix) {
            continue;
        }
        // The row can still be there, so say that it waits for a later dump.
        if presences.get(&prefix) != Some(&KernelRoutePresence::Marker) {
            adopted.push(adopted_failure_status(prefix, "remove_deferred"));
            continue;
        }
        if !reapable {
            adopted.push(BlackholeStatus {
                prefix,
                peer: unspecified_peer(prefix),
                peer_interface: None,
                state: BlackholeState::Installed,
                reason: "adopted_pending_reap".to_string(),
            });
            continue;
        }
        reap.push(prefix);
    }
    let (removals, unknown) =
        remove_then_release(fib, metrics, ownership, reap, Some(shutdown), log).await;
    if let Some(prefix) = unknown {
        *unconfirmed = Some(UnconfirmedRequest::Remove(prefix));
    }
    for (prefix, removal) in removals {
        match removal {
            Removal::Removed => {
                adoption.pending.remove(&prefix);
                metrics.record_blackhole_discard_reaped();
                log.reaped += 1;
                debug!(
                    %prefix,
                    "reaped adopted BLACKHOLE discard route that no BGP route re-claimed"
                );
            }
            Removal::KernelFailed => {
                adopted.push(adopted_failure_status(prefix, "reap_failed"));
            }
            Removal::Unknown => {
                adopted.push(adopted_failure_status(prefix, "remove_unknown"));
            }
            Removal::Unresponsive => {
                adopted.push(adopted_failure_status(prefix, "kernel_unresponsive"));
            }
            Removal::OwnershipUnavailable => {
                adopted.push(adopted_failure_status(
                    prefix,
                    "ownership_state_unavailable",
                ));
            }
        }
    }
    replace_statuses(statuses, adopted);
}

fn adopted_failure_status(prefix: Prefix, reason: &str) -> BlackholeStatus {
    BlackholeStatus {
        prefix,
        peer: unspecified_peer(prefix),
        peer_interface: None,
        state: BlackholeState::Failed,
        reason: reason.to_string(),
    }
}

/// Add the rows of `new`, in place of any earlier row for the same prefix.
fn replace_statuses(statuses: &mut Vec<BlackholeStatus>, new: Vec<BlackholeStatus>) {
    let replaced: HashSet<Prefix> = new.iter().map(|status| status.prefix).collect();
    statuses.retain(|status| {
        #[cfg(test)]
        tests::STATUS_ROWS_READ.set(tests::STATUS_ROWS_READ.get() + 1);
        !replaced.contains(&status.prefix)
    });
    statuses.extend(new);
}

/// Adopted rows have no announcing peer; status rows use the
/// family-matching unspecified address.
fn unspecified_peer(prefix: Prefix) -> IpAddr {
    match prefix {
        Prefix::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        Prefix::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

/// Fallback pass when the kernel dump failed. Without fresh presence evidence,
/// no kernel install, claim, reap, or removal may run (Linux IPv6
/// `RTM_DELROUTE` ignores `RTN_BLACKHOLE` and would delete a foreign unicast
/// `proto bgp` route at metric 1024). Removals wait for the next successful
/// dump, and every installable candidate plus every retained undesired owned
/// or pending adopted row is surfaced as degraded.
fn degraded_pass_without_dump(
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Vec<BlackholeStatus>>,
    state: &mut ReconcilerState,
    derived: Vec<Candidate>,
) {
    let mut statuses: HashMap<Prefix, BlackholeStatus> =
        HashMap::with_capacity(derived.len() + state.owned.len() + state.adoption.pending.len());
    let mut current_rejected = HashSet::new();
    let mut desired_installable = HashSet::new();
    let degraded_reason = if state.ownership.available {
        "dump_failed"
    } else {
        "ownership_state_unavailable"
    };

    for candidate in derived {
        if candidate.installable {
            desired_installable.insert(candidate.prefix);
            statuses.insert(
                candidate.prefix,
                BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Failed,
                    reason: degraded_reason.to_string(),
                },
            );
        } else {
            let rejected_key = RejectedBlackhole {
                prefix: candidate.prefix,
                reason: candidate.reason,
            };
            current_rejected.insert(rejected_key);
            if !state.rejected.contains(&rejected_key) {
                metrics.record_blackhole_discard_rejected(candidate.reason);
            }
            statuses.insert(
                candidate.prefix,
                BlackholeStatus {
                    prefix: candidate.prefix,
                    peer: candidate.route.peer.addr(),
                    peer_interface: candidate.route.peer_interface(),
                    state: BlackholeState::Rejected,
                    reason: candidate.reason.to_string(),
                },
            );
        }
    }

    for (&prefix, installed) in &state.owned {
        if !desired_installable.contains(&prefix) {
            statuses.insert(
                prefix,
                BlackholeStatus {
                    prefix,
                    peer: installed.peer,
                    peer_interface: installed.peer_interface.clone(),
                    state: BlackholeState::Failed,
                    reason: degraded_reason.to_string(),
                },
            );
        }
    }
    for &prefix in &state.adoption.pending {
        if !desired_installable.contains(&prefix) && !state.owned.contains_key(&prefix) {
            statuses.insert(
                prefix,
                BlackholeStatus {
                    prefix,
                    peer: unspecified_peer(prefix),
                    peer_interface: None,
                    state: BlackholeState::Failed,
                    reason: degraded_reason.to_string(),
                },
            );
        }
    }
    if let Some(UnconfirmedRequest::Install(prefix, source)) = &state.unconfirmed {
        statuses.insert(
            *prefix,
            BlackholeStatus {
                prefix: *prefix,
                peer: source.peer,
                peer_interface: source.peer_interface.clone(),
                state: BlackholeState::Failed,
                reason: "install_unknown".to_string(),
            },
        );
    }

    state.rejected = current_rejected;
    metrics.set_blackhole_discard_active(state.active_count());
    let mut statuses: Vec<BlackholeStatus> = statuses.into_values().collect();
    statuses.sort_by_key(|status| status.prefix);
    status_tx.send_replace(statuses);
}

#[cfg(test)]
async fn drain_owned<F>(fib: &mut F, metrics: &BgpMetrics, state: &mut ReconcilerState)
where
    F: BlackholeFib,
{
    let deadline = tokio::time::Instant::now() + SHUTDOWN_CLEANUP_TIMEOUT;
    drain_owned_until(fib, metrics, state, deadline).await;
}

/// Shutdown cleanup under one absolute deadline. A kernel dump gates every
/// delete; if it fails or the deadline expires, every remaining row stays
/// receipted. A row that no dump shows stays receipted too, and the next start
/// reads the kernel again.
async fn drain_owned_until<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    state: &mut ReconcilerState,
    deadline: tokio::time::Instant,
) where
    F: BlackholeFib,
{
    let mut log = DiscardPassLog::default();
    for dumps in 1..=SHUTDOWN_DUMPS {
        if drain_shown(fib, metrics, state, deadline, &mut log).await {
            break;
        }
        if dumps < SHUTDOWN_DUMPS {
            let next = tokio::time::Instant::now() + SHUTDOWN_DUMP_PAUSE;
            tokio::time::sleep_until(next.min(deadline)).await;
        }
    }
    log.emit();
    metrics.set_blackhole_discard_active(state.active_count());
}

/// Delete the owned rows that one dump shows. Returns false if another dump
/// can help: this one was complete, but it left out an owned row.
async fn drain_shown<F>(
    fib: &mut F,
    metrics: &BgpMetrics,
    state: &mut ReconcilerState,
    deadline: tokio::time::Instant,
    log: &mut DiscardPassLog,
) -> bool
where
    F: BlackholeFib,
{
    // A delete whose outcome is unknown must be settled by a fresh snapshot,
    // not retried at shutdown: a retry could clear the receipt for a row the
    // first request already removed.
    let unconfirmed = state.unconfirmed.as_ref().map(UnconfirmedRequest::prefix);
    let mut owned: Vec<Prefix> = state
        .owned
        .keys()
        .copied()
        .filter(|prefix| Some(*prefix) != unconfirmed)
        .collect();
    owned.sort_unstable();
    if owned.is_empty() {
        return true;
    }
    if tokio::time::Instant::now() >= deadline {
        warn!(
            remaining_routes = owned.len(),
            "no BLACKHOLE shutdown drain budget left; keeping owned receipts"
        );
        return true;
    }

    let dump = match tokio::time::timeout_at(deadline, fib.dump()).await {
        Ok(result) => result,
        Err(_) => Err(BlackholeFibError::Unconfirmed(
            "kernel route dump timeout: reply did not arrive within the shutdown deadline"
                .to_string(),
        )),
    };
    let presences = match dump {
        Ok(entries) => presence_by_prefix(&entries),
        Err(error) => {
            metrics.record_blackhole_discard_kernel_failure("dump");
            if matches!(error, BlackholeFibError::Unconfirmed(_)) {
                fib.reset_after_timeout();
            }
            warn!(
                %error,
                remaining_routes = owned.len(),
                "failed to dump kernel routes before BLACKHOLE shutdown drain; keeping owned receipts"
            );
            return true;
        }
    };
    let (shown, missing): (Vec<_>, Vec<_>) = owned
        .into_iter()
        .partition(|prefix| presences.get(prefix) == Some(&KernelRoutePresence::Marker));
    if !missing.is_empty() {
        info!(
            missing_routes = missing.len(),
            "the shutdown dump does not show every BLACKHOLE discard route; keeping the receipts of the missing ones"
        );
    }
    let (removals, unknown) =
        remove_then_release_with_deadline(fib, metrics, &mut state.ownership, shown, deadline, log)
            .await;
    let finished = missing.is_empty() || unknown.is_some();
    if let Some(prefix) = unknown {
        state.unconfirmed = Some(UnconfirmedRequest::Remove(prefix));
    }
    for (prefix, removal) in removals {
        if matches!(removal, Removal::Removed) {
            state.owned.remove(&prefix);
            state.missed.remove(&prefix);
            metrics.record_blackhole_discard_withdrawn();
            log.removed += 1;
            debug!(%prefix, "removed BLACKHOLE discard route");
        }
    }
    finished
}

#[derive(Debug)]
struct Candidate {
    prefix: Prefix,
    route: Route,
    installable: bool,
    reason: &'static str,
}

fn derive_desired(config: BlackholeConfig, routes: &[Route]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for route in routes {
        if !has_blackhole_community(route) {
            continue;
        }
        let mut installable = true;
        let mut reason = "eligible";
        if route.origin_type != RouteOrigin::Ebgp {
            installable = false;
            reason = "not_ebgp";
        } else if !config.allow_broad_prefixes && !is_host_prefix(route.prefix) {
            installable = false;
            reason = "broad_prefix";
        }
        out.push(Candidate {
            prefix: route.prefix,
            route: route.clone(),
            installable,
            reason,
        });
    }
    out
}

fn has_blackhole_community(route: &Route) -> bool {
    route.attributes.iter().any(|attr| {
        attr.communities()
            .is_some_and(|values| values.contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE))
    })
}

fn is_host_prefix(prefix: Prefix) -> bool {
    match prefix {
        Prefix::V4(p) => p.len == 32,
        Prefix::V6(p) => p.len == 128,
    }
}

/// Why one kernel discard request did not succeed. `Unconfirmed` may still
/// have taken effect, so its write-ahead receipt survives until a fresh dump
/// settles the row; `Known` definitely did not.
#[derive(Debug)]
enum BlackholeFibError {
    /// No confirmation arrived: the reply stream ended without a positive
    /// acknowledgement, or a dump ended without its `NLMSG_DONE`.
    Unconfirmed(String),
    /// The kernel refused the request, or it was never sent.
    Known(String),
}

impl std::fmt::Display for BlackholeFibError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unconfirmed(message) | Self::Known(message) => f.write_str(message),
        }
    }
}

trait BlackholeFib {
    /// Dump every main-table kernel route once per reconcile pass.
    fn dump(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<KernelRouteEntry>, BlackholeFibError>> + Send + '_>>;
    fn install(
        &mut self,
        prefix: Prefix,
    ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>>;
    fn remove(
        &mut self,
        prefix: Prefix,
    ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>>;

    /// Called once after a request exceeded its deadline: retire the
    /// connection whose pending reply can no longer be matched. Fakes and
    /// non-Linux backings have nothing to retire.
    fn reset_after_timeout(&mut self) {}

    /// Take the kernel route-change notification stream, if the
    /// backing can surface one. Called once at actor startup; `None`
    /// (fakes, non-Linux, subscription unavailable) leaves kernel-side
    /// drift repair to the periodic reconcile backstop.
    fn take_kernel_route_events(&mut self) -> Option<mpsc::Receiver<KernelRouteEvent>> {
        None
    }
}

#[cfg(target_os = "linux")]
struct LinuxBlackholeFib {
    /// Discard writes and dumps, separate from the notification connection so
    /// retiring it cannot drop the kernel drift feed.
    requests: Option<crate::netlink_request::RequestSocket>,
    kernel_route_events: Option<mpsc::Receiver<KernelRouteEvent>>,
}

#[cfg(target_os = "linux")]
impl LinuxBlackholeFib {
    fn connect(metrics: BgpMetrics) -> Result<Self, String> {
        let (requests, _capability) = crate::netlink_request::RequestSocket::connect(
            rustbgpd_telemetry::metrics::NetlinkSubscriber::BlackholeDiscard.as_str(),
            false,
        )?;
        // The subscription keeps its own connection and request handle, so
        // retiring the programming socket cannot drop the drift feed.
        let events = crate::kernel_route_notify::subscribe_kernel_route_events(
            rustbgpd_telemetry::metrics::NetlinkSubscriber::BlackholeDiscard,
            metrics,
        )?;
        Ok(Self {
            requests: Some(requests),
            kernel_route_events: Some(events),
        })
    }

    /// Clone the programming handle, opening a fresh connection after one was
    /// retired.
    fn request_handle(&mut self) -> Result<rtnetlink::Handle, String> {
        if self.requests.is_none() {
            let (requests, _capability) = crate::netlink_request::RequestSocket::connect(
                rustbgpd_telemetry::metrics::NetlinkSubscriber::BlackholeDiscard.as_str(),
                false,
            )?;
            self.requests = Some(requests);
            debug!("opened BLACKHOLE netlink request socket");
        }
        let requests = self
            .requests
            .as_ref()
            .expect("request socket was just opened");
        Ok(requests.handle().clone())
    }

    /// Send one discard add or delete; retire the socket when its reply can no
    /// longer be trusted.
    async fn discard_request(
        &mut self,
        prefix: Prefix,
        op: DiscardOp,
    ) -> Result<(), BlackholeFibError> {
        use netlink_packet_route::RouteNetlinkMessage;
        use netlink_packet_route::route::RouteAttribute;
        use rtnetlink::packet_core::{
            NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage,
        };

        let handle = match self.request_handle() {
            Ok(handle) => handle,
            Err(error) => return Err(BlackholeFibError::Known(error)),
        };
        let mut route = build_blackhole_route(prefix);
        let message = match op {
            DiscardOp::Install => {
                let mut message = NetlinkMessage::from(RouteNetlinkMessage::NewRoute(route));
                message.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
                message
            }
            DiscardOp::Remove => {
                // The IPv6 delete ignores the route type. Linux puts every
                // IPv6 discard on the loopback device, so naming it spares
                // another program's row on any other device.
                if matches!(prefix, Prefix::V6(_)) {
                    route.attributes.push(RouteAttribute::Oif(LOOPBACK_IFINDEX));
                }
                let mut message = NetlinkMessage::from(RouteNetlinkMessage::DelRoute(route));
                message.header.flags = NLM_F_REQUEST | NLM_F_ACK;
                message
            }
        };
        let outcome = crate::netlink_request::request_route_ack(
            &handle,
            message,
            op.action(),
            matches!(op, DiscardOp::Remove),
        )
        .await;
        if outcome.retires_socket() {
            self.requests = None;
        }
        discard_outcome(outcome, op)
    }
}

#[cfg(target_os = "linux")]
impl BlackholeFib for LinuxBlackholeFib {
    fn dump(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<KernelRouteEntry>, BlackholeFibError>> + Send + '_>>
    {
        Box::pin(async move {
            let handle = match self.request_handle() {
                Ok(handle) => handle,
                Err(error) => return Err(BlackholeFibError::Known(error)),
            };
            let result = dump_main_table_routes(&handle).await;
            if result.is_err() {
                // A dump that did not reach its terminating message leaves the
                // reply stream in an unknown position; the next pass starts
                // from a fresh socket.
                self.requests = None;
            }
            result
        })
    }

    fn install(
        &mut self,
        prefix: Prefix,
    ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>> {
        Box::pin(self.discard_request(prefix, DiscardOp::Install))
    }

    fn remove(
        &mut self,
        prefix: Prefix,
    ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>> {
        Box::pin(self.discard_request(prefix, DiscardOp::Remove))
    }

    fn reset_after_timeout(&mut self) {
        self.requests = None;
    }

    fn take_kernel_route_events(&mut self) -> Option<mpsc::Receiver<KernelRouteEvent>> {
        self.kernel_route_events.take()
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscardOp {
    Install,
    Remove,
}

#[cfg(target_os = "linux")]
impl DiscardOp {
    fn action(self) -> &'static str {
        match self {
            Self::Install => "add",
            Self::Remove => "del",
        }
    }
}

/// The one conversion from a shared request outcome to the worker's result.
#[cfg(target_os = "linux")]
fn discard_outcome(
    outcome: crate::netlink_request::RequestOutcome,
    op: DiscardOp,
) -> Result<(), BlackholeFibError> {
    use crate::netlink_request::RequestOutcome;

    match outcome {
        RequestOutcome::Confirmed => Ok(()),
        RequestOutcome::Rejected(error) => Err(BlackholeFibError::Known(format!(
            "kernel route {}: {error}",
            op.action()
        ))),
        RequestOutcome::Build(error) | RequestOutcome::NotSent(error) => {
            Err(BlackholeFibError::Known(error))
        }
        RequestOutcome::Unconfirmed(reason) => Err(BlackholeFibError::Unconfirmed(reason)),
    }
}

/// One v4 + one v6 main-table dump per pass, parsed into entries.
#[cfg(target_os = "linux")]
async fn dump_main_table_routes(
    handle: &rtnetlink::Handle,
) -> Result<Vec<KernelRouteEntry>, BlackholeFibError> {
    use rtnetlink::RouteMessageBuilder;

    let mut entries = Vec::new();
    for (label, query) in [
        (
            "IPv4 route",
            RouteMessageBuilder::<std::net::Ipv4Addr>::new().build(),
        ),
        (
            "IPv6 route",
            RouteMessageBuilder::<std::net::Ipv6Addr>::new().build(),
        ),
    ] {
        dump_table_routes(handle, label, query, &mut entries).await?;
    }
    Ok(entries)
}

/// Run one route-dump request until `NLMSG_DONE`; a stream that ends first is a
/// partial snapshot.
#[cfg(target_os = "linux")]
async fn dump_table_routes(
    handle: &rtnetlink::Handle,
    label: &str,
    query: netlink_packet_route::route::RouteMessage,
    entries: &mut Vec<KernelRouteEntry>,
) -> Result<(), BlackholeFibError> {
    use futures::StreamExt;
    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::NetlinkPayload;

    let responses = crate::netlink_request::request_dump(handle, label, query)?;
    let mut responses = std::pin::pin!(responses);
    while let Some(response) = responses.next().await {
        if let Some(terminal) = crate::netlink_request::dump_terminal(&response, label) {
            terminal?;
            return Ok(());
        }
        if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) = response.payload
            && let Some(entry) = kernel_route_entry(&route)
        {
            entries.push(entry);
        }
    }
    Err(crate::netlink_request::dump_ended(label).into())
}

/// A partial or unexpected reply stream may have applied discard writes, so it
/// is unconfirmed; a refusal or an unsent request is a known failure.
#[cfg(target_os = "linux")]
impl From<crate::netlink_request::DumpError> for BlackholeFibError {
    fn from(error: crate::netlink_request::DumpError) -> Self {
        use crate::netlink_request::DumpError;

        match error {
            DumpError::Incomplete(message) => Self::Unconfirmed(message),
            DumpError::NotSent(message) | DumpError::Kernel(message) => Self::Known(message),
        }
    }
}

/// Linux gives `lo` this index in every network namespace.
#[cfg(target_os = "linux")]
const LOOPBACK_IFINDEX: u32 = 1;

#[cfg(target_os = "linux")]
fn build_blackhole_route(prefix: Prefix) -> netlink_packet_route::route::RouteMessage {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteProtocol, RouteScope, RouteType,
    };

    let mut msg = netlink_packet_route::route::RouteMessage::default();
    msg.header = RouteHeader {
        address_family: match prefix {
            Prefix::V4(_) => AddressFamily::Inet,
            Prefix::V6(_) => AddressFamily::Inet6,
        },
        destination_prefix_length: prefix.prefix_len(),
        source_prefix_length: 0,
        tos: 0,
        table: 254, // RT_TABLE_MAIN
        protocol: RouteProtocol::Bgp,
        scope: RouteScope::Universe,
        kind: RouteType::BlackHole,
        flags: RouteFlags::default(),
    };
    msg.attributes
        .push(RouteAttribute::Destination(match prefix {
            Prefix::V4(p) => RouteAddress::Inet(p.addr),
            Prefix::V6(p) => RouteAddress::Inet6(p.addr),
        }));
    // IPv6 route deletion ignores the route type, so a delete without a
    // metric removes the first `proto bgp` row for the prefix, which can
    // be a co-resident daemon's unicast route. Pin the metric the kernel
    // assigns by default (IP6_RT_PRIO_USER) on install and delete alike.
    // IPv4 deletion matches the BLACKHOLE type and needs no metric.
    if let Prefix::V6(_) = prefix {
        msg.attributes
            .push(RouteAttribute::Priority(IPV6_BLACKHOLE_METRIC));
    }
    msg
}

/// The kernel's default IPv6 route metric, which rows installed before
/// the metric was pinned also carry.
#[cfg(target_os = "linux")]
const IPV6_BLACKHOLE_METRIC: u32 = 1024;

/// Parse one dumped kernel route into a main-table entry. Returns
/// `None` for routes in other tables and for messages whose destination
/// cannot be reconstructed (a missing `Destination` attribute is only
/// valid for the default route).
#[cfg(target_os = "linux")]
fn kernel_route_entry(msg: &netlink_packet_route::route::RouteMessage) -> Option<KernelRouteEntry> {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{RouteAddress, RouteAttribute};
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

    let table = msg
        .attributes
        .iter()
        .find_map(|attr| match attr {
            RouteAttribute::Table(id) => Some(*id),
            _ => None,
        })
        .unwrap_or(u32::from(msg.header.table));
    if table != RT_TABLE_MAIN {
        return None;
    }

    let len = msg.header.destination_prefix_length;
    let destination = msg.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Destination(addr) => Some(addr),
        _ => None,
    });
    let prefix = match (msg.header.address_family, destination) {
        (AddressFamily::Inet, Some(RouteAddress::Inet(addr))) => {
            Prefix::V4(Ipv4Prefix::new(*addr, len))
        }
        (AddressFamily::Inet6, Some(RouteAddress::Inet6(addr))) => {
            Prefix::V6(Ipv6Prefix::new(*addr, len))
        }
        (AddressFamily::Inet, None) if len == 0 => {
            Prefix::V4(Ipv4Prefix::new(std::net::Ipv4Addr::UNSPECIFIED, 0))
        }
        (AddressFamily::Inet6, None) if len == 0 => {
            Prefix::V6(Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0))
        }
        _ => return None,
    };
    Some(KernelRouteEntry {
        prefix,
        marker: route_has_ownership_marker(msg),
    })
}

#[cfg(target_os = "linux")]
fn route_has_ownership_marker(msg: &netlink_packet_route::route::RouteMessage) -> bool {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{RouteAttribute, RouteProtocol, RouteType};

    if msg.header.source_prefix_length != 0
        || msg.header.protocol != RouteProtocol::Bgp
        || msg.header.kind != RouteType::BlackHole
        // Our discards never use a nexthop object. Linux would delete such an
        // IPv6 row whatever device the request names.
        || msg.attributes.iter().any(|a| matches!(a, RouteAttribute::NhId(_)))
    {
        return false;
    }
    let priority = msg.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Priority(priority) => Some(*priority),
        _ => None,
    });
    match msg.header.address_family {
        AddressFamily::Inet => priority.is_none_or(|metric| metric == 0),
        AddressFamily::Inet6 => priority == Some(IPV6_BLACKHOLE_METRIC),
        _ => false,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use prometheus::Registry;
    use rustbgpd_rib::AttrSet;
    use rustbgpd_rib::PeerId;
    use rustbgpd_rib::RouteEvent;
    use rustbgpd_rib::route::RouteOrigin;
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Origin, PathAttribute};
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    thread_local! {
        /// Status rows that a pass compared with the adopted prefixes.
        pub(super) static STATUS_ROWS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Fake kernel: `installed` holds marker rows (ours or crash
    /// leftovers — the dump cannot tell), `foreign` holds non-marker
    /// rows for the same table.
    #[derive(Default)]
    pub(super) struct FakeFib {
        installed: HashSet<Prefix>,
        /// Another program's rows, at the daemon's own metric.
        foreign: HashSet<Prefix>,
        /// Live discards that the next dumps leave out, as Linux can when
        /// other rows change while it lists them.
        omit_dumps: HashMap<Prefix, usize>,
        fail_install: HashMap<Prefix, String>,
        fail_remove: HashMap<Prefix, String>,
        fail_dump: Option<String>,
        /// Request futures that never settle, so a pass without a reply
        /// deadline hangs in the kernel step. `hang_install` leaves the
        /// kernel untouched; `hang_after_apply` applies the row first,
        /// modelling an acknowledgement lost after the kernel accepted
        /// the request. Each set entry is consumed by one request.
        hang_install: HashSet<Prefix>,
        hang_after_apply: HashSet<Prefix>,
        hang_remove: HashSet<Prefix>,
        hang_dump: bool,
        hang_dump_on_call: Option<(usize, Arc<tokio::sync::Notify>)>,
        slow_install: Option<(Duration, Arc<tokio::sync::Notify>)>,
        slow_remove: Option<(Duration, Arc<tokio::sync::Notify>)>,
        hang_install_entered: Option<(Prefix, Arc<tokio::sync::Notify>)>,
        receipt: Option<BTreeSet<Prefix>>,
        receipt_disk: Option<BTreeSet<Prefix>>,
        receipt_path: Option<PathBuf>,
        remove_receipt_after_dump: bool,
        /// Receipt captured at every kernel install or remove, to rewind
        /// the disk to that instant and simulate a crash there.
        crash_receipt: Option<PathBuf>,
        crash_snapshot: Option<Vec<u8>>,
        install_calls: Vec<Prefix>,
        install_counter: Option<Arc<AtomicUsize>>,
        install_log: Option<Arc<Mutex<Vec<Prefix>>>>,
        remove_calls: Vec<Prefix>,
        remove_log: Option<Arc<Mutex<Vec<Prefix>>>>,
        op_log: Option<Arc<Mutex<Vec<String>>>>,
        dump_calls: usize,
        resets: usize,
        reset_counter: Option<Arc<AtomicUsize>>,
        kernel_events: Option<mpsc::Receiver<KernelRouteEvent>>,
    }

    impl FakeFib {
        pub(super) fn rate_test(
            counter: Arc<AtomicUsize>,
            log: Arc<Mutex<Vec<Prefix>>>,
            fail_prefix: Prefix,
        ) -> Self {
            let mut fib = Self {
                install_counter: Some(counter),
                install_log: Some(log),
                ..Self::default()
            };
            fib.fail_install.insert(fail_prefix, "denied".to_string());
            fib
        }
    }

    impl BlackholeFib for FakeFib {
        fn dump(
            &mut self,
        ) -> Pin<
            Box<dyn Future<Output = Result<Vec<KernelRouteEntry>, BlackholeFibError>> + Send + '_>,
        > {
            self.dump_calls += 1;
            if let Some(log) = &self.op_log {
                log.lock().unwrap().push("dump".to_string());
            }
            let hang = self.hang_dump;
            let hang_on_this_call = self
                .hang_dump_on_call
                .as_ref()
                .filter(|(call, _)| *call == self.dump_calls)
                .map(|(_, notify)| notify.clone());
            Box::pin(async move {
                if let Some(notify) = hang_on_this_call {
                    notify.notify_one();
                    std::future::pending::<()>().await;
                }
                if hang {
                    std::future::pending::<()>().await;
                }
                if let Some(error) = &self.fail_dump {
                    return Err(BlackholeFibError::Known(error.clone()));
                }
                let omitted: HashSet<Prefix> = self.omit_dumps.keys().copied().collect();
                self.omit_dumps.retain(|_, dumps| {
                    *dumps -= 1;
                    *dumps > 0
                });
                let mut entries: Vec<KernelRouteEntry> = self
                    .installed
                    .iter()
                    .filter(|prefix| !omitted.contains(prefix))
                    .map(|prefix| KernelRouteEntry {
                        prefix: *prefix,
                        marker: true,
                    })
                    .collect();
                entries.extend(self.foreign.iter().map(|prefix| KernelRouteEntry {
                    prefix: *prefix,
                    marker: false,
                }));
                if self.remove_receipt_after_dump {
                    self.remove_receipt_after_dump = false;
                    std::fs::remove_file(self.receipt_path.as_ref().unwrap()).unwrap();
                }
                Ok(entries)
            })
        }

        fn install(
            &mut self,
            prefix: Prefix,
        ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>> {
            self.install_calls.push(prefix);
            if let Some(counter) = &self.install_counter {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(log) = &self.install_log {
                log.lock().unwrap().push(prefix);
            }
            let hang = self.hang_install.remove(&prefix);
            let hang_after_apply = self.hang_after_apply.remove(&prefix);
            let slow_install = self.slow_install.clone();
            let hang_install_entered = self
                .hang_install_entered
                .as_ref()
                .filter(|(entered, _)| *entered == prefix)
                .map(|(_, notify)| notify.clone());
            Box::pin(async move {
                assert!(receipt_names(self.receipt_path.as_deref(), prefix));
                if let Some(error) = self.fail_install.get(&prefix) {
                    return Err(BlackholeFibError::Known(error.clone()));
                }
                // `NLM_F_EXCL`: Linux refuses a second row at the same metric,
                // no matter who owns the first one.
                if self.installed.contains(&prefix) || self.foreign.contains(&prefix) {
                    return Err(BlackholeFibError::Known("File exists".to_string()));
                }
                if let Some((delay, notify)) = slow_install {
                    notify.notify_one();
                    tokio::time::sleep(delay).await;
                }
                if hang {
                    if let Some(notify) = hang_install_entered {
                        notify.notify_one();
                    }
                    std::future::pending::<()>().await;
                }
                self.installed.insert(prefix);
                if hang_after_apply {
                    std::future::pending::<()>().await;
                }
                if let Some(path) = &self.crash_receipt {
                    self.crash_snapshot = std::fs::read(path).ok();
                }
                Ok(())
            })
        }

        fn remove(
            &mut self,
            prefix: Prefix,
        ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>> {
            self.remove_calls.push(prefix);
            if let Some(log) = &self.remove_log {
                log.lock().unwrap().push(prefix);
            }
            if let Some(log) = &self.op_log {
                log.lock().unwrap().push(format!("remove:{prefix}"));
            }
            let hang = self.hang_remove.remove(&prefix);
            let slow_remove = self.slow_remove.clone();
            Box::pin(async move {
                assert!(receipt_names(self.receipt_path.as_deref(), prefix));
                if let Some(error) = self.fail_remove.get(&prefix) {
                    return Err(BlackholeFibError::Known(error.clone()));
                }
                if let Some((delay, notify)) = slow_remove {
                    notify.notify_one();
                    tokio::time::sleep(delay).await;
                }
                if hang {
                    std::future::pending::<()>().await;
                }
                // The IPv6 delete ignores the route type.
                if !self.installed.remove(&prefix) && matches!(prefix, Prefix::V6(_)) {
                    self.foreign.remove(&prefix);
                }
                if let Some(log) = &self.op_log {
                    log.lock().unwrap().push(format!("removed:{prefix}"));
                }
                if let Some(path) = &self.crash_receipt {
                    self.crash_snapshot = std::fs::read(path).ok();
                }
                Ok(())
            })
        }

        fn reset_after_timeout(&mut self) {
            self.resets += 1;
            if let Some(counter) = &self.reset_counter {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn take_kernel_route_events(&mut self) -> Option<mpsc::Receiver<KernelRouteEvent>> {
            self.kernel_events.take()
        }
    }

    fn receipt_has(path: Option<&Path>, prefix: Prefix) -> bool {
        path.and_then(|path| std::fs::read_to_string(path).ok())
            .is_some_and(|content| content.contains(&format!("\"{prefix}\"")))
    }

    /// The receipt is a superset of owned kernel rows: it names `prefix`
    /// whenever the fixture tracks a receipt that still exists. A receipt
    /// deleted outside the actor is that test's subject, not a violation.
    fn receipt_names(path: Option<&Path>, prefix: Prefix) -> bool {
        path.is_none_or(|path| !path.exists() || receipt_has(Some(path), prefix))
    }

    #[tokio::test(start_paused = true)]
    async fn best_route_query_times_out_while_rib_send_is_blocked() {
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (filler_reply, _filler_response) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryPeerGroups {
                reply: filler_reply,
            })
            .await
            .unwrap();

        let started = tokio::time::Instant::now();
        assert!(query_best_routes(&rib_tx).await.is_none());
        assert_eq!(
            tokio::time::Instant::now() - started,
            RIB_QUERY_TIMEOUT,
            "blocked send consumes the same two-second query budget"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn best_route_query_uses_one_deadline_for_send_and_reply() {
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (filler_reply, _filler_response) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryPeerGroups {
                reply: filler_reply,
            })
            .await
            .unwrap();

        let started = tokio::time::Instant::now();
        let query = tokio::spawn(async move { query_best_routes(&rib_tx).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        let _filler = rib_rx.recv().await.unwrap();
        tokio::task::yield_now().await;
        let RibUpdate::QueryBestRoutes { deadline, reply } = rib_rx.recv().await.unwrap() else {
            panic!("expected best-route query after freeing channel capacity");
        };
        assert_eq!(deadline, started + RIB_QUERY_TIMEOUT);

        tokio::time::advance(Duration::from_millis(999)).await;
        tokio::task::yield_now().await;
        assert!(!query.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(query.await.unwrap().is_none());
        assert_eq!(tokio::time::Instant::now() - started, RIB_QUERY_TIMEOUT);
        drop(reply);
    }

    #[tokio::test]
    async fn failed_best_route_query_performs_no_kernel_work() {
        let (rib_tx, rib_rx) = mpsc::channel(1);
        drop(rib_rx);
        let prefix = v4(32);
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let config = BlackholeConfig::default();
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let mut state = ReconcilerState::new(
            config,
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([prefix]),
        );
        state.owned.insert(prefix, owned_blackhole(peer));

        reconcile_once(
            config,
            &rib_tx,
            &mut fib,
            &BgpMetrics::with_registry(Registry::new()),
            &status_tx,
            &mut state,
        )
        .await;

        assert_eq!(fib.dump_calls, 0);
        assert!(fib.install_calls.is_empty() && fib.remove_calls.is_empty());
        assert!(fib.installed.contains(&prefix));
        assert_eq!(state.owned.get(&prefix), Some(&owned_blackhole(peer)));
    }

    #[tokio::test]
    async fn guarded_churn_keeps_a_missing_owned_row_while_its_repair_waits() {
        let prefix = v4(32);
        let new_prefix = v4_host(2);
        let withdrawn = v4_host(3);
        let adopted = v4_host(4);
        let announced = |prefix| {
            route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )
        };
        let candidates = vec![announced(prefix), announced(new_prefix), announced(adopted)];
        let peer = candidates[0].peer.addr();
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryBestRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                            routes: candidates.clone(),
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion {
                                epoch: 0,
                                generation: 1,
                            },
                        }));
                    }
                    RibUpdate::QueryBestRoutesExact {
                        prefixes, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::ExactBestRoutes {
                            routes: vec![None; prefixes.len()],
                            observed_version: rustbgpd_rib::RoutePageVersion {
                                epoch: 0,
                                generation: 1,
                            },
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion {
                                epoch: 0,
                                generation: 2,
                            },
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        let mut fib = FakeFib::default();
        fib.installed.extend([withdrawn, adopted]);
        let config = capped(10);
        let mut state = ReconcilerState::new(
            config,
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([prefix, withdrawn, adopted]),
        );
        state.owned.insert(prefix, owned_blackhole(peer));
        state.owned.insert(withdrawn, owned_blackhole(peer));
        state.adoption.pending.insert(adopted);
        state.adoption.swept = true;

        reconcile_once(config, &rib_tx, &mut fib, &metrics, &status_tx, &mut state).await;

        assert_eq!(
            state.owned.keys().copied().collect::<HashSet<_>>(),
            HashSet::from([prefix, adopted])
        );
        assert!(state.ownership.prefixes.contains(&prefix));
        assert!(!state.ownership.prefixes.contains(&withdrawn));
        assert!(state.ownership.prefixes.contains(&adopted));
        assert!(state.adoption.pending.is_empty());
        assert_eq!(fib.install_calls.len(), 0);
        assert_eq!(fib.remove_calls, vec![withdrawn]);
        let statuses = status_rx.borrow();
        assert_eq!(
            statuses
                .iter()
                .filter(|status| status.reason == "route_churn_deferred")
                .count(),
            2
        );
        assert!(statuses.iter().any(|status| {
            status.prefix == adopted
                && status.state == BlackholeState::Installed
                && status.reason == "adopted"
        }));
        assert!((gauge_value(&metrics, "bgp_blackhole_discard_active") - 1.0).abs() < f64::EPSILON);
        assert!(
            counter_value(
                &metrics,
                "bgp_blackhole_discard_rejected_total",
                "reason",
                "route_churn_deferred"
            )
            .abs()
                < f64::EPSILON
        );
    }

    #[tokio::test]
    async fn multipage_skip_exact_present_protects_owned_route() {
        let protected = v4_host(99);
        let cursor = v4_host(1);
        let protected_route = route(
            protected,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        );
        let peer = protected_route.peer;
        let cursor_route = route(cursor, RouteOrigin::Ebgp, Vec::new());
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryBestRoutesPage { after, reply, .. } => {
                        let (routes, next_cursor) = if after.is_none() {
                            (vec![cursor_route.clone()], Some(cursor))
                        } else {
                            (Vec::new(), None)
                        };
                        let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                            routes,
                            next_cursor,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryBestRoutesExact {
                        prefixes, reply, ..
                    } => {
                        let routes = prefixes
                            .iter()
                            .map(|prefix| (*prefix == protected).then(|| protected_route.clone()))
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactBestRoutes {
                            routes,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion::default(),
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        let mut fib = FakeFib::default();
        fib.installed.insert(protected);
        let config = BlackholeConfig {
            enabled: true,
            ..BlackholeConfig::default()
        };
        let mut state = ReconcilerState::new(
            config,
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([protected]),
        );
        state.owned.insert(protected, owned_blackhole(peer.addr()));
        state.adoption.swept = true;

        reconcile_once(config, &rib_tx, &mut fib, &metrics, &status_tx, &mut state).await;

        assert!(state.owned.contains_key(&protected));
        assert!(state.ownership.prefixes.contains(&protected));
        assert!(fib.remove_calls.is_empty() && fib.install_calls.is_empty());
        assert!(status_rx.borrow().iter().any(|status| {
            status.prefix == protected
                && status.state == BlackholeState::Installed
                && status.reason == "owned"
        }));
    }

    #[tokio::test]
    async fn unguarded_page_seal_churn_reinstalls_absent_owned_route() {
        let prefix = v4(32);
        let candidate = route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        );
        let peer = candidate.peer;
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryBestRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                            routes: vec![candidate.clone()],
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion {
                                epoch: 0,
                                generation: 1,
                            },
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion {
                                epoch: 0,
                                generation: 2,
                            },
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        let mut fib = FakeFib::default();
        let config = BlackholeConfig {
            enabled: true,
            ..BlackholeConfig::default()
        };
        let mut state = ReconcilerState::new(
            config,
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([prefix]),
        );
        state.owned.insert(prefix, owned_blackhole(peer.addr()));
        state.adoption.swept = true;

        reconcile_once(config, &rib_tx, &mut fib, &metrics, &status_tx, &mut state).await;

        assert_eq!(fib.install_calls, vec![prefix]);
        assert!(state.owned.contains_key(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));
        assert!(status_rx.borrow().iter().any(|status| {
            status.prefix == prefix && status.state == BlackholeState::Installed
        }));
    }

    #[derive(Clone, Copy)]
    enum PlanningFailure {
        Send,
        Page,
        Exact,
        Seal,
    }

    impl PlanningFailure {
        const fn reason(self) -> &'static str {
            match self {
                Self::Send => "send_failed",
                Self::Page => "reply_dropped",
                Self::Exact => "query_failed",
                Self::Seal => "timeout",
            }
        }
    }

    #[tokio::test]
    async fn page_exact_and_seal_failures_leave_blackhole_state_unpublished_and_untouched() {
        for failure in [
            PlanningFailure::Send,
            PlanningFailure::Page,
            PlanningFailure::Exact,
            PlanningFailure::Seal,
        ] {
            let prefix = v4(32);
            let desired = route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            );
            let peer = desired.peer;
            let cursor = v4_host(1);
            let cursor_route = route(cursor, RouteOrigin::Ebgp, Vec::new());
            let (rib_tx, mut rib_rx) = mpsc::channel(8);
            tokio::spawn(async move {
                if matches!(failure, PlanningFailure::Send) {
                    drop(rib_rx);
                    return;
                }
                let mut page_calls = 0usize;
                while let Some(update) = rib_rx.recv().await {
                    match update {
                        RibUpdate::QueryBestRoutesPage { reply, .. } => {
                            page_calls += 1;
                            if matches!(failure, PlanningFailure::Page) && page_calls == 2 {
                                drop(reply);
                            } else {
                                let (routes, next_cursor) =
                                    if matches!(failure, PlanningFailure::Page) {
                                        (vec![cursor_route.clone()], Some(cursor))
                                    } else if matches!(failure, PlanningFailure::Seal) {
                                        (vec![desired.clone()], None)
                                    } else {
                                        (Vec::new(), None)
                                    };
                                let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                                    routes,
                                    next_cursor,
                                    observed_version: rustbgpd_rib::RoutePageVersion::default(),
                                }));
                            }
                        }
                        RibUpdate::QueryBestRoutesExact { reply, .. } => {
                            if matches!(failure, PlanningFailure::Exact) {
                                let _ = reply.send(Err(
                                    rustbgpd_rib::DataplaneExactQueryError::BudgetExceeded,
                                ));
                            }
                        }
                        RibUpdate::QueryDataplaneVersions { reply, .. } => {
                            if matches!(failure, PlanningFailure::Seal) {
                                tokio::time::sleep(RIB_QUERY_TIMEOUT + Duration::from_millis(10))
                                    .await;
                                drop(reply);
                            }
                        }
                        _ => {}
                    }
                }
            });
            if matches!(failure, PlanningFailure::Send) {
                rib_tx.closed().await;
            }
            let metrics = BgpMetrics::with_registry(Registry::new());
            let sentinel = vec![BlackholeStatus {
                prefix,
                peer: peer.addr(),
                peer_interface: None,
                state: BlackholeState::Installed,
                reason: "last_good".to_string(),
            }];
            let (status_tx, status_rx) = watch::channel(sentinel.clone());
            let mut fib = FakeFib::default();
            fib.installed.insert(prefix);
            let config = capped(1);
            let mut state = ReconcilerState::new(
                config,
                tokio::time::Instant::now() + Duration::from_hours(1),
                OwnershipState::ephemeral([prefix]),
            );
            state.owned.insert(prefix, owned_blackhole(peer.addr()));
            state.adoption.swept = true;
            let owned_before = state.owned.clone();
            let receipt_before = state.ownership.prefixes.clone();
            let rejected_before = state.rejected.clone();

            reconcile_once(config, &rib_tx, &mut fib, &metrics, &status_tx, &mut state).await;

            assert_eq!(fib.dump_calls, 0);
            assert!(fib.install_calls.is_empty() && fib.remove_calls.is_empty());
            assert_eq!(state.owned, owned_before);
            assert_eq!(state.ownership.prefixes, receipt_before);
            assert_eq!(state.rejected, rejected_before);
            assert!(state.adoption.swept && state.adoption.pending.is_empty());
            assert_eq!(*status_rx.borrow(), sentinel);
            assert!(gauge_value(&metrics, "bgp_blackhole_discard_active").abs() < f64::EPSILON);
            assert_planning_failure_value(&metrics, "blackhole_discard", failure.reason(), 1.0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_after_seal_stops_before_blackhole_dump_and_publication() {
        let prefix = v4(32);
        let desired = route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        );
        let peer = desired.peer;
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryBestRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                            routes: vec![desired.clone()],
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion::default(),
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                        tokio::time::advance(PLANNING_TIMEOUT + Duration::from_secs(1)).await;
                    }
                    _ => {}
                }
            }
        });
        let sentinel = vec![BlackholeStatus {
            prefix,
            peer: peer.addr(),
            peer_interface: None,
            state: BlackholeState::Installed,
            reason: "last_good".to_string(),
        }];
        let (status_tx, status_rx) = watch::channel(sentinel.clone());
        let mut fib = FakeFib::default();
        let config = BlackholeConfig {
            enabled: true,
            ..BlackholeConfig::default()
        };
        let mut state = ReconcilerState::new(
            config,
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([]),
        );
        let test_metrics = BgpMetrics::with_registry(Registry::new());

        reconcile_once(
            config,
            &rib_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut state,
        )
        .await;

        assert_eq!(fib.dump_calls, 0);
        assert!(fib.install_calls.is_empty() && fib.remove_calls.is_empty());
        assert!(state.owned.is_empty() && state.ownership.prefixes.is_empty());
        assert_eq!(*status_rx.borrow(), sentinel);
        assert_planning_failure_value(&test_metrics, "blackhole_discard", "timeout", 1.0);
    }

    fn rib_with_routes(routes: Vec<Route>) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryBestRoutesPage { after, reply, .. } => {
                        let page_routes: Vec<_> = routes
                            .iter()
                            .filter(|route| after.is_none_or(|after| route.prefix > after))
                            .cloned()
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                            routes: page_routes,
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryBestRoutesExact {
                        prefixes, reply, ..
                    } => {
                        let exact = prefixes
                            .iter()
                            .map(|prefix| {
                                routes.iter().find(|route| route.prefix == *prefix).cloned()
                            })
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactBestRoutes {
                            routes: exact,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion::default(),
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        tx
    }

    pub(super) fn rib_with_events(
        routes: Vec<Route>,
    ) -> (
        mpsc::Sender<RibUpdate>,
        Arc<AtomicUsize>,
        broadcast::Sender<Arc<RouteEvent>>,
    ) {
        let (tx, mut rx) = mpsc::channel(8);
        let query_count = Arc::new(AtomicUsize::new(0));
        let query_count_task = Arc::clone(&query_count);
        let (events_tx, _) = broadcast::channel(16);
        let events_task = events_tx.clone();
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryBestRoutesPage { after, reply, .. } => {
                        query_count_task.fetch_add(1, Ordering::SeqCst);
                        let page_routes = routes
                            .iter()
                            .filter(|route| after.is_none_or(|after| route.prefix > after))
                            .cloned()
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                            routes: page_routes,
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryBestRoutesExact {
                        prefixes, reply, ..
                    } => {
                        let exact = prefixes
                            .iter()
                            .map(|prefix| {
                                routes.iter().find(|route| route.prefix == *prefix).cloned()
                            })
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactBestRoutes {
                            routes: exact,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion::default(),
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::SubscribeRouteEvents { reply } => {
                        let _ = reply.send(events_task.subscribe());
                    }
                    _ => {}
                }
            }
        });
        (tx, query_count, events_tx)
    }

    /// Adoption state whose reap deadline is far in the future — the
    /// default for tests not exercising the reap.
    fn deferred_adoption() -> AdoptionSweep {
        AdoptionSweep::new(tokio::time::Instant::now() + Duration::from_hours(1))
    }

    /// Adoption state whose reap deadline has already passed.
    fn reapable_adoption() -> AdoptionSweep {
        AdoptionSweep::new(tokio::time::Instant::now())
    }

    async fn reconcile_for_test_with_config_and_adoption(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        owned: &mut HashMap<Prefix, OwnedBlackhole>,
        rejected: &mut HashSet<RejectedBlackhole>,
        metrics: &BgpMetrics,
        adoption: &mut AdoptionSweep,
        config: BlackholeConfig,
    ) -> Vec<BlackholeStatus> {
        let rib_tx = rib_with_routes(routes);
        let (status_tx, status_rx) = watch::channel(Vec::new());
        if !owned.is_empty() && fib.fail_dump.is_none() {
            adoption.swept = true;
        }
        let receipt = fib.receipt.take().unwrap_or_else(|| {
            fib.installed
                .iter()
                .copied()
                .chain(owned.keys().copied())
                .chain(adoption.pending.iter().copied())
                .collect()
        });
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap());
        let (store, empty) = owned_state::OwnedStateStore::load(pinned).unwrap();
        store.replace(&empty, &receipt).unwrap();
        fib.receipt_path = Some(dir.path().join("blackhole-owned.json"));
        let mut state = ReconcilerState {
            owned: std::mem::take(owned),
            rejected: std::mem::take(rejected),
            adoption: std::mem::replace(adoption, reapable_adoption()),
            ownership: {
                let mut ownership = OwnershipState::ephemeral(receipt);
                ownership.store = Some(store);
                ownership
            },
            limits: limits::InstallLimits::new(
                config.max_active,
                config.install_rate_per_minute,
                config.install_burst,
            ),
            unconfirmed: None,
            missed: HashMap::new(),
        };
        reconcile_once(config, &rib_tx, fib, metrics, &status_tx, &mut state).await;
        *owned = state.owned;
        *rejected = state.rejected;
        *adoption = state.adoption;
        fib.receipt_disk = state
            .ownership
            .store
            .as_ref()
            .and_then(|store| store.read().ok().flatten());
        fib.receipt = Some(state.ownership.prefixes);
        fib.receipt_path = None;
        status_rx.borrow().clone()
    }

    async fn reconcile_for_test_with_adoption(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        owned: &mut HashMap<Prefix, OwnedBlackhole>,
        rejected: &mut HashSet<RejectedBlackhole>,
        metrics: &BgpMetrics,
        adoption: &mut AdoptionSweep,
    ) -> Vec<BlackholeStatus> {
        reconcile_for_test_with_config_and_adoption(
            routes,
            fib,
            owned,
            rejected,
            metrics,
            adoption,
            BlackholeConfig {
                enabled: true,
                allow_broad_prefixes: false,
                ..BlackholeConfig::default()
            },
        )
        .await
    }

    async fn reconcile_for_test(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        owned: &mut HashMap<Prefix, OwnedBlackhole>,
        rejected: &mut HashSet<RejectedBlackhole>,
        metrics: &BgpMetrics,
    ) -> Vec<BlackholeStatus> {
        let mut adoption = deferred_adoption();
        reconcile_for_test_with_adoption(routes, fib, owned, rejected, metrics, &mut adoption).await
    }

    fn counter_value(metrics: &BgpMetrics, name: &str, label_name: &str, label_value: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .and_then(|family| {
                family.get_metric().iter().find_map(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == label_name && label.value() == label_value)
                        .then(|| metric.get_counter().get_value())
                })
            })
            .unwrap_or(0.0)
    }

    fn planning_failure_value(metrics: &BgpMetrics, actor: &str, reason: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_dataplane_reconcile_planning_failures_total")
            .and_then(|family| {
                family
                    .get_metric()
                    .iter()
                    .find(|metric| {
                        let labels: HashMap<_, _> = metric
                            .get_label()
                            .iter()
                            .map(|label| (label.name(), label.value()))
                            .collect();
                        labels.get("actor") == Some(&actor) && labels.get("reason") == Some(&reason)
                    })
                    .cloned()
            })
            .map_or(0.0, |metric| metric.get_counter().get_value())
    }

    fn assert_planning_failure_value(
        metrics: &BgpMetrics,
        actor: &str,
        reason: &str,
        expected: f64,
    ) {
        let actual = planning_failure_value(metrics, actor, reason);
        assert!(
            (actual - expected).abs() < f64::EPSILON,
            "expected {expected}, got {actual} for {actor}/{reason}"
        );
    }

    fn gauge_value(metrics: &BgpMetrics, name: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .and_then(|family| {
                family
                    .get_metric()
                    .first()
                    .map(|metric| metric.get_gauge().get_value())
            })
            .unwrap_or(0.0)
    }

    pub(super) fn route(prefix: Prefix, origin_type: RouteOrigin, communities: Vec<u32>) -> Route {
        Route {
            prefix,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::Communities(communities),
            ]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type,
            peer_router_id: Ipv4Addr::new(203, 0, 113, 1),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }
    }

    fn route_event(prefix: Prefix) -> RouteEvent {
        crate::test_support::route_event(prefix, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))
    }

    fn v4(len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 66), len))
    }

    fn capped(max_active: u32) -> BlackholeConfig {
        BlackholeConfig {
            enabled: true,
            max_active: Some(max_active),
            ..BlackholeConfig::default()
        }
    }

    fn v4_host(last: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, last), 32))
    }

    fn v6(len: u8) -> Prefix {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x66),
            len,
        ))
    }

    #[test]
    fn derive_desired_accepts_ebgp_host_routes() {
        let routes = vec![route(
            v4(32),
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let got = derive_desired(
            BlackholeConfig {
                enabled: true,
                allow_broad_prefixes: false,
                ..BlackholeConfig::default()
            },
            &routes,
        );
        assert_eq!(got.len(), 1);
        assert!(got[0].installable);
        assert_eq!(got[0].reason, "eligible");
    }

    #[test]
    fn derive_desired_rejects_broad_prefix_by_default() {
        let routes = vec![route(
            v4(24),
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let got = derive_desired(
            BlackholeConfig {
                enabled: true,
                allow_broad_prefixes: false,
                ..BlackholeConfig::default()
            },
            &routes,
        );
        assert_eq!(got.len(), 1);
        assert!(!got[0].installable);
        assert_eq!(got[0].reason, "broad_prefix");
    }

    #[test]
    fn derive_desired_accepts_broad_prefix_when_enabled() {
        let routes = vec![route(
            v6(64),
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let got = derive_desired(
            BlackholeConfig {
                enabled: true,
                allow_broad_prefixes: true,
                ..BlackholeConfig::default()
            },
            &routes,
        );
        assert!(got[0].installable);
    }

    #[test]
    fn derive_desired_rejects_non_ebgp() {
        let routes = vec![route(
            v4(32),
            RouteOrigin::Ibgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let got = derive_desired(
            BlackholeConfig {
                enabled: true,
                allow_broad_prefixes: false,
                ..BlackholeConfig::default()
            },
            &routes,
        );
        assert!(!got[0].installable);
        assert_eq!(got[0].reason, "not_ebgp");
    }

    #[test]
    fn derive_desired_ignores_untagged_routes() {
        let routes = vec![route(v4(32), RouteOrigin::Ebgp, vec![])];
        let got = derive_desired(
            BlackholeConfig {
                enabled: true,
                allow_broad_prefixes: false,
                ..BlackholeConfig::default()
            },
            &routes,
        );
        assert!(got.is_empty());
    }

    #[test]
    fn derive_desired_treats_partial_blackhole_communities_like_canonical() {
        let config = BlackholeConfig {
            enabled: true,
            allow_broad_prefixes: false,
            ..BlackholeConfig::default()
        };
        for (prefix, origin_type, expected_installable, expected_reason) in [
            (v4(32), RouteOrigin::Ebgp, true, "eligible"),
            (v4(24), RouteOrigin::Ebgp, false, "broad_prefix"),
            (v4(32), RouteOrigin::Ibgp, false, "not_ebgp"),
        ] {
            let canonical = route(
                prefix,
                origin_type,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            );
            let mut partial = canonical.clone();
            partial.attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::CommunitiesPartial(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
            ]);

            for candidate in [canonical, partial] {
                let routes = [candidate];
                let got = derive_desired(config, &routes);
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].installable, expected_installable);
                assert_eq!(got[0].reason, expected_reason);
            }
        }

        let mut untagged = route(v4(32), RouteOrigin::Ebgp, Vec::new());
        untagged.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::CommunitiesPartial(vec![0x0001_0002]),
        ]);
        assert!(derive_desired(config, &[untagged]).is_empty());
    }

    #[test]
    fn blackhole_reap_deferral_override_parses_valid_seconds() {
        assert_eq!(
            blackhole_reap_deferral_override(Some("5")),
            Some(Duration::from_secs(5))
        );
        // Zero is meaningful (reap on the first eligible pass), not
        // "unset" — the escape hatch must be able to express it.
        assert_eq!(
            blackhole_reap_deferral_override(Some("0")),
            Some(Duration::from_secs(0))
        );
        // Surrounding whitespace is tolerated, matching the
        // RUSTBGPD_EVPN_ADOPTION_REAP_DEFERRAL_SECS precedent.
        assert_eq!(
            blackhole_reap_deferral_override(Some(" 500 ")),
            Some(Duration::from_secs(500))
        );
    }

    #[test]
    fn blackhole_reap_deferral_override_rejects_invalid_and_unset() {
        assert_eq!(blackhole_reap_deferral_override(None), None);
        assert_eq!(blackhole_reap_deferral_override(Some("")), None);
        assert_eq!(blackhole_reap_deferral_override(Some("abc")), None);
        assert_eq!(blackhole_reap_deferral_override(Some("-1")), None);
        assert_eq!(blackhole_reap_deferral_override(Some("5s")), None);
        assert_eq!(blackhole_reap_deferral_override(Some("1.5")), None);
    }

    #[test]
    fn host_prefix_detection_handles_v4_and_v6() {
        assert!(is_host_prefix(v4(32)));
        assert!(is_host_prefix(v6(128)));
        assert!(!is_host_prefix(v4(31)));
        assert!(!is_host_prefix(v6(127)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_route_entry_parses_marker_and_default_routes() {
        // A row built by our own install path parses back as a marker
        // entry for the same prefix.
        let host_v4 = v4(32);
        let msg = build_blackhole_route(host_v4);
        let entry = kernel_route_entry(&msg).expect("main-table route should parse");
        assert_eq!(entry.prefix, host_v4);
        assert!(entry.marker);

        // A default route without a Destination attribute parses as the
        // unspecified /0 of its family; a non-zero length without a
        // Destination attribute is unparseable and skipped.
        let default_v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        let mut default_route = build_blackhole_route(default_v4);
        default_route.attributes.clear();
        let entry = kernel_route_entry(&default_route).expect("default route should parse");
        assert_eq!(entry.prefix, default_v4);

        let default_v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0));
        let mut default_route = build_blackhole_route(default_v6);
        default_route.attributes.clear();
        let entry = kernel_route_entry(&default_route).expect("v6 default route should parse");
        assert_eq!(entry.prefix, default_v6);

        let mut headless_host = build_blackhole_route(host_v4);
        headless_host.attributes.clear();
        assert!(kernel_route_entry(&headless_host).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_route_entry_skips_other_tables_and_flags_foreign_rows() {
        use netlink_packet_route::route::{RouteAttribute, RouteProtocol, RouteType};

        let host_v4 = v4(32);
        let mut other_table = build_blackhole_route(host_v4);
        other_table.header.table = 100;
        assert!(kernel_route_entry(&other_table).is_none());

        let mut unicast = build_blackhole_route(host_v4);
        unicast.header.kind = RouteType::Unicast;
        let entry = kernel_route_entry(&unicast).expect("foreign row should still parse");
        assert!(!entry.marker);

        let mut static_blackhole = build_blackhole_route(host_v4);
        static_blackhole.header.protocol = RouteProtocol::Static;
        let entry = kernel_route_entry(&static_blackhole).expect("foreign row should still parse");
        assert!(!entry.marker);

        // A blackhole nexthop object gives the row our type, too.
        for prefix in [host_v4, v6(128)] {
            let mut object = build_blackhole_route(prefix);
            assert!(kernel_route_entry(&object).unwrap().marker);
            object.attributes.push(RouteAttribute::NhId(7));
            assert!(!kernel_route_entry(&object).unwrap().marker, "{prefix}");
        }
    }

    /// Poll `future` once so its request is queued, then leave it pending.
    #[cfg(target_os = "linux")]
    async fn poll_once<F>(mut future: std::pin::Pin<&mut F>)
    where
        F: Future + ?Sized,
    {
        std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(_) => {
                panic!("future completed before it was expected to pend")
            }
        })
        .await;
    }

    /// A request socket whose driver is never polled: requests are queued but
    /// never reach the kernel.
    #[cfg(target_os = "linux")]
    #[allow(
        clippy::type_complexity,
        reason = "the rtnetlink connection is held apart so the test can drop it"
    )]
    fn unpolled_request_fib() -> (
        rtnetlink::proto::Connection<netlink_packet_route::RouteNetlinkMessage>,
        LinuxBlackholeFib,
    ) {
        let (mut connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        // Set before the driver is spawned; otherwise the terminators are
        // consumed and a dead connection looks like a clean reply.
        connection.set_forward_ack(true);
        connection.set_forward_done(true);
        let driver = tokio::spawn(std::future::pending::<()>());
        let fib = LinuxBlackholeFib {
            requests: Some(crate::netlink_request::RequestSocket::from_parts(
                handle, driver,
            )),
            kernel_route_events: None,
        };
        (connection, fib)
    }

    /// A dropped connection ends the reply stream with no acknowledgement.
    /// Install, remove and dump alike must report an unknown outcome, never
    /// success, and retire the socket whose reply can no longer be matched.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn dropped_connection_is_unconfirmed_and_retires_the_socket() {
        for op in [DiscardOp::Install, DiscardOp::Remove] {
            let (connection, mut fib) = unpolled_request_fib();
            let mut request = match op {
                DiscardOp::Install => fib.install(v4_host(66)),
                DiscardOp::Remove => fib.remove(v4_host(66)),
            };
            poll_once(request.as_mut()).await;
            drop(connection);
            let result = request.await;
            assert!(
                matches!(result, Err(BlackholeFibError::Unconfirmed(_))),
                "{op:?} with no confirmation must not report success: {result:?}"
            );
            assert!(fib.requests.is_none(), "{op:?} must retire the socket");
        }

        let (connection, mut fib) = unpolled_request_fib();
        let mut dump = fib.dump();
        poll_once(dump.as_mut()).await;
        drop(connection);
        let result = dump.await;
        assert!(
            matches!(result, Err(BlackholeFibError::Unconfirmed(_))),
            "a truncated dump must not look complete: {result:?}"
        );
        assert!(fib.requests.is_none(), "the dump must retire the socket");
    }

    /// A connection already gone when the request is built can never have
    /// submitted it, so it is a known failure, not an unknown outcome.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn closed_connection_is_known_and_retires_the_socket() {
        let (connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        let driver = tokio::spawn(std::future::pending::<()>());
        let mut fib = LinuxBlackholeFib {
            requests: Some(crate::netlink_request::RequestSocket::from_parts(
                handle, driver,
            )),
            kernel_route_events: None,
        };
        drop(connection);
        let result = fib.install(v4_host(66)).await;
        assert!(
            matches!(&result, Err(BlackholeFibError::Known(_))),
            "a request that was never sent is a known failure: {result:?}"
        );
        assert!(fib.requests.is_none(), "the dead socket must be retired");
    }

    /// Retiring the programming socket leaves the kernel route-event feed
    /// alone, and the next dump reopens it.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn reset_after_timeout_retires_only_the_request_socket() {
        let (connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        drop(connection);
        let (_event_tx, events) = mpsc::channel(4);
        let driver = tokio::spawn(std::future::pending::<()>());
        let mut fib = LinuxBlackholeFib {
            requests: Some(crate::netlink_request::RequestSocket::from_parts(
                handle, driver,
            )),
            kernel_route_events: Some(events),
        };
        fib.reset_after_timeout();
        assert!(fib.requests.is_none(), "the request socket must be retired");
        assert!(
            fib.kernel_route_events.is_some(),
            "the notification feed must survive a retired request socket"
        );
        fib.dump()
            .await
            .expect("read-only dump reopens the request socket");
        assert!(fib.requests.is_some(), "the retired socket was reopened");
    }

    #[tokio::test(start_paused = true)]
    async fn route_events_are_debounced_before_rib_query() {
        let prefix = v4(32);
        let (rib_tx, query_count, events_tx) = rib_with_events(vec![route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )]);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            run_loop(
                BlackholeConfig {
                    enabled: true,
                    allow_broad_prefixes: false,
                    ..BlackholeConfig::default()
                },
                rib_tx.clone(),
                rib_tx,
                FakeFib::default(),
                metrics,
                status_tx,
                task_shutdown,
                Arc::new(std::sync::OnceLock::new()),
                OwnershipState::ephemeral([]),
            )
            .await;
        });

        crate::test_support::check_route_event_window(
            &events_tx,
            Arc::new(route_event(prefix)),
            &query_count,
        )
        .await;

        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn route_event_debounce_waits_after_idle() {
        let prefix = v4(32);
        let (rib_tx, query_count, events_tx) = rib_with_events(vec![route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )]);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            run_loop(
                BlackholeConfig {
                    enabled: true,
                    allow_broad_prefixes: false,
                    ..BlackholeConfig::default()
                },
                rib_tx.clone(),
                rib_tx,
                FakeFib::default(),
                metrics,
                status_tx,
                task_shutdown,
                Arc::new(std::sync::OnceLock::new()),
                OwnershipState::ephemeral([]),
            )
            .await;
        });

        for _ in 0..20 {
            if events_tx.receiver_count() > 0 && query_count.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(query_count.load(Ordering::SeqCst), 1);

        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE + Duration::from_millis(50)).await;
        events_tx.send(Arc::new(route_event(prefix))).unwrap();
        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE / 2).await;
        tokio::task::yield_now().await;

        assert_eq!(
            query_count.load(Ordering::SeqCst),
            1,
            "first route event after idle should wait for the debounce window"
        );

        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE).await;
        tokio::task::yield_now().await;
        assert_eq!(query_count.load(Ordering::SeqCst), 2);

        shutdown.cancel();
        task.await.unwrap();
    }

    // --- Kernel route-drift classifier (`kernel_route_drift_wakes`) ---

    fn drift_event(
        kind: KernelRouteEventKind,
        table_id: u32,
        prefix: Option<Prefix>,
        protocol_is_bgp: bool,
        route_type: KernelRouteType,
    ) -> KernelRouteEvent {
        KernelRouteEvent {
            kind,
            table_id,
            metric: 0,
            prefix,
            oif: None,
            on_link: false,
            protocol: if protocol_is_bgp { 186 } else { 4 },
            route_type,
        }
    }

    fn owned_blackhole(peer: IpAddr) -> OwnedBlackhole {
        OwnedBlackhole {
            peer,
            peer_interface: None,
        }
    }

    fn owned_with(prefix: Prefix) -> HashMap<Prefix, OwnedBlackhole> {
        HashMap::from([(
            prefix,
            OwnedBlackhole {
                peer: "198.51.100.1".parse().unwrap(),
                peer_interface: None,
            },
        )])
    }

    #[test]
    fn drift_del_of_marker_row_in_main_wakes() {
        let event = drift_event(
            KernelRouteEventKind::Del,
            RT_TABLE_MAIN,
            Some(v4(32)),
            true,
            KernelRouteType::BlackHole,
        );
        // Marker-based, not owned-based: an adopted-but-unclaimed crash
        // leftover being swept must wake too.
        assert!(kernel_route_drift_wakes(&event, &HashMap::new()));
    }

    #[test]
    fn drift_del_outside_main_table_does_not_wake() {
        let event = drift_event(
            KernelRouteEventKind::Del,
            1000,
            Some(v4(32)),
            true,
            KernelRouteType::BlackHole,
        );
        assert!(!kernel_route_drift_wakes(&event, &owned_with(v4(32))));
    }

    #[test]
    fn drift_del_of_non_marker_row_does_not_wake() {
        // Host churn in main: wrong protocol or wrong route type.
        for event in [
            drift_event(
                KernelRouteEventKind::Del,
                RT_TABLE_MAIN,
                Some(v4(32)),
                false,
                KernelRouteType::BlackHole,
            ),
            drift_event(
                KernelRouteEventKind::Del,
                RT_TABLE_MAIN,
                Some(v4(32)),
                true,
                KernelRouteType::Unicast,
            ),
        ] {
            assert!(!kernel_route_drift_wakes(&event, &owned_with(v4(32))));
        }
    }

    #[test]
    fn drift_new_foreign_row_on_owned_prefix_wakes() {
        // `ip route replace` clobbering a discard row.
        let event = drift_event(
            KernelRouteEventKind::New,
            RT_TABLE_MAIN,
            Some(v4(32)),
            false,
            KernelRouteType::Unicast,
        );
        assert!(kernel_route_drift_wakes(&event, &owned_with(v4(32))));
    }

    #[test]
    fn drift_new_foreign_row_off_owned_prefix_does_not_wake() {
        let owned = owned_with(v4(32));
        for event in [
            drift_event(
                KernelRouteEventKind::New,
                RT_TABLE_MAIN,
                Some(v4(24)),
                false,
                KernelRouteType::Unicast,
            ),
            drift_event(
                KernelRouteEventKind::New,
                RT_TABLE_MAIN,
                None,
                false,
                KernelRouteType::Unicast,
            ),
        ] {
            assert!(!kernel_route_drift_wakes(&event, &owned));
        }
    }

    #[test]
    fn drift_new_marker_row_does_not_wake() {
        // Our own install echo.
        let event = drift_event(
            KernelRouteEventKind::New,
            RT_TABLE_MAIN,
            Some(v4(32)),
            true,
            KernelRouteType::BlackHole,
        );
        assert!(!kernel_route_drift_wakes(&event, &owned_with(v4(32))));
    }

    #[tokio::test]
    async fn kernel_drift_event_wakes_actor_before_periodic_interval() {
        let prefix = v4(32);
        let (rib_tx, query_count, _events_tx) = rib_with_events(vec![route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )]);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let (drift_tx, drift_rx) = mpsc::channel(64);
        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            run_loop(
                BlackholeConfig {
                    enabled: true,
                    allow_broad_prefixes: false,
                    ..BlackholeConfig::default()
                },
                rib_tx.clone(),
                rib_tx,
                FakeFib {
                    kernel_events: Some(drift_rx),
                    ..FakeFib::default()
                },
                metrics,
                status_tx,
                task_shutdown,
                Arc::new(std::sync::OnceLock::new()),
                OwnershipState::ephemeral([]),
            )
            .await;
        });

        for _ in 0..20 {
            if query_count.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(query_count.load(Ordering::SeqCst), 1);

        // A burst of marker-row deletes coalesces into one reconcile
        // after the debounce window — no 30 s wait.
        for _ in 0..5 {
            drift_tx
                .send(drift_event(
                    KernelRouteEventKind::Del,
                    RT_TABLE_MAIN,
                    Some(prefix),
                    true,
                    KernelRouteType::BlackHole,
                ))
                .await
                .unwrap();
        }
        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE + Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(query_count.load(Ordering::SeqCst), 2);

        // Unrelated main-table churn does not wake the actor.
        drift_tx
            .send(drift_event(
                KernelRouteEventKind::Del,
                RT_TABLE_MAIN,
                Some(prefix),
                false,
                KernelRouteType::Unicast,
            ))
            .await
            .unwrap();
        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE + Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(query_count.load(Ordering::SeqCst), 2);

        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn reconcile_installs_eligible_route_once() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;

        assert_eq!(fib.install_calls, vec![prefix]);
        assert!(owned.contains_key(&prefix));
        assert_eq!(fib.receipt_disk, Some([prefix].into()));
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].reason, "installed");
    }

    /// A BLACKHOLE route from a link-local neighbor reports the interface
    /// its session recorded, and the owned row keeps it after the route
    /// is withdrawn and the kernel remove fails.
    #[tokio::test]
    async fn reconcile_rows_carry_the_scoped_source_interface() {
        let prefix = v4(32);
        let mut scoped = route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        );
        scoped.peer = PeerId::from_addr("fe80::1".parse().unwrap());
        scoped.aspa_context = rustbgpd_rib::route::AspaContextId::intern_scoped(
            rustbgpd_wire::AspaValidationContext::default(),
            Some("eth0"),
        );
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![scoped.clone()],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].peer_interface.as_deref(), Some("eth0"));

        // The installed discard's best route moves to the eth1 neighbor.
        let mut moved = scoped;
        moved.aspa_context = rustbgpd_rib::route::AspaContextId::intern_scoped(
            rustbgpd_wire::AspaValidationContext::default(),
            Some("eth1"),
        );
        let statuses =
            reconcile_for_test(vec![moved], &mut fib, &mut owned, &mut rejected, &metrics).await;
        assert_eq!(statuses[0].reason, "owned");
        assert_eq!(statuses[0].peer_interface.as_deref(), Some("eth1"));

        fib.fail_remove.insert(prefix, "busy".to_string());
        let statuses =
            reconcile_for_test(Vec::new(), &mut fib, &mut owned, &mut rejected, &metrics).await;
        assert_eq!(statuses[0].reason, "remove_failed");
        assert_eq!(statuses[0].peer_interface.as_deref(), Some("eth1"));
    }

    #[tokio::test]
    async fn reconcile_failed_remove_stays_visible() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        fib.fail_remove.insert(prefix, "busy".to_string());
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::from([(
            prefix,
            OwnedBlackhole {
                peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                peer_interface: None,
            },
        )]);
        let mut rejected = HashSet::new();

        let statuses =
            reconcile_for_test(Vec::new(), &mut fib, &mut owned, &mut rejected, &metrics).await;

        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(owned.contains_key(&prefix));
        assert!(fib.receipt.as_ref().unwrap().contains(&prefix));
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, BlackholeState::Failed);
        assert_eq!(statuses[0].reason, "remove_failed");
    }

    /// One reconcile pass under an outer bound. A request future the fake
    /// never settles must be bounded by the pass itself; without a
    /// per-request deadline this returns `None` (with paused time the
    /// bound fires at once) instead of hanging the suite.
    async fn bounded_pass(
        state: &mut ReconcilerState,
        fib: &mut FakeFib,
        routes: Vec<Route>,
    ) -> Option<Vec<BlackholeStatus>> {
        tokio::time::timeout(Duration::from_secs(120), pass(state, fib, routes))
            .await
            .ok()
    }

    /// A default actor with the given in-memory receipt.
    fn actor(receipt: impl IntoIterator<Item = Prefix>) -> ReconcilerState {
        ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral(receipt),
        )
    }

    /// An actor whose startup sweep already ran, with confirmed owned rows.
    fn adopting(owned: &[Prefix], receipt: &[Prefix]) -> ReconcilerState {
        let mut state = actor(receipt.iter().copied());
        state.adoption.swept = true;
        for prefix in owned {
            state.owned.insert(
                *prefix,
                owned_blackhole(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            );
        }
        state
    }

    /// Read the persisted receipt without going through the live store.
    fn receipt_file(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("blackhole-owned.json")).unwrap_or_default()
    }

    fn receipt_prefixes(dir: &Path) -> Vec<String> {
        let raw = receipt_file(dir);
        if raw.is_empty() {
            return Vec::new();
        }
        let value: serde_json::Value =
            serde_json::from_str(&raw).expect("ownership receipt must be valid JSON");
        let mut prefixes: Vec<String> = value["prefixes"]
            .as_array()
            .expect("receipt prefixes array")
            .iter()
            .map(|prefix| prefix.as_str().expect("receipt prefix string").to_owned())
            .collect();
        prefixes.sort();
        prefixes
    }

    /// An install whose reply never arrives may have been applied. The
    /// receipt is the only evidence that the row can exist, so it must
    /// survive the pass; the next fresh dump confirms the marker row and
    /// claims it instead of reinstalling.
    #[tokio::test(start_paused = true)]
    async fn unanswered_install_keeps_receipt_until_fresh_dump_confirms_route() {
        let prefix = v4_host(70);
        let routes = blackholed(&[prefix]);
        let mut fib = FakeFib::default();
        fib.hang_after_apply.insert(prefix);
        let mut state = actor([]);

        let statuses = bounded_pass(&mut state, &mut fib, routes.clone())
            .await
            .expect("an unanswered install must not stall the pass");
        assert_eq!(fib.install_calls, vec![prefix]);
        assert!(
            fib.installed.contains(&prefix),
            "the fake applied the request"
        );
        assert!(
            state.ownership.prefixes.contains(&prefix),
            "the receipt must survive an install whose reply was lost"
        );
        assert!(
            !state.owned.contains_key(&prefix),
            "an unconfirmed install is not ownership"
        );
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Failed, "install_unknown")
        );

        let statuses = bounded_pass(&mut state, &mut fib, routes)
            .await
            .expect("the confirming pass must complete");
        assert!(
            state.owned.contains_key(&prefix),
            "a fresh dump showing the marker row confirms ownership"
        );
        assert!(state.ownership.prefixes.contains(&prefix));
        assert_eq!(
            fib.install_calls,
            vec![prefix],
            "a confirmed row is claimed, not reinstalled"
        );
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Installed, "owned")
        );
    }

    /// The same lost acknowledgement, but the kernel never applied the
    /// request. The next fresh dump reports the prefix absent, which
    /// releases the receipt and retries the install.
    #[tokio::test(start_paused = true)]
    async fn unanswered_install_missing_from_fresh_dump_is_released_and_reinstalled() {
        let prefix = v4_host(71);
        let routes = blackholed(&[prefix]);
        let mut fib = FakeFib::default();
        fib.hang_install.insert(prefix);
        let mut state = actor([]);

        let statuses = bounded_pass(&mut state, &mut fib, routes.clone())
            .await
            .expect("an unanswered install must not stall the pass");
        assert!(!fib.installed.contains(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));
        assert!(!state.owned.contains_key(&prefix));
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Failed, "install_unknown")
        );

        let statuses = bounded_pass(&mut state, &mut fib, routes)
            .await
            .expect("the settling pass must complete");
        assert_eq!(fib.install_calls, vec![prefix, prefix]);
        assert!(state.owned.contains_key(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Installed, "installed")
        );
    }

    /// A withdrawn prefix whose install was never acknowledged must not
    /// be dropped from the receipt on withdrawal. A fresh dump showing
    /// the marker row turns it into confirmed ownership, and the ordinary
    /// withdrawal removes the kernel row.
    #[tokio::test(start_paused = true)]
    async fn withdrawn_unanswered_install_is_removed_after_fresh_dump() {
        let prefix = v4_host(72);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        fib.hang_after_apply.insert(prefix);
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );
        let statuses = bounded_pass(&mut state, &mut fib, blackholed(&[prefix]))
            .await
            .expect("an unanswered install must not stall the pass");
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Failed, "install_unknown")
        );
        assert!(
            receipt_file(dir.path()).contains(&format!("\"{prefix}\"")),
            "the unknown install must be durably receipted after the pass"
        );

        bounded_pass(&mut state, &mut fib, Vec::new())
            .await
            .expect("the withdrawal pass must complete");
        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(!fib.installed.contains(&prefix));
        assert!(state.owned.is_empty());
        assert!(state.ownership.prefixes.is_empty());
        assert_eq!(
            receipt_file(dir.path()),
            "",
            "the settled and removed prefix is durably released"
        );
    }

    /// A failed dump cannot confirm or deny an uncertain install, so the
    /// receipt and the kernel row must be left alone; a later withdrawal
    /// must not delete a row it cannot first verify. The uncertain install
    /// stays visible as `install_unknown` while the active gauge excludes it.
    #[tokio::test(start_paused = true)]
    async fn failed_dump_keeps_withdrawn_unanswered_install_receipt() {
        let prefix = v4_host(73);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        let mut fib = FakeFib::default();
        fib.hang_after_apply.insert(prefix);
        let mut state = actor([]);
        let advertised = vec![route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        tokio::time::timeout(
            Duration::from_secs(120),
            reconcile_once(
                enabled(),
                &rib_with_routes(advertised),
                &mut fib,
                &metrics,
                &status_tx,
                &mut state,
            ),
        )
        .await
        .expect("an unanswered install must not stall the pass");
        assert_eq!(
            reason_of(&status_rx.borrow(), prefix),
            (BlackholeState::Failed, "install_unknown")
        );
        assert!((gauge_value(&metrics, "bgp_blackhole_discard_active")).abs() < f64::EPSILON);
        assert!(state.ownership.prefixes.contains(&prefix));
        assert!(!state.owned.contains_key(&prefix));

        fib.fail_dump = Some("netlink dump down".to_string());
        tokio::time::timeout(
            Duration::from_secs(120),
            reconcile_once(
                enabled(),
                &rib_with_routes(Vec::new()),
                &mut fib,
                &metrics,
                &status_tx,
                &mut state,
            ),
        )
        .await
        .expect("a degraded pass must still complete");
        let degraded = status_rx.borrow().clone();
        assert_eq!(
            reason_of(&degraded, prefix),
            (BlackholeState::Failed, "install_unknown"),
            "unknown install must stay visible after a failed dump: {degraded:?}"
        );
        assert_eq!(degraded.len(), 1);
        assert!(gauge_value(&metrics, "bgp_blackhole_discard_active").abs() < f64::EPSILON);
        assert!(state.ownership.prefixes.contains(&prefix));
        assert!(!state.owned.contains_key(&prefix));
        assert_eq!(fib.remove_calls, Vec::<Prefix>::new());
        assert!(fib.installed.contains(&prefix));

        fib.fail_dump = None;
        tokio::time::timeout(
            Duration::from_secs(120),
            reconcile_once(
                enabled(),
                &rib_with_routes(Vec::new()),
                &mut fib,
                &metrics,
                &status_tx,
                &mut state,
            ),
        )
        .await
        .expect("the recovery dump must complete");
        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(!fib.installed.contains(&prefix));
        assert!(state.owned.is_empty());
        assert!(state.ownership.prefixes.is_empty());
        assert!(status_rx.borrow().is_empty());
        assert!(gauge_value(&metrics, "bgp_blackhole_discard_active").abs() < f64::EPSILON);
    }

    /// An unanswered dump retires the kernel connection for the pass: no
    /// install or remove may run on a socket whose replies cannot be
    /// matched, and every removal would otherwise burn its own deadline.
    #[tokio::test(start_paused = true)]
    async fn unanswered_dump_degrades_without_touching_owned_rows() {
        let owned = v4_host(74);
        let desired = v4_host(75);
        let mut fib = FakeFib {
            hang_dump: true,
            ..FakeFib::default()
        };
        fib.installed.insert(owned);
        let mut state = adopting(&[owned], &[owned]);

        let statuses = bounded_pass(&mut state, &mut fib, blackholed(&[desired]))
            .await
            .expect("an unanswered dump must be bounded by the pass");
        assert_eq!(fib.dump_calls, 1);
        assert_eq!(fib.install_calls.as_slice(), &[] as &[Prefix]);
        assert_eq!(fib.remove_calls.as_slice(), &[] as &[Prefix]);
        assert!(state.owned.contains_key(&owned));
        assert!(state.ownership.prefixes.contains(&owned));
        assert_eq!(
            reason_of(&statuses, desired),
            (BlackholeState::Failed, "dump_failed")
        );
    }

    /// One unanswered install ends the pass's kernel work. A candidate
    /// whose request was never sent is not uncertain: it is released from
    /// the write-ahead receipt rather than left for the next snapshot.
    #[tokio::test(start_paused = true)]
    async fn unanswered_install_stops_the_batch_after_one_deadline() {
        let first = v4_host(76);
        let second = v4_host(77);
        let mut fib = FakeFib::default();
        fib.hang_after_apply.insert(first);
        let (_dir, pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        let routes = blackholed(&[first, second]);

        let statuses = bounded_pass(&mut state, &mut fib, routes)
            .await
            .expect("an unanswered install must not stall the pass");
        assert_eq!(
            fib.install_calls,
            vec![first],
            "the second request must not start its own deadline"
        );
        assert!(state.ownership.prefixes.contains(&first));
        assert!(
            !state.ownership.prefixes.contains(&second),
            "a request never sent is known not applied"
        );
        assert_eq!(
            reason_of(&statuses, first),
            (BlackholeState::Failed, "install_unknown")
        );
        assert_eq!(
            reason_of(&statuses, second),
            (BlackholeState::Failed, "kernel_unresponsive")
        );

        // A second writer installs the same marker we would have sent.
        // Restart with no BGP intent and an expired reap deferral.
        drop(state);
        fib.installed.insert(second);
        let mut restarted = ReconcilerState::new(
            enabled(),
            reapable_adoption().reap_after,
            OwnershipState::load(Some(pinned)),
        );
        assert_eq!(restarted.ownership.prefixes, [first].into());
        pass(&mut restarted, &mut fib, Vec::new()).await;
        assert_eq!(fib.remove_calls, [first]);
        assert_eq!(fib.installed, [second].into());
    }

    /// An unanswered remove keeps ownership and stops the pass's kernel
    /// work, exactly like a known remove error but with the outcome
    /// recorded as unknown.
    #[tokio::test(start_paused = true)]
    async fn unanswered_remove_keeps_ownership_and_stops_the_batch() {
        let first = v4_host(78);
        let second = v4_host(79);
        let new = v4_host(80);
        let mut fib = FakeFib::default();
        fib.installed.extend([first, second]);
        fib.hang_remove.extend([first, second]);
        let mut state = adopting(&[first, second], &[first, second]);

        let statuses = bounded_pass(&mut state, &mut fib, blackholed(&[new]))
            .await
            .expect("an unanswered remove must not stall the pass");
        let &[attempted] = fib.remove_calls.as_slice() else {
            panic!("expected exactly one delete, got {:?}", fib.remove_calls);
        };
        let skipped = if attempted == first { second } else { first };
        assert_eq!(fib.install_calls.as_slice(), &[] as &[Prefix]);
        assert!(state.owned.contains_key(&first));
        assert!(state.owned.contains_key(&second));
        assert!(state.ownership.prefixes.contains(&first));
        assert!(state.ownership.prefixes.contains(&second));
        assert_eq!(
            reason_of(&statuses, attempted),
            (BlackholeState::Failed, "remove_unknown")
        );
        assert_eq!(
            reason_of(&statuses, skipped),
            (BlackholeState::Failed, "kernel_unresponsive")
        );
        assert_eq!(
            reason_of(&statuses, new),
            (BlackholeState::Failed, "kernel_unresponsive"),
            "an install the interrupted pass skipped must still be visible"
        );
    }

    /// An unanswered delete is not retried on evidence that cannot settle it:
    /// neither a degraded pass after a known dump failure nor shutdown drain
    /// may issue the delete again. Only fresh dumps release ownership.
    #[tokio::test(start_paused = true)]
    async fn unanswered_remove_waits_for_a_fresh_dump_before_any_retry() {
        let prefix = v4_host(81);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        fib.hang_remove.insert(prefix);
        let mut state = adopting(&[prefix], &[prefix]);

        let statuses = bounded_pass(&mut state, &mut fib, Vec::new())
            .await
            .expect("an unanswered remove must not stall the pass");
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Failed, "remove_unknown")
        );
        assert!(state.owned.contains_key(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));

        fib.fail_dump = Some("netlink dump down".to_string());
        bounded_pass(&mut state, &mut fib, Vec::new())
            .await
            .expect("a degraded pass must still complete");
        assert_eq!(
            fib.remove_calls,
            vec![prefix],
            "no delete on evidence that cannot settle the first one"
        );
        assert!(state.owned.contains_key(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));

        let metrics = BgpMetrics::with_registry(Registry::new());
        drain_owned(&mut fib, &metrics, &mut state).await;
        assert_eq!(
            fib.remove_calls,
            vec![prefix],
            "shutdown must not retry an unsettled delete"
        );
        assert!(state.owned.contains_key(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));

        fib.fail_dump = None;
        fib.installed.remove(&prefix);
        miss_until_released(&mut state, &mut fib, Vec::new()).await;
        assert!(state.owned.is_empty());
        assert_eq!(
            fib.remove_calls,
            vec![prefix],
            "fresh dumps settled it without another delete"
        );
    }

    /// An unknown reap delete keeps its pending adoption. Once the row
    /// counts as gone, the receipt and the pending row must be released
    /// together: a retried reap that found the receipt already clear would
    /// disable ownership for every later install.
    #[tokio::test(start_paused = true)]
    async fn settled_lost_reap_keeps_ownership_available() {
        let leftover = v4_host(82);
        let new = v4_host(83);
        let mut fib = FakeFib::default();
        fib.installed.insert(leftover);
        fib.hang_remove.insert(leftover);
        let mut state = actor([leftover]);
        state.adoption = reapable_adoption();
        state.adoption.swept = true;
        state.adoption.pending.insert(leftover);

        let statuses = bounded_pass(&mut state, &mut fib, Vec::new())
            .await
            .expect("an unanswered reap must not stall the pass");
        assert_eq!(
            reason_of(&statuses, leftover),
            (BlackholeState::Failed, "remove_unknown")
        );
        assert!(state.adoption.pending.contains(&leftover));
        assert!(state.ownership.prefixes.contains(&leftover));

        fib.installed.remove(&leftover);
        miss_until_released(&mut state, &mut fib, Vec::new()).await;
        assert!(state.adoption.pending.is_empty());
        assert!(state.ownership.prefixes.is_empty());
        assert!(
            state.ownership.available,
            "settling the reap must not disable ownership"
        );

        let statuses = bounded_pass(&mut state, &mut fib, blackholed(&[new]))
            .await
            .expect("the install pass must complete");
        assert_eq!(
            reason_of(&statuses, new),
            (BlackholeState::Installed, "installed")
        );
        assert!(state.owned.contains_key(&new));
    }

    #[tokio::test]
    async fn reconcile_rejection_counter_counts_transitions_only() {
        let prefix = v4(24);
        let routes = vec![route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let _ = reconcile_for_test(
            routes.clone(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;
        let _ = reconcile_for_test(routes, &mut fib, &mut owned, &mut rejected, &metrics).await;

        let rejected_total = counter_value(
            &metrics,
            "bgp_blackhole_discard_rejected_total",
            "reason",
            "broad_prefix",
        );
        assert!(
            (rejected_total - 1.0).abs() < f64::EPSILON,
            "expected one broad_prefix rejection transition, got {rejected_total}"
        );
    }

    #[tokio::test]
    async fn adopted_pending_consumes_cap_and_is_preserved() {
        let pending = v4_host(65);
        let over_cap = v4_host(64);
        let candidate = v4_host(66);
        let mut fib = FakeFib::default();
        fib.installed.insert(pending);
        fib.installed.insert(over_cap);
        fib.receipt = Some([pending, over_cap].into());
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();
        let statuses = reconcile_for_test_with_config_and_adoption(
            vec![route(
                candidate,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
            capped(1),
        )
        .await;
        assert!(adoption.pending.contains(&pending));
        assert!(adoption.pending.contains(&over_cap));
        assert!(fib.installed.contains(&pending));
        assert!(fib.installed.contains(&over_cap));
        assert_eq!(fib.install_calls.len(), 0);
        assert!(
            statuses
                .iter()
                .any(|s| s.prefix == candidate && s.reason == "active_limit_exceeded")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn active_limit_to_rate_limit_transitions_count_once_per_reason() {
        let old = v4_host(65);
        let next = v4_host(66);
        let peer = OwnedBlackhole {
            peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            peer_interface: None,
        };
        let mut fib = FakeFib::default();
        fib.installed.insert(old);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let mut state = ReconcilerState::new(
            BlackholeConfig {
                enabled: true,
                max_active: Some(1),
                install_rate_per_minute: Some(4),
                install_burst: Some(1),
                ..BlackholeConfig::default()
            },
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([old]),
        );
        state.adoption.swept = true;
        state.owned.insert(old, peer);
        assert_eq!(state.limits.admit(0, tokio::time::Instant::now()), Ok(()));
        let both = rib_with_routes(vec![
            route(
                old,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
            route(
                next,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
        ]);
        reconcile_once(capped(1), &both, &mut fib, &metrics, &status_tx, &mut state).await;
        let only_next = rib_with_routes(vec![route(
            next,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )]);
        reconcile_once(
            capped(1),
            &only_next,
            &mut fib,
            &metrics,
            &status_tx,
            &mut state,
        )
        .await;
        reconcile_once(
            capped(1),
            &only_next,
            &mut fib,
            &metrics,
            &status_tx,
            &mut state,
        )
        .await;
        assert!(
            (counter_value(
                &metrics,
                "bgp_blackhole_discard_rejected_total",
                "reason",
                "active_limit_exceeded"
            ) - 1.0)
                .abs()
                < f64::EPSILON
        );
        assert!(
            (counter_value(
                &metrics,
                "bgp_blackhole_discard_rejected_total",
                "reason",
                "install_rate_limited"
            ) - 1.0)
                .abs()
                < f64::EPSILON
        );
    }

    #[tokio::test]
    async fn failed_removal_retains_cap_while_successful_withdrawal_frees_it() {
        let old = v4_host(65);
        let next = v4_host(66);
        let desired = vec![route(
            next,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let peer = OwnedBlackhole {
            peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            peer_interface: None,
        };
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut fib = FakeFib::default();
        fib.installed.insert(old);
        fib.fail_remove.insert(old, "busy".to_string());
        let mut owned = HashMap::from([(old, peer)]);
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();
        let statuses = reconcile_for_test_with_config_and_adoption(
            desired.clone(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
            capped(1),
        )
        .await;
        assert!(owned.contains_key(&old));
        assert!(
            statuses
                .iter()
                .any(|s| s.prefix == next && s.reason == "active_limit_exceeded")
        );

        fib.fail_remove.clear();
        let statuses = reconcile_for_test_with_config_and_adoption(
            desired,
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
            capped(1),
        )
        .await;
        assert!(!owned.contains_key(&old));
        assert!(owned.contains_key(&next));
        assert!(
            statuses
                .iter()
                .any(|s| s.prefix == next && s.state == BlackholeState::Installed)
        );
    }

    /// A foreign row never takes the active slot. A failed install frees
    /// it: the admission cursor moves past the failed candidate, so the
    /// next pass writes the other candidate ahead and installs it.
    #[tokio::test]
    async fn failed_and_foreign_candidates_do_not_consume_active_capacity() {
        let first = v4_host(65);
        let second = v4_host(66);
        let routes = vec![
            route(
                first,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
            route(
                second,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
        ];
        for foreign in [false, true] {
            let mut fib = FakeFib::default();
            if foreign {
                fib.foreign.insert(first);
            } else {
                fib.fail_install.insert(first, "denied".to_string());
            }
            let mut state = ReconcilerState::new(
                capped(1),
                deferred_adoption().reap_after,
                OwnershipState::ephemeral([]),
            );
            for _ in 0..if foreign { 1 } else { 2 } {
                pass_with(capped(1), &mut state, &mut fib, routes.clone()).await;
            }
            assert!(state.owned.contains_key(&second), "foreign={foreign}");
            assert!(!state.owned.contains_key(&first));
        }
    }

    #[tokio::test]
    async fn reconcile_preserves_foreign_existing_route() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.foreign.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;

        assert_eq!(fib.install_calls.len(), 0);
        assert!(owned.is_empty());
        assert_eq!(statuses[0].state, BlackholeState::Failed);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
    }

    #[tokio::test]
    async fn reconcile_marks_owned_route_replaced_by_foreign_as_failed() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.foreign.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::from([(
            prefix,
            OwnedBlackhole {
                peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                peer_interface: None,
            },
        )]);
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;

        // One dump does not prove that our row is gone.
        assert!(owned.contains_key(&prefix));
        assert_eq!(fib.install_calls.len(), 0);
        assert_eq!(statuses[0].state, BlackholeState::Failed);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
    }

    /// A foreign route at another metric beside our marker row must not
    /// strand the discard route: ownership survives, and the withdrawal
    /// removes our row while the foreign row stays.
    #[tokio::test]
    async fn owned_route_beside_foreign_row_is_kept_and_removed_on_withdrawal() {
        let prefix = v4(32);
        let desired = vec![route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )];
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();

        let _ = reconcile_for_test_with_adoption(
            desired.clone(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;
        assert_eq!(fib.install_calls, vec![prefix]);
        assert_eq!(
            plain_counter_value(&metrics, "bgp_blackhole_discard_installed_total"),
            1.0
        );

        fib.foreign.insert(prefix);
        let statuses = reconcile_for_test_with_adoption(
            desired,
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;
        assert!(owned.contains_key(&prefix));
        assert!(fib.receipt.as_ref().unwrap().contains(&prefix));
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].reason, "owned");

        let statuses = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;
        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(!fib.installed.contains(&prefix));
        assert!(fib.foreign.contains(&prefix));
        assert!(owned.is_empty());
        assert!(fib.receipt.as_ref().unwrap().is_empty());
        assert_eq!(statuses.len(), 0);
        assert_eq!(
            plain_counter_value(&metrics, "bgp_blackhole_discard_withdrawn_total"),
            1.0
        );
    }

    /// After a restart, a receipt-backed marker row beside a foreign
    /// row is adopted and reaped, not forgotten in the kernel.
    #[tokio::test]
    async fn adopted_row_beside_foreign_row_is_reaped() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        fib.foreign.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = reapable_adoption();

        let _ = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(!fib.installed.contains(&prefix));
        assert!(fib.foreign.contains(&prefix));
        assert!(adoption.pending.is_empty());
        assert!(fib.receipt.as_ref().unwrap().is_empty());
        let reaped = plain_counter_value(&metrics, "bgp_blackhole_discard_reaped_total");
        assert!((reaped - 1.0).abs() < f64::EPSILON, "got {reaped}");
    }

    #[tokio::test]
    async fn reconcile_reinstalls_owned_route_missing_from_kernel() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::from([(
            prefix,
            OwnedBlackhole {
                peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                peer_interface: None,
            },
        )]);
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;

        assert_eq!(fib.install_calls, vec![prefix]);
        assert!(owned.contains_key(&prefix));
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].reason, "installed");
    }

    fn plain_counter_value(metrics: &BgpMetrics, name: &str) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .and_then(|family| {
                family
                    .get_metric()
                    .first()
                    .map(|metric| metric.get_counter().get_value())
            })
            .unwrap_or(0.0)
    }

    /// ADR-0079: a crash-leftover marker row for a still-desired prefix
    /// is claimed instead of blocking re-installation as foreign.
    #[tokio::test]
    async fn adoption_claims_marker_row_for_desired_prefix() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix); // crash leftover with our marker
        fib.receipt = Some([prefix].into());
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;

        assert!(
            fib.install_calls.is_empty(),
            "claiming must not re-write the identical kernel row"
        );
        assert!(owned.contains_key(&prefix));
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].reason, "adopted");
        assert_eq!(fib.receipt_disk, Some([prefix].into()));
        let adopted = plain_counter_value(&metrics, "bgp_blackhole_discard_adopted_total");
        assert!((adopted - 1.0).abs() < f64::EPSILON, "got {adopted}");
        assert!(
            (gauge_value(&metrics, "bgp_blackhole_discard_active") - 1.0).abs() < f64::EPSILON,
            "claim transition must not double count"
        );
    }

    /// ADR-0079: a claimed adopted row is owned like any other — a later
    /// BGP withdraw removes it from the kernel.
    #[tokio::test]
    async fn claimed_adopted_route_is_removed_when_withdrawn() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();

        let _ = reconcile_for_test_with_adoption(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;
        assert!(owned.contains_key(&prefix));

        let statuses = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(owned.is_empty());
        assert!(!fib.installed.contains(&prefix));
        assert_eq!(statuses.len(), 0);
    }

    /// ADR-0079 rule 3: an adopted-but-unclaimed row keeps discarding
    /// (and stays visible on the status surface) until the deferral
    /// deadline passes.
    #[tokio::test]
    async fn adopted_unclaimed_row_is_kept_and_visible_before_deadline() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();

        let statuses = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert!(fib.remove_calls.is_empty(), "must not reap before deadline");
        assert!(fib.installed.contains(&prefix));
        assert_eq!(fib.receipt_disk, Some([prefix].into()));
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].reason, "adopted_pending_reap");
        assert!(adoption.pending.contains(&prefix));
    }

    /// ADR-0079 rule 3: once the deferral passes, an adopted row no BGP
    /// route re-claimed is reaped from the kernel.
    #[tokio::test]
    async fn adopted_unclaimed_row_is_reaped_after_deadline() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = reapable_adoption();

        let statuses = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(!fib.installed.contains(&prefix));
        assert!(adoption.pending.is_empty());
        assert_eq!(statuses.len(), 0);
        let reaped = plain_counter_value(&metrics, "bgp_blackhole_discard_reaped_total");
        assert!((reaped - 1.0).abs() < f64::EPSILON, "got {reaped}");
    }

    /// If a crash-leftover row matches a route that is currently
    /// rejected by the BLACKHOLE preflight, publish one status row for
    /// the prefix. While the marker exists, the kernel reality wins:
    /// traffic is still being discarded until the deferral reaps it.
    #[tokio::test]
    async fn adopted_pending_replaces_rejected_status_for_same_prefix() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();

        let statuses = reconcile_for_test_with_adoption(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].prefix, prefix);
        assert_eq!(statuses[0].state, BlackholeState::Installed);
        assert_eq!(statuses[0].reason, "adopted_pending_reap");
        assert!(adoption.pending.contains(&prefix));
        let rejected_total = counter_value(
            &metrics,
            "bgp_blackhole_discard_rejected_total",
            "reason",
            "broad_prefix",
        );
        assert!(
            (rejected_total - 1.0).abs() < f64::EPSILON,
            "got {rejected_total}"
        );
    }

    /// After the deferral expires, the same rejected route keeps its
    /// normal rejected status if the adopted marker is reaped cleanly.
    #[tokio::test]
    async fn reaped_rejected_prefix_keeps_rejected_status() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = reapable_adoption();

        let statuses = reconcile_for_test_with_adoption(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert_eq!(fib.remove_calls, vec![prefix]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].prefix, prefix);
        assert_eq!(statuses[0].state, BlackholeState::Rejected);
        assert_eq!(statuses[0].reason, "broad_prefix");
        assert!(adoption.pending.is_empty());
    }

    /// An adopted row that disappears, or that another program replaces, is
    /// never deleted, also after the reap deadline. The daemon forgets it.
    #[tokio::test(start_paused = true)]
    async fn adopted_pending_row_that_is_gone_clears_without_reap() {
        for replaced in [false, true] {
            let prefix = v6(128);
            let mut fib = FakeFib::default();
            fib.installed.insert(prefix);
            let mut state = state_with_receipt([prefix]);
            let statuses = pass(&mut state, &mut fib, Vec::new()).await;
            assert_eq!(statuses[0].reason, "adopted_pending_reap");
            assert!(state.adoption.pending.contains(&prefix));

            fib.installed.remove(&prefix);
            if replaced {
                fib.foreign.insert(prefix);
            }
            state.adoption.reap_after = tokio::time::Instant::now();
            miss_until_released(&mut state, &mut fib, Vec::new()).await;

            assert_eq!(fib.remove_calls, []);
            assert_eq!(fib.foreign.contains(&prefix), replaced);
            assert!(state.adoption.pending.is_empty());
        }
    }

    /// Foreign (non-marker) kernel rows are never adopted, never reaped,
    /// and still block installs for their prefix.
    #[tokio::test]
    async fn foreign_rows_are_never_adopted_or_reaped() {
        let foreign_only = v4(32);
        let mut fib = FakeFib::default();
        fib.foreign.insert(foreign_only);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = reapable_adoption();

        let _ = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert_eq!(fib.remove_calls.len(), 0);
        assert!(adoption.pending.is_empty());
        let adopted = plain_counter_value(&metrics, "bgp_blackhole_discard_adopted_total");
        assert!(adopted.abs() < f64::EPSILON, "got {adopted}");
    }

    #[tokio::test(start_paused = true)]
    async fn withdraw_undesired_does_not_delete_foreign_ipv6_replacement_route() {
        let prefix = v6(128);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        assert!(fib.installed.contains(&prefix));
        assert!(state.owned.contains_key(&prefix));

        // Another routing writer replaces our IPv6 discard with a non-marker
        // unicast route at metric 1024 before the BGP withdrawal reconciles.
        fib.installed.remove(&prefix);
        fib.foreign.insert(prefix);

        miss_until_released(&mut state, &mut fib, Vec::new()).await;

        assert!(
            fib.remove_calls.is_empty(),
            "withdrawal must not send RTM_DELROUTE when kernel holds a foreign route: {:?}",
            fib.remove_calls
        );
        assert!(fib.foreign.contains(&prefix));
        assert_eq!(state.owned.len(), 0);
        assert_eq!(state.ownership.prefixes.len(), 0);
        assert_eq!(receipt_file(dir.path()), "");
    }

    #[tokio::test(start_paused = true)]
    async fn drain_owned_does_not_delete_foreign_ipv6_replacement_route() {
        let prefix = v6(128);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        fib.installed.remove(&prefix);
        fib.foreign.insert(prefix);

        let metrics = BgpMetrics::with_registry(Registry::new());
        drain_owned(&mut fib, &metrics, &mut state).await;

        assert!(
            fib.remove_calls.is_empty(),
            "shutdown drain must verify marker presence before deleting: {:?}",
            fib.remove_calls
        );
        assert!(fib.dump_calls >= 2);
        assert!(fib.foreign.contains(&prefix));
        // The dumps can have left out our row beside the foreign one.
        assert!(state.ownership.prefixes.contains(&prefix));
        assert_ne!(receipt_file(dir.path()), "");
    }

    #[tokio::test(start_paused = true)]
    async fn degraded_pass_without_dump_defers_removal_of_unverified_ipv6_route() {
        let prefix = v6(128);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        fib.installed.remove(&prefix);
        fib.foreign.insert(prefix);
        fib.fail_dump = Some("netlink dump down".to_string());

        bounded_pass(&mut state, &mut fib, Vec::new())
            .await
            .expect("degraded pass completes");

        assert!(
            fib.remove_calls.is_empty(),
            "degraded pass without dump must not delete blindly: {:?}",
            fib.remove_calls
        );
        assert!(state.owned.contains_key(&prefix));
        assert!(state.ownership.prefixes.contains(&prefix));
        assert!(receipt_file(dir.path()).contains(&format!("\"{prefix}\"")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_marker_requires_metric_1024_so_metric_2048_discard_does_not_authorize_delete() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{
            RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteProtocol,
            RouteScope, RouteType,
        };

        let prefix = v6(128);
        let addr = match prefix {
            Prefix::V6(p) => p.addr,
            Prefix::V4(_) => unreachable!(),
        };
        let make_v6 = |kind: RouteType, metric: u32| {
            let mut msg = RouteMessage::default();
            msg.header = RouteHeader {
                address_family: AddressFamily::Inet6,
                destination_prefix_length: 128,
                source_prefix_length: 0,
                tos: 0,
                table: 254,
                protocol: RouteProtocol::Bgp,
                scope: RouteScope::Universe,
                kind,
                flags: RouteFlags::default(),
            };
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet6(addr)));
            msg.attributes.push(RouteAttribute::Priority(metric));
            msg
        };

        // Foreign unicast proto bgp at metric 1024 plus an unrelated blackhole
        // proto bgp at metric 2048 must NOT count as our metric-1024 marker.
        let entries = vec![
            kernel_route_entry(&make_v6(RouteType::Unicast, IPV6_BLACKHOLE_METRIC)).unwrap(),
            kernel_route_entry(&make_v6(RouteType::BlackHole, 2048)).unwrap(),
        ];
        let presences = presence_by_prefix(&entries);
        assert_eq!(
            presences.get(&prefix),
            Some(&KernelRoutePresence::Foreign),
            "metric-2048 discard must not authorize deleting a metric-1024 foreign unicast row"
        );

        // Our own metric-1024 blackhole beside a foreign unicast at metric 20
        // still dominates as Marker.
        let owned_entries = vec![
            kernel_route_entry(&make_v6(RouteType::Unicast, 20)).unwrap(),
            kernel_route_entry(&make_v6(RouteType::BlackHole, IPV6_BLACKHOLE_METRIC)).unwrap(),
        ];
        assert_eq!(
            presence_by_prefix(&owned_entries).get(&prefix),
            Some(&KernelRoutePresence::Marker),
            "metric-1024 blackhole must still dominate foreign rows at other metrics"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_deletes_confirmed_ipv4_and_ipv6_after_marker_dump() {
        let prefix_v4 = v4(32);
        let prefix_v6 = v6(128);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let ops = Arc::new(Mutex::new(Vec::new()));
        let mut fib = FakeFib {
            op_log: Some(ops.clone()),
            ..FakeFib::default()
        };
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix_v4, prefix_v6])).await;
        assert!(state.owned.contains_key(&prefix_v4));
        assert!(state.owned.contains_key(&prefix_v6));
        ops.lock().unwrap().clear();

        let metrics = BgpMetrics::with_registry(Registry::new());
        drain_owned(&mut fib, &metrics, &mut state).await;

        let ops = ops.lock().unwrap().clone();
        assert_eq!(
            ops.iter().filter(|op| op.as_str() == "dump").count(),
            1,
            "shutdown drain must use one shared dump for both families: {ops:?}"
        );
        assert_eq!(
            ops.first().map(String::as_str),
            Some("dump"),
            "the shared dump must happen before every delete: {ops:?}"
        );
        let mut expected_prefixes = vec![prefix_v4, prefix_v6];
        expected_prefixes.sort();
        let expected_ops: Vec<String> = expected_prefixes
            .into_iter()
            .flat_map(|prefix| [format!("remove:{prefix}"), format!("removed:{prefix}")])
            .collect();
        assert_eq!(
            ops[1..],
            expected_ops[..],
            "unexpected shutdown cleanup order"
        );
        assert_eq!(fib.remove_calls.len(), 2);
        assert!(fib.remove_calls.contains(&prefix_v4));
        assert!(fib.remove_calls.contains(&prefix_v6));
        assert!(fib.installed.is_empty());
        assert!(state.owned.is_empty());
        assert!(state.ownership.prefixes.is_empty());
        assert_eq!(receipt_file(dir.path()), "");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_dump_failure_keeps_ipv4_and_ipv6_receipts() {
        let prefix_v4 = v4(32);
        let prefix_v6 = v6(128);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix_v4, prefix_v6])).await;
        assert!(state.owned.contains_key(&prefix_v4));
        assert!(state.owned.contains_key(&prefix_v6));

        // A failed kernel read leaves both family rows uncleaned and receipted.
        fib.hang_dump = true;
        let metrics = BgpMetrics::with_registry(Registry::new());
        tokio::time::timeout(
            SHUTDOWN_TIMEOUT,
            drain_owned(&mut fib, &metrics, &mut state),
        )
        .await
        .expect("shutdown drain must complete within SHUTDOWN_TIMEOUT even if dump hangs");

        assert!(
            fib.remove_calls.is_empty(),
            "a failed marker dump must skip every family delete: {:?}",
            fib.remove_calls
        );
        assert!(state.owned.contains_key(&prefix_v4));
        assert!(state.owned.contains_key(&prefix_v6));
        assert!(state.ownership.prefixes.contains(&prefix_v4));
        assert!(state.ownership.prefixes.contains(&prefix_v6));
        assert!(receipt_file(dir.path()).contains(&format!("\"{prefix_v4}\"")));
        assert!(receipt_file(dir.path()).contains(&format!("\"{prefix_v6}\"")));
        assert!(
            fib.resets >= 1,
            "timed-out shutdown dump must retire the request socket"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn drain_owned_does_not_delete_foreign_ipv4_replacement_route() {
        let prefix = v4(32);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        fib.installed.remove(&prefix);
        fib.foreign.insert(prefix);

        let metrics = BgpMetrics::with_registry(Registry::new());
        drain_owned(&mut fib, &metrics, &mut state).await;

        assert!(
            fib.remove_calls.is_empty(),
            "shutdown drain must read marker presence before deleting IPv4: {:?}",
            fib.remove_calls
        );
        assert!(fib.foreign.contains(&prefix));
        // The dumps can have left out our row beside the foreign one.
        assert!(state.ownership.prefixes.contains(&prefix));
        assert_ne!(receipt_file(dir.path()), "");
    }

    /// Shutdown cleanup shares one deadline across the in-flight request
    /// already running when shutdown starts, the kernel read, confirmed
    /// deletes, and receipt publication. The hung install consumes 2 s, the
    /// first slow delete confirms after another 2 s, and the next delete is
    /// capped at the remaining deadline before it can overrun the 5 s wait.
    /// The durable receipt stays at its previous superset because publication
    /// has no remaining budget.
    #[tokio::test(start_paused = true)]
    async fn shutdown_uses_one_deadline_and_keeps_uncleaned_prefixes_receipted() {
        let first = v4_host(1);
        let second = v4_host(2);
        let third = v4_host(3);
        let hung = v4_host(4);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let entered_install = Arc::new(tokio::sync::Notify::new());
        let ops = Arc::new(Mutex::new(Vec::new()));
        let fib = FakeFib {
            hang_install: [hung].into(),
            hang_install_entered: Some((hung, entered_install.clone())),
            slow_remove: Some((Duration::from_secs(2), Arc::new(tokio::sync::Notify::new()))),
            op_log: Some(ops.clone()),
            ..FakeFib::default()
        };
        let (rib_tx, _count, _events) = rib_with_events(blackholed(&[first, second, third, hung]));
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            enabled(),
            rib_tx.clone(),
            rib_tx,
            fib,
            BgpMetrics::with_registry(Registry::new()),
            status_tx,
            shutdown,
            ownership,
        );

        tokio::time::timeout(Duration::from_secs(1), entered_install.notified())
            .await
            .expect("the fourth install should be in flight");
        ops.lock().unwrap().clear();
        let started = tokio::time::Instant::now();
        handle.shutdown().await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < SHUTDOWN_TIMEOUT,
            "shutdown cleanup must finish inside one deadline: {elapsed:?}"
        );
        let ops = ops.lock().unwrap().clone();
        assert_eq!(
            ops,
            vec![
                "dump".to_string(),
                format!("remove:{first}"),
                format!("removed:{first}"),
                format!("remove:{second}"),
            ],
            "dump must complete, first delete confirm, second delete stop at the deadline, and no third delete start"
        );
        let mut expected_receipt = vec![
            first.to_string(),
            second.to_string(),
            third.to_string(),
            hung.to_string(),
        ];
        expected_receipt.sort();
        assert_eq!(
            receipt_prefixes(dir.path()),
            expected_receipt,
            "deadline expiry must skip receipt publication and keep the previous receipt"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_reaches_drain_while_startup_route_subscription_is_unanswered() {
        let prefix = v4(32);
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        let (status_tx, status_rx) = watch::channel(vec![BlackholeStatus {
            prefix,
            peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            peer_interface: None,
            state: BlackholeState::Failed,
            reason: "seeded".to_string(),
        }]);
        let handle = spawn_with_fib(
            enabled(),
            rib_tx.clone(),
            rib_tx,
            FakeFib::default(),
            BgpMetrics::with_registry(Registry::new()),
            status_tx,
            CancellationToken::new(),
            OwnershipState::ephemeral([]),
        );

        let first = rib_rx.recv().await.expect("startup subscription request");
        let RibUpdate::SubscribeRouteEvents {
            reply: _unanswered_startup_subscription,
        } = first
        else {
            panic!("expected startup route-event subscription");
        };

        let started = tokio::time::Instant::now();
        handle.shutdown().await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < SHUTDOWN_TIMEOUT && status_rx.borrow().is_empty(),
            "startup shutdown must reach the bounded drain inside SHUTDOWN_TIMEOUT (elapsed={elapsed:?}, statuses={:?})",
            *status_rx.borrow()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drains_owned_discards_while_route_subscription_is_unanswered() {
        let prefix = v4(32);
        let route = route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        );
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        let (events_tx, _) = broadcast::channel(16);
        let remove_log = Arc::new(Mutex::new(Vec::new()));
        let fib = FakeFib {
            remove_log: Some(remove_log.clone()),
            ..FakeFib::default()
        };
        let (status_tx, mut status_rx) = watch::channel(Vec::new());
        let handle = spawn_with_fib(
            enabled(),
            rib_tx.clone(),
            rib_tx,
            fib,
            BgpMetrics::with_registry(Registry::new()),
            status_tx,
            CancellationToken::new(),
            OwnershipState::ephemeral([]),
        );

        let first = rib_rx.recv().await.expect("initial subscription request");
        let RibUpdate::SubscribeRouteEvents { reply } = first else {
            panic!("expected initial route-event subscription");
        };
        reply
            .send(events_tx.subscribe())
            .expect("subscription receiver accepted");

        loop {
            let update = rib_rx.recv().await.expect("initial reconcile query");
            match update {
                RibUpdate::QueryBestRoutesPage { after, reply, .. } => {
                    let routes = if after.is_none() {
                        vec![route.clone()]
                    } else {
                        Vec::new()
                    };
                    let _ = reply.send(Ok(rustbgpd_rib::BestRoutesPage {
                        routes,
                        next_cursor: None,
                        observed_version: rustbgpd_rib::RoutePageVersion::default(),
                    }));
                }
                RibUpdate::QueryBestRoutesExact {
                    prefixes, reply, ..
                } => {
                    let routes = prefixes
                        .iter()
                        .map(|candidate| (*candidate == prefix).then(|| route.clone()))
                        .collect();
                    let _ = reply.send(Ok(rustbgpd_rib::ExactBestRoutes {
                        routes,
                        observed_version: rustbgpd_rib::RoutePageVersion::default(),
                    }));
                }
                RibUpdate::QueryDataplaneVersions { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                        routes: rustbgpd_rib::RoutePageVersion::default(),
                        peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                    }));
                    break;
                }
                _ => panic!("unexpected blackhole query"),
            }
        }

        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("initial reconcile must own and install the discard route");

        drop(events_tx);
        let second = tokio::time::timeout(Duration::from_secs(1), rib_rx.recv())
            .await
            .expect("resubscribe request")
            .expect("resubscribe channel");
        let RibUpdate::SubscribeRouteEvents {
            reply: _unanswered_subscription,
        } = second
        else {
            panic!("expected resubscribe request");
        };

        let started = tokio::time::Instant::now();
        handle.shutdown().await;
        let elapsed = started.elapsed();
        let removed = remove_log.lock().unwrap().clone();
        assert!(
            removed.as_slice() == [prefix] && elapsed < SHUTDOWN_TIMEOUT,
            "shutdown must drain the owned discard and finish inside SHUTDOWN_TIMEOUT despite the unanswered subscription (removed={removed:?}, elapsed={elapsed:?})"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_in_flight_reconcile_dump_retires_socket_and_drains_within_budget() {
        let prefix_v4 = v4(32);
        let prefix_v6 = v6(128);
        let entered_hang = Arc::new(tokio::sync::Notify::new());
        let remove_log = Arc::new(Mutex::new(Vec::new()));
        let reset_counter = Arc::new(AtomicUsize::new(0));
        let fib = FakeFib {
            hang_dump_on_call: Some((2, entered_hang.clone())),
            remove_log: Some(remove_log.clone()),
            reset_counter: Some(reset_counter.clone()),
            ..FakeFib::default()
        };
        let (rib_tx, _count, _event_tx) = rib_with_events(blackholed(&[prefix_v4, prefix_v6]));
        let (status_tx, mut status_rx) = watch::channel(Vec::new());
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            enabled(),
            rib_tx.clone(),
            rib_tx,
            fib,
            BgpMetrics::with_registry(Registry::new()),
            status_tx,
            shutdown,
            OwnershipState::ephemeral([]),
        );

        // Wait for the initial reconcile pass to install both routes.
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().len() < 2 {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // Advance to the periodic 30s pass whose dump (call #2) hangs forever.
        tokio::time::advance(RECONCILE_INTERVAL).await;
        tokio::time::timeout(Duration::from_secs(1), entered_hang.notified())
            .await
            .expect("second reconcile pass should enter hanging dump");

        // Trigger shutdown while reconcile_once is blocked inside fib.dump().
        let started = tokio::time::Instant::now();
        handle.shutdown().await;
        assert!(
            started.elapsed() < SHUTDOWN_TIMEOUT,
            "shutdown must interrupt in-flight reconcile dump and drain before SHUTDOWN_TIMEOUT (elapsed {:?})",
            started.elapsed()
        );
        assert!(
            reset_counter.load(Ordering::SeqCst) >= 1,
            "interrupted reconcile dump must retire the request socket"
        );
        let removed = remove_log.lock().unwrap().clone();
        assert!(
            removed.contains(&prefix_v4) && removed.contains(&prefix_v6),
            "shutdown drain after interrupted reconcile dump must remove both owned routes: {removed:?}"
        );
    }

    #[tokio::test]
    async fn dump_failure_surfaces_deferred_withdrawal_and_clears_on_recovery() {
        let prefix = v6(128);
        let (_dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            ownership,
        );

        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        assert!(state.owned.contains_key(&prefix));

        // Withdraw BGP route while kernel dump fails: status must still surface
        // the retained discard as failed/dump_failed.
        fib.fail_dump = Some("netlink dump down".to_string());
        let degraded = pass(&mut state, &mut fib, Vec::new()).await;
        assert_eq!(
            degraded.len(),
            1,
            "deferred withdrawal must remain visible: {degraded:?}"
        );
        assert_eq!(degraded[0].prefix, prefix);
        assert_eq!(degraded[0].state, BlackholeState::Failed);
        assert_eq!(degraded[0].reason, "dump_failed");
        assert_eq!(
            fib.remove_calls.len(),
            0,
            "degraded pass must not remove without dump: {:?}",
            fib.remove_calls
        );

        // Next good dump withdraws the route and clears status.
        fib.fail_dump = None;
        let recovered = pass(&mut state, &mut fib, Vec::new()).await;
        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(
            recovered.is_empty(),
            "status must clear once deferred withdrawal succeeds: {recovered:?}"
        );
        assert!(state.owned.is_empty());
    }

    #[test]
    fn degraded_pass_without_dump_reports_every_withdrawn_prefix_in_order() {
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let prefixes: Vec<Prefix> = (1u8..=200).map(v4_host).collect();
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([]),
        );
        for &prefix in &prefixes {
            state.owned.insert(prefix, owned_blackhole(peer));
        }
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        degraded_pass_without_dump(&metrics, &status_tx, &mut state, Vec::new());
        let reported: Vec<Prefix> = status_rx.borrow().iter().map(|s| s.prefix).collect();
        assert_eq!(reported, prefixes);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_source_specific_blackhole_at_metric_1024_is_foreign() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{
            RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteProtocol,
            RouteScope, RouteType,
        };

        let prefix = v6(128);
        let Prefix::V6(p) = prefix else {
            unreachable!()
        };
        let make_v6 = |kind: RouteType, src_len: u8| {
            let mut msg = RouteMessage::default();
            msg.header = RouteHeader {
                address_family: AddressFamily::Inet6,
                destination_prefix_length: 128,
                source_prefix_length: src_len,
                tos: 0,
                table: 254,
                protocol: RouteProtocol::Bgp,
                scope: RouteScope::Universe,
                kind,
                flags: RouteFlags::default(),
            };
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet6(p.addr)));
            msg.attributes
                .push(RouteAttribute::Priority(IPV6_BLACKHOLE_METRIC));
            msg
        };

        let entries = vec![
            kernel_route_entry(&make_v6(RouteType::Unicast, 0)).unwrap(),
            kernel_route_entry(&make_v6(RouteType::BlackHole, 64)).unwrap(),
        ];
        assert_eq!(
            presence_by_prefix(&entries).get(&prefix),
            Some(&KernelRoutePresence::Foreign),
            "source-specific IPv6 blackhole at metric 1024 must stay foreign"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv4_blackhole_at_nonzero_metric_is_foreign() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{
            RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteProtocol,
            RouteScope, RouteType,
        };

        let prefix = v4(32);
        let Prefix::V4(p) = prefix else {
            unreachable!()
        };
        let make_v4 = |metric: Option<u32>| {
            let mut msg = RouteMessage::default();
            msg.header = RouteHeader {
                address_family: AddressFamily::Inet,
                destination_prefix_length: 32,
                source_prefix_length: 0,
                tos: 0,
                table: 254,
                protocol: RouteProtocol::Bgp,
                scope: RouteScope::Universe,
                kind: RouteType::BlackHole,
                flags: RouteFlags::default(),
            };
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet(p.addr)));
            if let Some(m) = metric {
                msg.attributes.push(RouteAttribute::Priority(m));
            }
            msg
        };

        assert!(
            !kernel_route_entry(&make_v4(Some(200))).unwrap().marker,
            "IPv4 bgp blackhole at metric 200 must be recognized as foreign"
        );
        assert!(
            kernel_route_entry(&make_v4(None)).unwrap().marker,
            "IPv4 bgp blackhole without priority (metric 0) is our marker"
        );
        assert!(
            kernel_route_entry(&make_v4(Some(0))).unwrap().marker,
            "IPv4 bgp blackhole with explicit priority 0 is our marker"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_during_first_of_six_slow_installs_releases_unsent_and_drains_within_budget() {
        let prefixes: Vec<Prefix> = (1u8..=6).map(v4_host).collect();
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let entered_install = Arc::new(tokio::sync::Notify::new());
        let install_log = Arc::new(Mutex::new(Vec::new()));
        let remove_log = Arc::new(Mutex::new(Vec::new()));
        let fib = FakeFib {
            slow_install: Some((Duration::from_secs(1), entered_install.clone())),
            install_log: Some(install_log.clone()),
            remove_log: Some(remove_log.clone()),
            ..FakeFib::default()
        };
        let (rib_tx, _count, _event_tx) = rib_with_events(blackholed(&prefixes));
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            enabled(),
            rib_tx.clone(),
            rib_tx,
            fib,
            BgpMetrics::with_registry(Registry::new()),
            status_tx,
            shutdown,
            ownership,
        );

        tokio::time::timeout(Duration::from_secs(1), entered_install.notified())
            .await
            .expect("reconciler should start the first slow install");

        let started = tokio::time::Instant::now();
        handle.shutdown().await;
        assert!(
            started.elapsed() < SHUTDOWN_TIMEOUT,
            "shutdown during slow install batch must finish inside SHUTDOWN_TIMEOUT (elapsed {:?})",
            started.elapsed()
        );
        let installed = install_log.lock().unwrap().clone();
        let removed = remove_log.lock().unwrap().clone();
        assert_eq!(
            installed.len(),
            1,
            "cancellation must stop before sending the remaining five installs: {installed:?}"
        );
        assert_eq!(
            removed, installed,
            "the single already-sent install must be drained at shutdown"
        );
        assert_eq!(
            receipt_file(dir.path()),
            "",
            "unsent write-ahead reservations and the drained row must all be cleared from the receipt"
        );
    }

    /// Marker identity without private receipt authority stays foreign.
    #[tokio::test]
    async fn unreceipted_marker_row_is_not_claimed() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        fib.receipt = Some(BTreeSet::new());
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let statuses = reconcile_for_test(
            vec![route(
                prefix,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
        )
        .await;

        assert!(owned.is_empty());
        assert_eq!(fib.install_calls.len(), 0);
        assert_eq!(statuses[0].state, BlackholeState::Failed);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
        assert!(fib.installed.contains(&prefix));
    }

    /// The batching contract: one reconcile pass performs exactly one
    /// kernel dump regardless of candidate count.
    #[tokio::test]
    async fn reconcile_performs_one_dump_per_pass() {
        let mut fib = FakeFib::default();
        fib.installed.insert(Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(203, 0, 113, 9),
            32,
        )));
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        let routes = vec![
            route(
                v4(32),
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32)),
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
            route(
                v6(128),
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            ),
        ];
        let _ = reconcile_for_test(routes, &mut fib, &mut owned, &mut rejected, &metrics).await;

        assert_eq!(fib.dump_calls, 1);
        assert_eq!(owned.len(), 3);
    }

    /// A receipt deleted under the running actor is checked before the first
    /// delete of a batch, so the withdrawal sends no kernel mutation and the
    /// installed row stays visible as `ownership_state_unavailable`.
    #[tokio::test]
    async fn receipt_loss_failstops_actor() {
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let old = v4(32);
        let (dir, ownership) = ownership_with_receipt(&[old]);
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        state.owned.insert(old, owned_blackhole(peer));
        let mut fib = FakeFib {
            remove_receipt_after_dump: true,
            receipt_path: Some(dir.path().join("blackhole-owned.json")),
            ..Default::default()
        };
        fib.installed.insert(old);

        for pass_number in 1..=2 {
            let statuses = pass(&mut state, &mut fib, Vec::new()).await;
            assert!(
                state.owned.contains_key(&old),
                "pass {pass_number}: failed receipt authority must keep the row owned"
            );
            assert!(fib.install_calls.is_empty() && fib.remove_calls.is_empty());
            assert_eq!(
                statuses.len(),
                1,
                "pass {pass_number}: installed A must stay visible: {statuses:?}"
            );
            assert_eq!(statuses[0].prefix, old);
            assert_eq!(statuses[0].peer, peer);
            assert_eq!(statuses[0].state, BlackholeState::Failed);
            assert_eq!(statuses[0].reason, "ownership_state_unavailable");
        }
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut missing = OwnershipState::ephemeral([]);
        let mut log = DiscardPassLog::default();
        let _ =
            remove_then_release(&mut fib, &metrics, &mut missing, vec![old], None, &mut log).await;
        let _ =
            remove_then_release(&mut fib, &metrics, &mut missing, vec![old], None, &mut log).await;
        let src = include_str!("blackhole.rs");
        let boundary = src.find(concat!("if !ownership.", "available")).unwrap();
        let warning = src.find(concat!("receipt lacks owned ", "prefix")).unwrap();
        assert!(boundary < warning && !missing.available && fib.remove_calls.is_empty());
    }

    /// The adopted-row reap path keeps a receipt-blocked pending row visible
    /// with the same `ownership_state_unavailable` reason.
    #[tokio::test]
    async fn receipt_loss_during_adoption_reap_keeps_pending_status() {
        let prefix = v4_host(80);
        let (dir, ownership) = ownership_with_receipt(&[prefix]);
        let mut state = ReconcilerState::new(enabled(), reapable_adoption().reap_after, ownership);
        state.adoption.swept = true;
        state.adoption.pending.insert(prefix);
        let mut fib = FakeFib {
            remove_receipt_after_dump: true,
            receipt_path: Some(dir.path().join("blackhole-owned.json")),
            ..Default::default()
        };
        fib.installed.insert(prefix);

        for pass_number in 1..=2 {
            let statuses = pass(&mut state, &mut fib, Vec::new()).await;
            assert_eq!(
                statuses.len(),
                1,
                "pass {pass_number}: adopted pending row must stay visible: {statuses:?}"
            );
            assert_eq!(statuses[0].prefix, prefix);
            assert_eq!(statuses[0].state, BlackholeState::Failed);
            assert_eq!(statuses[0].reason, "ownership_state_unavailable");
            assert!(state.adoption.pending.contains(&prefix));
            assert_eq!(fib.remove_calls, Vec::<Prefix>::new());
        }
    }

    /// When ownership is unavailable, reporting retained pending rows must
    /// not replace the status already produced for a desired or owned row.
    #[tokio::test]
    async fn ownership_unavailable_adoption_report_preserves_desired_and_owned_status() {
        let (desired, owned_pending, unowned_pending) = (v4_host(81), v4_host(82), v4_host(83));
        let owned_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let (dir, mut ownership) =
            ownership_with_receipt(&[desired, owned_pending, unowned_pending]);
        ownership.available = false;
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        state.adoption.swept = true;
        state
            .adoption
            .pending
            .extend([desired, owned_pending, unowned_pending]);
        state
            .owned
            .insert(owned_pending, owned_blackhole(owned_peer));
        let mut fib = FakeFib::default();
        fib.installed
            .extend([desired, owned_pending, unowned_pending]);

        let statuses = pass(&mut state, &mut fib, blackholed(&[desired])).await;
        let desired_status = statuses
            .iter()
            .find(|status| status.prefix == desired)
            .expect("desired pending row status");
        assert_eq!(
            reason_of(&statuses, desired),
            (BlackholeState::Failed, "ownership_state_unavailable")
        );
        assert_eq!(
            desired_status.peer,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            "desired status must keep its candidate peer"
        );
        let owned_status = statuses
            .iter()
            .find(|status| status.prefix == owned_pending)
            .expect("owned pending row status");
        assert_eq!(
            reason_of(&statuses, owned_pending),
            (BlackholeState::Failed, "ownership_state_unavailable")
        );
        assert_eq!(
            owned_status.peer, owned_peer,
            "owned status must keep its installed peer"
        );
        let unowned_status = statuses
            .iter()
            .find(|status| status.prefix == unowned_pending)
            .expect("unowned pending row status");
        assert_eq!(
            reason_of(&statuses, unowned_pending),
            (BlackholeState::Failed, "ownership_state_unavailable")
        );
        assert_eq!(
            unowned_status.peer,
            unspecified_peer(unowned_pending),
            "unowned pending row uses the adopted status shape"
        );
        assert!(fib.install_calls.is_empty() && fib.remove_calls.is_empty());
        assert_eq!(
            state.adoption.pending,
            [desired, owned_pending, unowned_pending].into()
        );
        drop(dir);
    }

    /// A failed kernel dump degrades the pass: installs, claims, reaps, and
    /// stale removals are all skipped until a fresh dump confirms kernel
    /// marker presence, and every installable candidate is surfaced as failed.
    #[tokio::test]
    async fn dump_failure_degrades_pass_without_unowning() {
        let desired = v4(32);
        let stale = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32));
        let mut fib = FakeFib {
            fail_dump: Some("netlink down".to_string()),
            ..Default::default()
        };
        fib.installed.insert(desired);
        fib.installed.insert(stale);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let mut owned = HashMap::from([
            (desired, owned_blackhole(peer)),
            (stale, owned_blackhole(peer)),
        ]);
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();

        let statuses = reconcile_for_test_with_adoption(
            vec![route(
                desired,
                RouteOrigin::Ebgp,
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
            )],
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;

        assert!(
            fib.remove_calls.is_empty(),
            "stale removal must defer until a fresh dump verifies marker presence: {:?}",
            fib.remove_calls
        );
        assert!(owned.contains_key(&desired), "owned state must not churn");
        assert!(
            owned.contains_key(&stale),
            "unverified stale row stays owned until dump succeeds"
        );
        assert_eq!(fib.install_calls.len(), 0);
        assert!(!adoption.swept, "sweep must wait for a successful dump");
        assert_eq!(
            statuses.len(),
            2,
            "both desired and deferred stale routes must appear: {statuses:?}"
        );
        assert!(
            statuses
                .iter()
                .all(|s| s.state == BlackholeState::Failed && s.reason == "dump_failed"),
            "all degraded statuses must report failed/dump_failed: {statuses:?}"
        );
        assert!(statuses.iter().any(|s| s.prefix == desired));
        assert!(statuses.iter().any(|s| s.prefix == stale));
        let failures = counter_value(
            &metrics,
            "bgp_blackhole_discard_kernel_failures_total",
            "action",
            "dump",
        );
        assert!((failures - 1.0).abs() < f64::EPSILON, "got {failures}");
    }

    #[tokio::test]
    async fn first_dump_failure_does_not_report_unswept_receipts_active() {
        let prefix = v4(32);
        let mut fib = FakeFib {
            fail_dump: Some("netlink down".to_string()),
            receipt: Some([prefix].into()),
            ..FakeFib::default()
        };
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();
        let mut adoption = deferred_adoption();
        let _ = reconcile_for_test_with_adoption(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut rejected,
            &metrics,
            &mut adoption,
        )
        .await;
        assert!(!adoption.swept);
        assert!(gauge_value(&metrics, "bgp_blackhole_discard_active").abs() < f64::EPSILON);
    }

    /// ADR-0079 rule 4: a second sweep over the same kernel state (the
    /// double-crash case) adopts the same rows again without harm.
    #[tokio::test]
    async fn repeated_adoption_sweep_is_idempotent() {
        let prefix = v4(32);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut owned = HashMap::new();
        let mut rejected = HashSet::new();

        // Two fresh AdoptionSweep instances over identical kernel state
        // model two consecutive crashed processes.
        for _ in 0..2 {
            let mut adoption = deferred_adoption();
            let statuses = reconcile_for_test_with_adoption(
                Vec::new(),
                &mut fib,
                &mut owned,
                &mut rejected,
                &metrics,
                &mut adoption,
            )
            .await;
            assert!(fib.installed.contains(&prefix));
            assert_eq!(statuses[0].reason, "adopted_pending_reap");
        }
        assert_eq!(fib.remove_calls.len(), 0);
    }

    const RECEIPT_FAULTS: [owned_state::FaultPoint; 4] = [
        owned_state::FaultPoint::Write,
        owned_state::FaultPoint::FileSync,
        owned_state::FaultPoint::Rename,
        owned_state::FaultPoint::DirectorySync,
    ];

    /// A durable receipt in a fresh private directory, with `fault`
    /// injected into every publication until a test clears it.
    fn durable_ownership(
        fault: owned_state::FaultPoint,
    ) -> (
        tempfile::TempDir,
        Arc<PinnedRuntimeStateDirectory>,
        OwnershipState,
    ) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap());
        let mut ownership = OwnershipState::load(Some(Arc::clone(&pinned)));
        assert!(ownership.available);
        ownership.store.as_mut().unwrap().fault = fault;
        (dir, pinned, ownership)
    }

    fn receipt_store(state: &mut ReconcilerState) -> &mut owned_state::OwnedStateStore {
        state.ownership.store.as_mut().unwrap()
    }

    fn receipt_writes(state: &mut ReconcilerState) -> u64 {
        receipt_store(state).writes.load(Ordering::Relaxed)
    }

    fn receipt_on_disk(state: &mut ReconcilerState) -> BTreeSet<Prefix> {
        receipt_store(state).read().unwrap().unwrap_or_default()
    }

    fn blackholed(prefixes: &[Prefix]) -> Vec<Route> {
        prefixes
            .iter()
            .map(|prefix| {
                route(
                    *prefix,
                    RouteOrigin::Ebgp,
                    vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
                )
            })
            .collect()
    }

    fn enabled() -> BlackholeConfig {
        BlackholeConfig {
            enabled: true,
            ..BlackholeConfig::default()
        }
    }

    async fn pass<F: BlackholeFib>(
        state: &mut ReconcilerState,
        fib: &mut F,
        routes: Vec<Route>,
    ) -> Vec<BlackholeStatus> {
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        reconcile_once(
            enabled(),
            &rib_with_routes(routes),
            fib,
            &metrics,
            &status_tx,
            state,
        )
        .await;
        status_rx.borrow().clone()
    }

    fn reason_of(statuses: &[BlackholeStatus], prefix: Prefix) -> (BlackholeState, &str) {
        let row = statuses.iter().find(|row| row.prefix == prefix).unwrap();
        (row.state, row.reason.as_str())
    }

    /// A failing receipt write never strands a discard row. With the fault
    /// active, a new install is refused and owned rows are still removed:
    /// a withdrawal that keeps another row publishes through the write
    /// path, and a drain that empties the receipt publishes through the
    /// unlink path, so each fault point fires where it can. A restart then
    /// forgets the receipted prefixes that have no row.
    #[tokio::test(start_paused = true)]
    async fn receipt_write_failure_keeps_discard_removable() {
        use owned_state::FaultPoint::{DirectorySync, FileSync, Rename, Unlink, Write};
        let (gone, kept, refused) = (v4_host(1), v4_host(2), v4_host(3));
        let cases = [
            (Write, true),
            (FileSync, true),
            (Rename, true),
            (DirectorySync, true),
            (Unlink, false),
            (DirectorySync, false),
        ];
        for (fault, withdraw) in cases {
            let (_dir, pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
            let mut state =
                ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
            let mut fib = FakeFib::default();
            pass(&mut state, &mut fib, blackholed(&[gone, kept])).await;
            assert_eq!(fib.installed, [gone, kept].into(), "{fault:?}");
            receipt_store(&mut state).fault = fault;
            if withdraw {
                let statuses = pass(&mut state, &mut fib, blackholed(&[kept, refused])).await;
                assert_eq!(
                    reason_of(&statuses, refused),
                    (BlackholeState::Failed, "receipt_write_failed"),
                    "{fault:?}: the write-path fault did not fire"
                );
                assert_eq!(
                    fib.installed,
                    [kept].into(),
                    "{fault:?}: withdrawal stranded"
                );
            } else {
                let metrics = BgpMetrics::with_registry(Registry::new());
                drain_owned(&mut fib, &metrics, &mut state).await;
                assert!(fib.installed.is_empty(), "{fault:?}: drain stranded a row");
                if fault == Unlink {
                    assert_eq!(
                        receipt_on_disk(&mut state),
                        [gone, kept].into(),
                        "the unlink fault did not fire"
                    );
                }
            }
            assert!(
                state.ownership.available,
                "{fault:?}: I/O failure fail-stopped"
            );

            drop(state);
            let mut restarted = ReconcilerState::new(
                enabled(),
                reapable_adoption().reap_after,
                OwnershipState::load(Some(pinned)),
            );
            for _ in 0..MAX_MISSES {
                pass(&mut restarted, &mut fib, Vec::new()).await;
                tokio::time::advance(MISS_SPACING).await;
            }
            assert!(fib.installed.is_empty(), "{fault:?}: restart left a row");
            assert!(restarted.ownership.available && restarted.ownership.prefixes.is_empty());
        }
    }

    /// The write-ahead reads the receipt back even when it needs no write:
    /// an owned row that vanished from the kernel is not reinstalled after
    /// its receipt was deleted under the actor.
    #[tokio::test]
    async fn write_ahead_verifies_receipt_before_reinstall() {
        let prefix = v4(32);
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::new();
        let (status_tx, status_rx) = watch::channel(Vec::new());
        let rib = rib_with_routes(blackholed(&[prefix]));
        let active = || gauge_value(&metrics, "bgp_blackhole_discard_active");
        reconcile_once(enabled(), &rib, &mut fib, &metrics, &status_tx, &mut state).await;
        assert!((active() - 1.0).abs() < f64::EPSILON);
        std::fs::remove_file(dir.path().join("blackhole-owned.json")).unwrap();
        fib.installed.remove(&prefix);

        for pass in 1..=2 {
            reconcile_once(enabled(), &rib, &mut fib, &metrics, &status_tx, &mut state).await;
            assert_eq!(
                fib.install_calls,
                vec![prefix],
                "reinstalled without receipt evidence"
            );
            assert!(!state.ownership.available);
            assert_eq!(
                reason_of(&status_rx.borrow(), prefix),
                (BlackholeState::Failed, "ownership_state_unavailable")
            );
            assert_eq!(state.held_count(), 1);
            assert!(
                active().abs() < f64::EPSILON,
                "empty dump {pass}: active={}",
                active()
            );
        }
    }

    /// Ownership with a receipt that already names `prefixes`, as a previous
    /// daemon lifetime left it.
    fn ownership_with_receipt(prefixes: &[Prefix]) -> (tempfile::TempDir, OwnershipState) {
        let (dir, pinned, _) = durable_ownership(owned_state::FaultPoint::None);
        let (store, empty) = owned_state::OwnedStateStore::load(Arc::clone(&pinned)).unwrap();
        store
            .replace(&empty, &prefixes.iter().copied().collect())
            .unwrap();
        (dir, OwnershipState::load(Some(pinned)))
    }

    /// A receipt that another writer changes during publication means
    /// ownership can no longer be proven. That is not a retryable write
    /// failure: kernel mutations stop at once, and the adopted leftover is
    /// not reaped afterwards.
    #[tokio::test]
    async fn receipt_changed_during_publication_stops_mutations() {
        let (leftover, new) = (v4_host(1), v4_host(2));
        let (_dir, mut ownership) = ownership_with_receipt(&[leftover]);
        ownership.store.as_mut().unwrap().fault = owned_state::FaultPoint::Tamper;
        let mut state = ReconcilerState::new(enabled(), reapable_adoption().reap_after, ownership);
        let mut fib = FakeFib::default();
        fib.installed.insert(leftover);

        pass(&mut state, &mut fib, blackholed(&[new])).await;
        assert!(!state.ownership.available);
        assert!(
            fib.remove_calls.is_empty(),
            "a row was deleted after receipt authority was lost"
        );
        assert!(
            fib.install_calls.is_empty(),
            "a row was installed after receipt authority was lost"
        );
    }

    async fn pass_with(
        config: BlackholeConfig,
        state: &mut ReconcilerState,
        fib: &mut FakeFib,
        routes: Vec<Route>,
    ) -> Vec<BlackholeStatus> {
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, status_rx) = watch::channel(Vec::new());
        reconcile_once(
            config,
            &rib_with_routes(routes),
            fib,
            &metrics,
            &status_tx,
            state,
        )
        .await;
        status_rx.borrow().clone()
    }

    /// The write-ahead names only the candidates the active cap can admit,
    /// in admission order, so a large backlog neither fails the receipt nor
    /// keeps the routes the cap allows from installing.
    #[tokio::test]
    async fn write_ahead_is_bounded_by_active_capacity() {
        let rows: Vec<Prefix> = (1..=6).map(v4_host).collect();
        let (dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let config = capped(2);
        let mut state = ReconcilerState::new(config, deferred_adoption().reap_after, ownership);
        let mut fib = FakeFib {
            crash_receipt: Some(dir.path().join("blackhole-owned.json")),
            ..FakeFib::default()
        };
        let statuses = pass_with(config, &mut state, &mut fib, blackholed(&rows)).await;

        assert_eq!(fib.installed, rows[..2].iter().copied().collect());
        let at_install = String::from_utf8(fib.crash_snapshot.take().unwrap()).unwrap();
        let named = rows
            .iter()
            .filter(|row| at_install.contains(&format!("\"{row}\"")))
            .count();
        assert_eq!(named, 2, "the write-ahead named rows the cap cannot admit");
        let limited = statuses
            .iter()
            .filter(|row| row.reason == "active_limit_exceeded")
            .count();
        assert_eq!(limited, 4);
        assert_eq!(receipt_writes(&mut state), 1);
    }

    /// Without an active cap, the write-ahead stops at the receipt's
    /// prefix limit instead of failing every pass. A candidate that keeps
    /// failing does not hold the last slot: the next pass moves past it.
    #[tokio::test]
    async fn write_ahead_is_bounded_by_receipt_limit() {
        let held = (0..owned_state::MAX_PREFIXES - 1).map(|i| {
            let i = u32::try_from(i).unwrap();
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32))
        });
        let rows = [v4_host(1), v4_host(2), v4_host(3)];
        let mut state = ReconcilerState::new(
            enabled(),
            deferred_adoption().reap_after,
            OwnershipState::ephemeral(held),
        );
        state.adoption.swept = true;
        let mut fib = FakeFib::default();
        fib.fail_install.insert(rows[0], "denied".to_string());

        let statuses = pass(&mut state, &mut fib, blackholed(&rows)).await;
        assert!(fib.installed.is_empty());
        assert_eq!(fib.install_calls, vec![rows[0]]);
        assert_eq!(
            state.ownership.prefixes.len(),
            owned_state::MAX_PREFIXES - 1
        );
        for row in &rows[1..] {
            assert_eq!(
                reason_of(&statuses, *row),
                (BlackholeState::Rejected, "active_limit_exceeded")
            );
        }

        pass(&mut state, &mut fib, blackholed(&rows)).await;
        assert_eq!(
            fib.installed,
            [rows[1]].into(),
            "the failing candidate kept the last receipt slot"
        );
        assert_eq!(state.ownership.prefixes.len(), owned_state::MAX_PREFIXES);
    }

    /// A full receipt refuses only prefixes that it does not name yet. A
    /// wanted discard that vanished from the kernel is installed again.
    #[tokio::test]
    async fn full_receipt_still_repairs_a_missing_discard() {
        let (new, vanished) = (v4_host(1), v4_host(2));
        let filler = (1..owned_state::MAX_PREFIXES).map(|i| {
            let i = u32::try_from(i).unwrap();
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32))
        });
        let mut state = ReconcilerState::new(
            enabled(),
            deferred_adoption().reap_after,
            OwnershipState::ephemeral(filler.chain([vanished])),
        );
        state.adoption.swept = true;
        assert_eq!(state.ownership.prefixes.len(), owned_state::MAX_PREFIXES);
        let mut fib = FakeFib::default();

        let statuses = pass(&mut state, &mut fib, blackholed(&[new, vanished])).await;
        assert_eq!(fib.installed, [vanished].into());
        assert_eq!(
            reason_of(&statuses, vanished),
            (BlackholeState::Installed, "installed")
        );
        assert_eq!(
            reason_of(&statuses, new),
            (BlackholeState::Rejected, "active_limit_exceeded")
        );
        assert_eq!(state.ownership.prefixes.len(), owned_state::MAX_PREFIXES);
    }

    /// A discard left by the previous run stays visible while the dumps leave
    /// it out, and is deleted by the first dump that shows it.
    #[tokio::test(start_paused = true)]
    async fn unclaimed_leftover_that_a_dump_leaves_out_is_reported() {
        let prefix = v4_host(1);
        let mut state = state_with_receipt([prefix]);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        fib.omit_dumps.insert(prefix, 2);
        tokio::time::advance(state.adoption.reap_after - tokio::time::Instant::now()).await;
        for _ in 0..2 {
            let statuses = pass(&mut state, &mut fib, Vec::new()).await;
            assert_eq!(
                reason_of(&statuses, prefix),
                (BlackholeState::Failed, "remove_deferred")
            );
            assert_eq!(fib.remove_calls, []);
        }
        pass(&mut state, &mut fib, Vec::new()).await;
        assert_eq!(fib.remove_calls, [prefix]);
        assert!(state.ownership.prefixes.is_empty());
    }

    /// A crash after the receipt write and before the installs leaves a
    /// receipt whose rows are all missing. Reporting them reads each earlier
    /// status row once, however many there are.
    /// Mutation-red: a search of the rows for each prefix reads 500 of them per
    /// prefix at 1,000, and more with every prefix added.
    #[tokio::test]
    async fn missing_receipt_rows_are_reported_with_flat_work_per_prefix() {
        for count in [1_000_u32, 8_000] {
            let prefixes: Vec<Prefix> = (0..count)
                .map(|i| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32)))
                .collect();
            // Every second prefix already has a row: an iBGP route asks for it.
            let routes = prefixes.iter().step_by(2).map(|&prefix| {
                route(
                    prefix,
                    RouteOrigin::Ibgp,
                    vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
                )
            });
            let mut state = state_with_receipt(prefixes.iter().copied());
            STATUS_ROWS_READ.set(0);
            let statuses = pass(&mut state, &mut FakeFib::default(), routes.collect()).await;
            assert_eq!(statuses.len(), prefixes.len());
            assert!(
                statuses.iter().all(|row| row.reason == "remove_deferred"),
                "each missing row replaces the rejected one"
            );
            assert_eq!(STATUS_ROWS_READ.get(), prefixes.len() / 2);
        }
    }

    /// The pause between two shutdown dumps ends with the cleanup deadline.
    #[tokio::test(start_paused = true)]
    async fn shutdown_dump_pause_ends_at_the_deadline() {
        let prefix = v4_host(1);
        let mut state = state_with_receipt([]);
        let mut fib = FakeFib::default();
        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        fib.omit_dumps.insert(prefix, 1);
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DUMP_PAUSE / 5;
        drain_owned_until(&mut fib, &BgpMetrics::new(), &mut state, deadline).await;
        assert!(tokio::time::Instant::now() <= deadline + Duration::from_millis(1));
        assert_eq!(state.ownership.prefixes, [prefix].into());
    }

    /// A dump leaves out the discard that fills the cap while another prefix
    /// waits, also when it shows another program's route beside the discard or
    /// the discard is no longer wanted. It keeps its slot, or the kernel would
    /// hold two.
    #[tokio::test(start_paused = true)]
    async fn skipped_row_keeps_its_slot_under_the_cap() {
        for (old, new, beside_foreign, withdrawn) in [
            (1, 2, false, false),
            (2, 1, false, false),
            (1, 2, true, false),
            (1, 2, false, true),
        ] {
            let (old, new) = (v4_host(old), v4_host(new));
            let mut fib = FakeFib::default();
            let mut state = ReconcilerState::new(
                capped(1),
                tokio::time::Instant::now() + Duration::from_hours(1),
                OwnershipState::ephemeral([]),
            );
            pass_with(capped(1), &mut state, &mut fib, blackholed(&[old])).await;
            fib.omit_dumps.insert(old, 1);
            if beside_foreign {
                fib.foreign.insert(old);
            }
            let wanted = if withdrawn { vec![new] } else { vec![old, new] };
            let statuses = pass_with(capped(1), &mut state, &mut fib, blackholed(&wanted)).await;
            assert_eq!(
                fib.installed,
                [old].into(),
                "foreign {beside_foreign}, withdrawn {withdrawn}"
            );
            assert_eq!(
                reason_of(&statuses, new),
                (BlackholeState::Rejected, "active_limit_exceeded")
            );
        }
    }

    /// Rows from before the cap was lowered are installed again above it.
    /// Their slots would otherwise block one another for good.
    #[tokio::test]
    async fn vanished_rows_above_the_cap_are_repaired() {
        let rows = [v4_host(1), v4_host(2)];
        let mut state = ReconcilerState::new(
            capped(1),
            deferred_adoption().reap_after,
            OwnershipState::ephemeral(rows),
        );
        let mut fib = FakeFib::default();
        pass_with(capped(1), &mut state, &mut fib, blackholed(&rows)).await;
        assert_eq!(fib.installed, rows.into());
    }

    /// While the receipt cannot be written ahead, new installs are refused
    /// and retried; the first successful write restores them.
    #[tokio::test]
    async fn receipt_write_recovery_restores_installs() {
        let (first, second) = (v4_host(1), v4_host(2));
        for fault in RECEIPT_FAULTS {
            let (_dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
            let mut state =
                ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
            let mut fib = FakeFib::default();
            pass(&mut state, &mut fib, blackholed(&[first])).await;
            receipt_store(&mut state).fault = fault;
            let failing = pass(&mut state, &mut fib, blackholed(&[first, second])).await;
            receipt_store(&mut state).fault = owned_state::FaultPoint::None;
            let recovered = pass(&mut state, &mut fib, blackholed(&[first, second])).await;

            assert_eq!(
                receipt_on_disk(&mut state),
                [first, second].into(),
                "{fault:?}"
            );
            assert_eq!(fib.install_calls, vec![first, second], "{fault:?}");
            assert!(state.ownership.available, "{fault:?}");
            assert_eq!(
                reason_of(&failing, first),
                (BlackholeState::Installed, "owned")
            );
            assert_eq!(
                reason_of(&failing, second),
                (BlackholeState::Failed, "receipt_write_failed"),
                "{fault:?}"
            );
            assert_eq!(
                reason_of(&recovered, second),
                (BlackholeState::Installed, "installed")
            );
        }
    }

    /// One receipt publication per pass, not one per prefix.
    #[tokio::test]
    async fn receipt_is_published_once_per_pass() {
        let prefixes: Vec<Prefix> = (1..=64).map(v4_host).collect();
        let (_dir, _pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        let mut fib = FakeFib::default();
        let mut writes = Vec::new();
        pass(&mut state, &mut fib, blackholed(&prefixes)).await;
        writes.push(receipt_writes(&mut state));
        assert_eq!(fib.installed.len(), prefixes.len());
        assert_eq!(receipt_on_disk(&mut state).len(), prefixes.len());
        pass(&mut state, &mut fib, blackholed(&prefixes)).await;
        writes.push(receipt_writes(&mut state));
        pass(&mut state, &mut fib, Vec::new()).await;
        writes.push(receipt_writes(&mut state));
        assert!(fib.installed.is_empty() && receipt_on_disk(&mut state).is_empty());
        pass(&mut state, &mut fib, blackholed(&prefixes)).await;
        let metrics = BgpMetrics::with_registry(Registry::new());
        drain_owned(&mut fib, &metrics, &mut state).await;
        writes.push(receipt_writes(&mut state));
        assert!(fib.installed.is_empty() && receipt_on_disk(&mut state).is_empty());
        // install pass, unchanged pass, withdraw pass, install pass + drain
        assert_eq!(writes, vec![1, 1, 2, 4]);
    }

    /// Rewind the receipt to the bytes a fixture captured at a kernel
    /// operation: the disk as a crash at that instant would leave it.
    fn rewind_receipt(dir: &Path, snapshot: Option<Vec<u8>>) {
        let path = dir.join("blackhole-owned.json");
        match snapshot {
            Some(bytes) => {
                std::fs::write(&path, bytes).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Installs are written ahead: a crash right after the last install,
    /// before the pass reports or flushes, leaves every installed row
    /// receipted, so restart adopts and reaps all of them.
    #[tokio::test]
    async fn crash_after_install_adopts_every_installed_row() {
        let rows = [v4_host(1), v4_host(2), v4_host(3)];
        let (dir, pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        let mut fib = FakeFib {
            crash_receipt: Some(dir.path().join("blackhole-owned.json")),
            ..FakeFib::default()
        };
        pass(&mut state, &mut fib, blackholed(&rows[..1])).await;
        pass(&mut state, &mut fib, blackholed(&rows)).await;
        assert_eq!(fib.installed, rows.into());
        drop(state);
        rewind_receipt(dir.path(), fib.crash_snapshot.take());
        fib.crash_receipt = None;

        let mut restarted = ReconcilerState::new(
            enabled(),
            reapable_adoption().reap_after,
            OwnershipState::load(Some(pinned)),
        );
        pass(&mut restarted, &mut fib, Vec::new()).await;
        assert!(
            fib.installed.is_empty(),
            "rows stranded after a crash: {:?}",
            fib.installed
        );
        assert!(restarted.ownership.prefixes.is_empty());
    }

    /// Removals are written behind: the kernel row goes first. A crash
    /// before the receipt drop leaves a receipted prefix with no row, which
    /// the next start forgets without touching the kernel.
    #[tokio::test(start_paused = true)]
    async fn crash_after_delete_forgets_receipted_prefix() {
        let prefix = v4(32);
        let (dir, pinned, ownership) = durable_ownership(owned_state::FaultPoint::None);
        let mut state = ReconcilerState::new(enabled(), deferred_adoption().reap_after, ownership);
        let mut fib = FakeFib {
            crash_receipt: Some(dir.path().join("blackhole-owned.json")),
            ..FakeFib::default()
        };
        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        pass(&mut state, &mut fib, Vec::new()).await;
        assert!(fib.installed.is_empty());
        drop(state);
        let snapshot = fib.crash_snapshot.take();
        let named = format!("\"{prefix}\"");
        assert!(
            snapshot
                .as_deref()
                .is_some_and(|bytes| String::from_utf8_lossy(bytes).contains(&named)),
            "the receipt dropped the prefix before the kernel delete"
        );
        rewind_receipt(dir.path(), snapshot);
        fib.crash_receipt = None;

        let mut restarted = ReconcilerState::new(
            enabled(),
            reapable_adoption().reap_after,
            OwnershipState::load(Some(pinned)),
        );
        assert!(restarted.ownership.prefixes.contains(&prefix));
        miss_until_released(&mut restarted, &mut fib, Vec::new()).await;
        assert_eq!(fib.remove_calls, vec![prefix]);
        assert!(restarted.ownership.available);
        assert!(receipt_on_disk(&mut restarted).is_empty());
    }

    #[cfg(target_os = "linux")]
    fn ip_cmd(args: &[&str]) -> String {
        let out = std::process::Command::new("ip")
            .args(args)
            .output()
            .expect("spawn ip");
        assert!(
            out.status.success(),
            "ip {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Gate on `EVPN_LINUX_NETNS=1` and re-run `test` inside a throwaway
    /// netns. Returns `true` only in that inner run, after the setup.
    #[cfg(target_os = "linux")]
    fn enter_blackhole_netns(test: &str) -> bool {
        const INNER: &str = "RUSTBGPD_BLACKHOLE_NETNS_INNER";
        if std::env::var("EVPN_LINUX_NETNS").as_deref() != Ok("1") {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the privileged blackhole test");
            return false;
        }
        if std::env::var(INNER).is_err() {
            let ns = format!("rbgp-blackhole-{}", std::process::id());
            let delete = || {
                let _ = std::process::Command::new("ip")
                    .args(["netns", "delete", &ns])
                    .output();
            };
            delete();
            ip_cmd(&["netns", "add", &ns]);
            let status = std::process::Command::new("ip")
                .args(["netns", "exec", &ns])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "--nocapture",
                    &format!("blackhole::tests::{test}"),
                ])
                .env(INNER, "1")
                .status()
                .expect("spawn inner");
            delete();
            assert!(status.success(), "inner test invocation failed");
            return false;
        }
        ip_cmd(&["link", "set", "lo", "up"]);
        ip_cmd(&["link", "add", "bh0", "type", "dummy"]);
        ip_cmd(&["link", "set", "bh0", "up"]);
        ip_cmd(&["addr", "add", "192.0.2.2/24", "dev", "bh0"]);
        ip_cmd(&[
            "-6",
            "addr",
            "add",
            "2001:db8:1::2/64",
            "dev",
            "bh0",
            "nodad",
        ]);
        true
    }

    fn enabled_config() -> BlackholeConfig {
        BlackholeConfig {
            enabled: true,
            ..BlackholeConfig::default()
        }
    }

    fn discard_route(prefix: Prefix) -> Route {
        route(
            prefix,
            RouteOrigin::Ebgp,
            vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
        )
    }

    /// Runs one pass with `omitted` left out of its kernel dump.
    async fn pass_with_omission(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        state: &mut ReconcilerState,
        omitted: Option<Prefix>,
    ) -> Vec<BlackholeStatus> {
        let (status_tx, status_rx) = watch::channel(Vec::new());
        fib.omit_dumps.extend(omitted.map(|prefix| (prefix, 1)));
        reconcile_once(
            enabled_config(),
            &rib_with_routes(routes),
            fib,
            &BgpMetrics::with_registry(Registry::new()),
            &status_tx,
            state,
        )
        .await;
        status_rx.borrow().clone()
    }

    fn state_with_receipt(receipt: impl IntoIterator<Item = Prefix>) -> ReconcilerState {
        ReconcilerState::new(
            enabled_config(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral(receipt),
        )
    }

    /// One dump that leaves out a live discard must not end ownership of it:
    /// the row would discard traffic for good once BGP withdraws the prefix.
    #[tokio::test]
    async fn wanted_discard_left_out_of_one_dump_is_still_withdrawn_later() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = state_with_receipt([]);
        pass_with_omission(vec![discard_route(prefix)], &mut fib, &mut state, None).await;
        assert!(fib.installed.contains(&prefix));

        pass_with_omission(
            vec![discard_route(prefix)],
            &mut fib,
            &mut state,
            Some(prefix),
        )
        .await;
        let statuses =
            pass_with_omission(vec![discard_route(prefix)], &mut fib, &mut state, None).await;
        eprintln!("status after a complete dump: {statuses:?}");
        pass_with_omission(Vec::new(), &mut fib, &mut state, None).await;
        drain_owned(
            &mut fib,
            &BgpMetrics::with_registry(Registry::new()),
            &mut state,
        )
        .await;
        assert!(
            fib.installed.is_empty(),
            "the withdrawn discard is still in the kernel without an owner"
        );
    }

    #[tokio::test]
    async fn withdrawn_discard_left_out_of_one_dump_is_still_deleted() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = state_with_receipt([]);
        pass_with_omission(vec![discard_route(prefix)], &mut fib, &mut state, None).await;

        pass_with_omission(Vec::new(), &mut fib, &mut state, Some(prefix)).await;
        pass_with_omission(Vec::new(), &mut fib, &mut state, None).await;
        assert!(
            fib.installed.is_empty(),
            "the withdrawn discard is still in the kernel without an owner"
        );
    }

    #[tokio::test]
    async fn crash_leftover_left_out_of_the_first_dump_is_still_adopted() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        fib.installed.insert(prefix);
        let mut state = state_with_receipt([prefix]);

        pass_with_omission(Vec::new(), &mut fib, &mut state, Some(prefix)).await;
        pass_with_omission(Vec::new(), &mut fib, &mut state, None).await;
        assert!(
            state.ownership.prefixes.contains(&prefix),
            "the leftover discard is still in the kernel without a receipt"
        );
    }

    /// Runs passes until the daemon gives up the receipts of the rows that no
    /// dump shows. None of the dumps before may end ownership.
    async fn miss_until_released(
        state: &mut ReconcilerState,
        fib: &mut FakeFib,
        routes: Vec<Route>,
    ) {
        for _ in 1..MAX_MISSES {
            assert!(
                !pass(state, fib, routes.clone()).await.iter().any(|status| {
                    state.missed.contains_key(&status.prefix)
                        && status.state == BlackholeState::Installed
                })
            );
            assert!(!state.missed.is_empty(), "ownership ended too early");
            tokio::time::advance(MISS_SPACING).await;
        }
        pass(state, fib, routes).await;
        assert!(state.missed.is_empty() && state.ownership.prefixes.is_empty());
    }

    /// The daemon keeps a withdrawn discard until a dump shows it, beside
    /// another program's row or alone, and then deletes only its own row.
    #[tokio::test(start_paused = true)]
    async fn withdrawn_discard_is_deleted_once_a_dump_shows_it() {
        for beside_foreign in [false, true] {
            let prefix = v6(128);
            let mut fib = FakeFib::default();
            let mut state = state_with_receipt([]);
            pass(&mut state, &mut fib, blackholed(&[prefix])).await;
            if beside_foreign {
                fib.foreign.insert(prefix);
            }

            let dumps = usize::from(MAX_MISSES) - 1;
            fib.omit_dumps.insert(prefix, dumps);
            for _ in 0..dumps {
                let statuses = pass(&mut state, &mut fib, Vec::new()).await;
                assert_eq!(
                    reason_of(&statuses, prefix),
                    (BlackholeState::Failed, "remove_deferred")
                );
                assert_eq!(fib.remove_calls, []);
                tokio::time::advance(MISS_SPACING).await;
            }
            let statuses = pass(&mut state, &mut fib, Vec::new()).await;
            assert!(statuses.is_empty() && fib.installed.is_empty());
            assert!(state.ownership.prefixes.is_empty());
            assert_eq!(fib.foreign.contains(&prefix), beside_foreign);
        }
    }

    /// Dumps in quick succession count once, a failed dump does not count, and
    /// a dump that shows the row starts the count again.
    #[tokio::test(start_paused = true)]
    async fn only_spaced_complete_dumps_in_a_row_count_as_misses() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = state_with_receipt([]);
        pass(&mut state, &mut fib, blackholed(&[prefix])).await;

        fib.omit_dumps.insert(prefix, 100);
        for _ in 0..100 {
            pass(&mut state, &mut fib, Vec::new()).await;
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(state.missed[&prefix].misses, 1);

        fib.fail_dump = Some("netlink dump down".to_string());
        for _ in 0..MAX_MISSES {
            tokio::time::advance(MISS_SPACING).await;
            pass(&mut state, &mut fib, Vec::new()).await;
        }
        assert_eq!(state.missed[&prefix].misses, 1);
        fib.fail_dump = None;

        // The withdrawal cannot finish, so the row is seen but stays.
        fib.fail_remove.insert(prefix, "busy".to_string());
        pass(&mut state, &mut fib, Vec::new()).await;
        assert!(state.missed.is_empty() && fib.installed.contains(&prefix));
        fib.omit_dumps.insert(prefix, 1);
        pass(&mut state, &mut fib, Vec::new()).await;
        assert_eq!(state.missed[&prefix].misses, 1);
    }

    /// An operator's `ip route del` of a wanted discard is repaired in the next
    /// pass, also under a cap that the lost row filled.
    #[tokio::test]
    async fn deleted_wanted_discard_is_reinstalled_in_the_next_pass() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = ReconcilerState::new(
            capped(1),
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([]),
        );
        pass_with(capped(1), &mut state, &mut fib, blackholed(&[prefix])).await;
        fib.installed.remove(&prefix);
        let statuses = pass_with(capped(1), &mut state, &mut fib, blackholed(&[prefix])).await;
        assert_eq!(
            reason_of(&statuses, prefix),
            (BlackholeState::Installed, "installed")
        );
        assert!(fib.installed.contains(&prefix) && state.missed.is_empty());
    }

    /// The kernel refuses the install of a wanted discard while any row is at
    /// its key. That proves nothing, so the discard is not shown as installed
    /// and its receipt stays, however long the dumps leave it out.
    #[tokio::test(start_paused = true)]
    async fn refused_install_keeps_the_receipt_of_a_missing_discard() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = state_with_receipt([prefix]);
        fib.installed.insert(prefix);
        let dumps = 2 * usize::from(MAX_MISSES);
        fib.omit_dumps.insert(prefix, dumps + 1);
        for _ in 0..dumps {
            let statuses = pass(&mut state, &mut fib, blackholed(&[prefix])).await;
            assert_eq!(
                reason_of(&statuses, prefix),
                (BlackholeState::Failed, "File exists")
            );
            tokio::time::advance(MISS_SPACING).await;
        }
        pass(&mut state, &mut fib, Vec::new()).await;
        assert!(state.owned.contains_key(&prefix) && state.ownership.available);
        pass(&mut state, &mut fib, Vec::new()).await;
        assert!(fib.installed.is_empty() && state.ownership.prefixes.is_empty());
    }

    /// If no dump at shutdown shows the discard, the next start still has its
    /// receipt and deletes the row.
    #[tokio::test(start_paused = true)]
    async fn discard_missing_from_every_shutdown_dump_is_deleted_after_the_restart() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = state_with_receipt([]);
        pass(&mut state, &mut fib, blackholed(&[prefix])).await;
        fib.omit_dumps
            .insert(prefix, usize::from(SHUTDOWN_DUMPS) + 1);
        let started = tokio::time::Instant::now();
        drain_owned(
            &mut fib,
            &BgpMetrics::with_registry(Registry::new()),
            &mut state,
        )
        .await;
        assert!(started.elapsed() < SHUTDOWN_CLEANUP_TIMEOUT);
        assert!(fib.remove_calls.is_empty() && fib.installed.contains(&prefix));

        let mut restarted = state_with_receipt(state.ownership.prefixes);
        restarted.adoption.reap_after = tokio::time::Instant::now();
        pass(&mut restarted, &mut fib, Vec::new()).await;
        assert!(fib.installed.contains(&prefix), "the first dump omits it");
        pass(&mut restarted, &mut fib, Vec::new()).await;
        assert!(fib.installed.is_empty() && restarted.ownership.prefixes.is_empty());
    }

    #[tokio::test]
    async fn shutdown_dump_that_leaves_out_a_discard_keeps_its_receipt() {
        let prefix = v6(128);
        let mut fib = FakeFib::default();
        let mut state = state_with_receipt([]);
        pass_with_omission(vec![discard_route(prefix)], &mut fib, &mut state, None).await;

        fib.omit_dumps.insert(prefix, 1);
        drain_owned(
            &mut fib,
            &BgpMetrics::with_registry(Registry::new()),
            &mut state,
        )
        .await;
        assert!(
            fib.installed.is_empty() || state.ownership.prefixes.contains(&prefix),
            "the discard stays in the kernel and the next start has no receipt for it"
        );
    }

    #[cfg(target_os = "linux")]
    async fn real_pass(
        fib: &mut LinuxBlackholeFib,
        state: &mut ReconcilerState,
        rib: &mpsc::Sender<RibUpdate>,
    ) {
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let metrics = BgpMetrics::with_registry(Registry::new());
        reconcile_once(enabled_config(), rib, fib, &metrics, &status_tx, state).await;
    }

    /// Privileged netns proof: on a real kernel, unrelated IPv6 route changes
    /// in the main table must not cost the daemon its discard route.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_survives_unrelated_route_churn() {
        use std::fmt::Write as _;

        const STABLE: usize = 4_000;
        const CHURNED: usize = 1_000;
        const PASSES: usize = 100;
        const WITHDRAWALS: usize = 20;
        if !enter_blackhole_netns("netns_blackhole_discard_survives_unrelated_route_churn") {
            return;
        }
        let batch = |name: &str, verb: &str, base: usize, count: usize| {
            let mut text = String::new();
            for i in base..base + count {
                writeln!(
                    text,
                    "route {verb} 2001:db8:{:x}:{:x}::/64 dev bh0 metric 50",
                    0x100 + i / 256,
                    i % 256
                )
                .unwrap();
            }
            let path = std::env::temp_dir().join(format!("bh-{}-{name}", std::process::id()));
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        // The churned rows sort before the stable ones, the stable ones
        // before the discard.
        let add = batch("add", "add", 0, CHURNED);
        let del = batch("del", "del", 0, CHURNED);
        let stable = batch("stable", "add", CHURNED, STABLE);
        ip_cmd(&["-6", "-batch", &stable]);
        let victim: Ipv6Addr = "2001:db8:ffff::66".parse().unwrap();
        let prefix = Prefix::V6(Ipv6Prefix::new(victim, 128));

        let mut fib = LinuxBlackholeFib::connect(BgpMetrics::with_registry(Registry::new()))
            .expect("netlink connect");
        let mut state = state_with_receipt([]);
        let rib = rib_with_routes(vec![discard_route(prefix)]);
        real_pass(&mut fib, &mut state, &rib).await;
        assert!(state.owned.contains_key(&prefix));

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    ip_cmd(&["-6", "-batch", &add]);
                    ip_cmd(&["-6", "-batch", &del]);
                }
            })
        };
        let mut missed = 0;
        let mut lost = 0;
        for _ in 0..PASSES {
            real_pass(&mut fib, &mut state, &rib).await;
            missed += usize::from(!state.missed.is_empty());
            lost += usize::from(!state.owned.contains_key(&prefix));
        }
        // The passes follow one another at once, so a withdrawal waits for a
        // dump that shows the row, however many leave it out.
        let withdrawn = rib_with_routes(Vec::new());
        let mut withdrawal_passes = 0;
        for _ in 0..WITHDRAWALS {
            for rib in [&rib, &withdrawn] {
                loop {
                    withdrawal_passes += 1;
                    real_pass(&mut fib, &mut state, rib).await;
                    assert!(withdrawal_passes < 100 * WITHDRAWALS);
                    if state.missed.is_empty() {
                        break;
                    }
                }
            }
            lost += usize::from(!state.ownership.prefixes.is_empty());
        }
        stop.store(true, Ordering::SeqCst);
        churn.join().unwrap();
        eprintln!(
            "{missed} of {PASSES} dumps left out the route; {WITHDRAWALS} withdrawals took {withdrawal_passes} passes"
        );
        let row = ip_cmd(&["-6", "route", "show", "2001:db8:ffff::66/128"]);
        assert!(
            lost == 0 && row.is_empty(),
            "ownership was wrong {lost} times; after the withdrawal the kernel still has: {row}"
        );
    }

    /// Privileged netns proof: the IPv6 delete ignores the route type, but it
    /// spares another program's unicast row with the discard's protocol and
    /// metric, both beside the discard and without it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_delete_spares_a_unicast_row_at_its_metric() {
        if !enter_blackhole_netns(
            "netns_blackhole_discard_delete_spares_a_unicast_row_at_its_metric",
        ) {
            return;
        }
        let text = "2001:db8::66/128";
        ip_cmd(&[
            "-6", "route", "add", text, "dev", "bh0", "proto", "bgp", "metric", "1024",
        ]);
        ip_cmd(&[
            "-6",
            "route",
            "append",
            "blackhole",
            text,
            "proto",
            "bgp",
            "metric",
            "1024",
        ]);
        let show = || ip_cmd(&["-6", "route", "show", text]);
        let mut fib = LinuxBlackholeFib::connect(BgpMetrics::with_registry(Registry::new()))
            .expect("netlink connect");
        assert!(show().contains("blackhole"));
        for _ in 0..2 {
            fib.remove(v6(128)).await.expect("delete");
            let rows = show();
            assert!(
                !rows.contains("blackhole") && rows.contains("dev bh0"),
                "rows after the delete: {rows}"
            );
        }
    }

    /// Privileged netns proof: another program replaced the discard with a
    /// route that uses a nexthop object. The IPv6 delete would remove it
    /// whatever device the request names, so neither a dump that leaves the
    /// row out nor one that shows it may lead to a delete.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_replaced_by_a_nexthop_object_is_kept() {
        /// Leaves every row out of the next dump. All writes reach Linux.
        struct SkipFirst(LinuxBlackholeFib, bool);
        impl BlackholeFib for SkipFirst {
            fn dump(
                &mut self,
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<Vec<KernelRouteEntry>, BlackholeFibError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async move {
                    let rows = self.0.dump().await?;
                    Ok(if std::mem::take(&mut self.1) {
                        Vec::new()
                    } else {
                        rows
                    })
                })
            }
            fn install(
                &mut self,
                prefix: Prefix,
            ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>>
            {
                self.0.install(prefix)
            }
            fn remove(
                &mut self,
                prefix: Prefix,
            ) -> Pin<Box<dyn Future<Output = Result<(), BlackholeFibError>> + Send + '_>>
            {
                self.0.remove(prefix)
            }
        }

        if !enter_blackhole_netns("netns_blackhole_discard_replaced_by_a_nexthop_object_is_kept") {
            return;
        }
        ip_cmd(&[
            "nexthop",
            "add",
            "id",
            "7",
            "via",
            "2001:db8:1::9",
            "dev",
            "bh0",
        ]);
        ip_cmd(&["-6", "nexthop", "add", "id", "8", "blackhole"]);
        ip_cmd(&["nexthop", "add", "id", "9", "blackhole"]);
        let (v4_text, v6_text) = ("203.0.113.66/32", "2001:db8::66/128");
        for (prefix, row) in [
            (
                v6(128),
                format!("-6 route replace {v6_text} nhid 7 proto bgp metric 1024"),
            ),
            (
                v6(128),
                format!("-6 route replace {v6_text} nhid 8 proto bgp metric 1024"),
            ),
            (
                v4(32),
                format!("route replace blackhole {v4_text} nhid 9 proto bgp"),
            ),
        ] {
            let args: Vec<_> = row.split(' ').collect();
            let (family, text) = match prefix {
                Prefix::V4(_) => ("-4", v4_text),
                Prefix::V6(_) => ("-6", v6_text),
            };
            let show = || ip_cmd(&[family, "route", "show", text]);
            for skip in [true, false] {
                let fib = LinuxBlackholeFib::connect(BgpMetrics::with_registry(Registry::new()))
                    .expect("netlink connect");
                let mut fib = SkipFirst(fib, false);
                let mut state = state_with_receipt([]);
                pass(&mut state, &mut fib, blackholed(&[prefix])).await;
                assert!(state.owned.contains_key(&prefix) && !show().contains("nhid"));
                ip_cmd(&args);
                let before = show();
                assert!(before.contains("nhid") && before.lines().count() == 1);

                fib.1 = skip;
                pass(&mut state, &mut fib, Vec::new()).await;
                assert_eq!(show(), before, "withdrawal, skipped {skip}: {row}");
                fib.1 = skip;
                drain_owned(
                    &mut fib,
                    &BgpMetrics::with_registry(Registry::new()),
                    &mut state,
                )
                .await;
                assert_eq!(show(), before, "stop, skipped {skip}: {row}");
                ip_cmd(&[family, "route", "del", text]);
            }
        }
    }

    /// Privileged netns proof: a foreign route at another metric beside
    /// the daemon's BLACKHOLE row neither strands that row nor gets
    /// deleted with it. The foreign rows include a `proto bgp` unicast
    /// row, the shape a co-resident routing daemon installs. Run via
    /// `bash crates/evpn-linux/tests/docker/run-netns-tests.sh blackhole_discard`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_beside_foreign_metric_is_withdrawn() {
        if !enter_blackhole_netns("netns_blackhole_discard_beside_foreign_metric_is_withdrawn") {
            return;
        }

        let prefixes = [
            (v4(32), "203.0.113.66/32", "192.0.2.1", "-4"),
            (v6(128), "2001:db8::66/128", "2001:db8:1::1", "-6"),
        ];
        let desired: Vec<Route> = prefixes
            .iter()
            .map(|(prefix, ..)| {
                route(
                    *prefix,
                    RouteOrigin::Ebgp,
                    vec![rustbgpd_wire::COMMUNITY_BLACKHOLE],
                )
            })
            .collect();
        let config = BlackholeConfig {
            enabled: true,
            ..BlackholeConfig::default()
        };
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut fib = LinuxBlackholeFib::connect(metrics.clone()).expect("netlink connect");
        let (status_tx, _status_rx) = watch::channel(Vec::new());
        let mut state = ReconcilerState::new(
            config,
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([]),
        );
        let show =
            |family: &str, text: &str| ip_cmd(&[family, "route", "show", "table", "main", text]);

        reconcile_once(
            config,
            &rib_with_routes(desired.clone()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut state,
        )
        .await;
        for (prefix, text, gateway, family) in prefixes {
            assert!(state.owned.contains_key(&prefix), "{text} not installed");
            assert!(
                show(family, text).contains("blackhole"),
                "{text}: {}",
                show(family, text)
            );
            ip_cmd(&[
                family, "route", "add", text, "via", gateway, "proto", "bgp", "metric", "20",
            ]);
            ip_cmd(&[
                family, "route", "add", text, "via", gateway, "metric", "100",
            ]);
        }

        reconcile_once(
            config,
            &rib_with_routes(desired),
            &mut fib,
            &metrics,
            &status_tx,
            &mut state,
        )
        .await;
        for (prefix, text, ..) in prefixes {
            assert!(
                state.owned.contains_key(&prefix),
                "{text} ownership dropped"
            );
        }

        reconcile_once(
            config,
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut state,
        )
        .await;
        assert!(state.owned.is_empty());
        assert!(state.ownership.prefixes.is_empty());
        for (_, text, gateway, family) in prefixes {
            let rows = show(family, text);
            assert!(
                !rows.contains("blackhole"),
                "{text} discard stranded: {rows}"
            );
            assert!(
                rows.lines().any(|row| row.contains(gateway)
                    && row.contains("proto bgp")
                    && row.contains("metric 20")),
                "{text} foreign proto bgp row deleted: {rows}"
            );
            assert!(
                rows.lines()
                    .any(|row| row.contains(gateway) && row.contains("metric 100")),
                "{text} foreign static row deleted: {rows}"
            );
        }
    }

    /// Privileged netns proof: the kernel route-event observer keeps
    /// delivering v4 and v6 route changes after the programming socket is
    /// retired, so a lost reply cannot silently drop kernel-side drift
    /// repair. Run via
    /// `bash crates/evpn-linux/tests/docker/run-netns-tests.sh blackhole_discard`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_route_events_survive_programming_socket_retirement() {
        if !enter_blackhole_netns(
            "netns_blackhole_discard_route_events_survive_programming_socket_retirement",
        ) {
            return;
        }

        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut fib = LinuxBlackholeFib::connect(metrics).expect("netlink connect");
        let mut events = fib
            .take_kernel_route_events()
            .expect("kernel route-event subscription");
        // The same retirement a lost request reply applies.
        fib.reset_after_timeout();
        assert!(fib.requests.is_none(), "the programming socket was retired");

        let v4_route = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let v6_route = Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0),
            64,
        ));
        ip_cmd(&[
            "route",
            "add",
            "blackhole",
            "198.51.100.0/24",
            "metric",
            "4242",
        ]);
        ip_cmd(&[
            "-6",
            "route",
            "add",
            "blackhole",
            "2001:db8:2::/64",
            "metric",
            "4242",
        ]);

        let mut seen_v4 = false;
        let mut seen_v6 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !(seen_v4 && seen_v6) {
            let event = tokio::time::timeout_at(deadline, events.recv())
                .await
                .expect("kernel route event after programming-socket retirement")
                .expect("kernel route-event stream still open");
            if event.kind != KernelRouteEventKind::New {
                continue;
            }
            match event.prefix {
                Some(prefix) if prefix == v4_route => seen_v4 = true,
                Some(prefix) if prefix == v6_route => seen_v6 = true,
                _ => {}
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn query_ipv6_blackhole_metric(
        fib: &mut LinuxBlackholeFib,
        v6_addr: Ipv6Addr,
    ) -> Option<u32> {
        use futures::StreamExt;
        use netlink_packet_route::RouteNetlinkMessage;
        use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteType};
        use rtnetlink::RouteMessageBuilder;
        use rtnetlink::packet_core::NetlinkPayload;

        let handle = fib.request_handle().expect("request handle");
        let query = RouteMessageBuilder::<Ipv6Addr>::new().build();
        let responses = crate::netlink_request::request_dump(&handle, "IPv6 route", query)
            .expect("request dump");
        let mut responses = std::pin::pin!(responses);
        let mut reported_metric = None;
        while let Some(response) = responses.next().await {
            if let Some(terminal) = crate::netlink_request::dump_terminal(&response, "IPv6 route") {
                terminal.expect("dump terminal");
                break;
            }
            if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(msg)) =
                response.payload
                && msg.header.kind == RouteType::BlackHole
                && msg.header.destination_prefix_length == 128
                && msg.attributes.iter().any(|attr| {
                    matches!(
                        attr,
                        RouteAttribute::Destination(RouteAddress::Inet6(a)) if *a == v6_addr
                    )
                })
            {
                reported_metric = msg.attributes.iter().find_map(|attr| match attr {
                    RouteAttribute::Priority(priority) => Some(*priority),
                    _ => None,
                });
            }
        }
        reported_metric
    }

    /// Privileged netns proof:
    /// 1. Linux reports `RTA_PRIORITY = 1024` (`IPV6_BLACKHOLE_METRIC`) on our
    ///    installed IPv6 discard row.
    /// 2. IPv4 `RTM_DELROUTE` with `RTN_BLACKHOLE` does not delete a foreign
    ///    IPv4 unicast `proto bgp` row (even without a dump before delete).
    /// 3. IPv6 unicast `proto bgp metric 1024` plus an unrelated `blackhole
    ///    proto bgp metric 2048` row does not authorize deleting the metric-1024
    ///    foreign unicast row.
    #[cfg(target_os = "linux")]
    fn setup_blackhole_dummy_iface() {
        ip_cmd(&["link", "add", "dummy0", "type", "dummy"]);
        ip_cmd(&["link", "set", "dummy0", "up"]);
        ip_cmd(&["addr", "add", "198.51.100.2/24", "dev", "dummy0"]);
        ip_cmd(&["-6", "addr", "add", "2001:db8:1::2/64", "dev", "dummy0"]);
    }

    /// Privileged netns proof: shutdown drain deletes an owned IPv4 discard
    /// only when the kernel read confirms it, preserves a foreign `proto bgp`
    /// blackhole at metric 200 for the same prefix, and still removes our own
    /// row.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_shutdown_preserves_foreign_ipv4_blackhole_metric_200() {
        if !enter_blackhole_netns(
            "netns_blackhole_discard_shutdown_preserves_foreign_ipv4_blackhole_metric_200",
        ) {
            return;
        }
        setup_blackhole_dummy_iface();

        let foreign = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 66), 32));
        let owned = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 67), 32));
        let (foreign_text, owned_text) = ("203.0.113.66/32", "203.0.113.67/32");
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut fib = LinuxBlackholeFib::connect(metrics.clone()).expect("netlink connect");
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([]),
        );

        pass(&mut state, &mut fib, blackholed(&[foreign, owned])).await;
        assert!(state.owned.contains_key(&foreign) && state.owned.contains_key(&owned));

        // Replace the first discard with another writer's same-type proto bgp
        // blackhole at metric 200. A metric-less IPv4 delete would match it.
        ip_cmd(&["route", "del", "blackhole", foreign_text]);
        ip_cmd(&[
            "route",
            "add",
            "blackhole",
            foreign_text,
            "proto",
            "bgp",
            "metric",
            "200",
        ]);

        drain_owned(&mut fib, &metrics, &mut state).await;

        let foreign_rows = ip_cmd(&["-4", "route", "show", "table", "main", foreign_text]);
        assert!(
            foreign_rows
                .lines()
                .any(|row| row.contains("blackhole") && row.contains("metric 200")),
            "foreign IPv4 blackhole metric 200 deleted at shutdown: {foreign_rows}"
        );
        let owned_rows = ip_cmd(&["-4", "route", "show", "table", "main", owned_text]);
        assert!(
            !owned_rows.contains("blackhole"),
            "owned IPv4 discard stranded at shutdown: {owned_rows}"
        );
        // No read showed the first discard, so its receipt stays.
        assert_eq!(state.ownership.prefixes, [foreign].into());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_blackhole_discard_ipv4_delete_preserves_unicast_and_ipv6_metric_1024() {
        if !enter_blackhole_netns(
            "netns_blackhole_discard_ipv4_delete_preserves_unicast_and_ipv6_metric_1024",
        ) {
            return;
        }
        setup_blackhole_dummy_iface();

        let (v4_prefix, v6_prefix) = (v4(32), v6(128));
        let (v4_text, v6_text) = ("203.0.113.66/32", "2001:db8::66/128");
        let Prefix::V6(v6_p) = v6_prefix else {
            unreachable!()
        };
        let metrics = BgpMetrics::with_registry(Registry::new());
        let mut fib = LinuxBlackholeFib::connect(metrics).expect("netlink connect");
        let mut state = ReconcilerState::new(
            enabled(),
            tokio::time::Instant::now() + Duration::from_hours(1),
            OwnershipState::ephemeral([]),
        );

        pass(&mut state, &mut fib, blackholed(&[v4_prefix, v6_prefix])).await;
        assert!(state.owned.contains_key(&v4_prefix) && state.owned.contains_key(&v6_prefix));

        // 1. Verify Linux reports RTA_PRIORITY = 1024 for our installed IPv6 discard.
        assert_eq!(
            query_ipv6_blackhole_metric(&mut fib, v6_p.addr).await,
            Some(IPV6_BLACKHOLE_METRIC),
            "kernel must report RTA_PRIORITY = 1024 on our installed IPv6 blackhole row"
        );

        // 2. Replace IPv4 blackhole with foreign unicast proto bgp, then call
        //    fib.remove(v4_prefix) directly without a dump.
        ip_cmd(&["route", "del", "blackhole", v4_text]);
        ip_cmd(&[
            "route",
            "add",
            v4_text,
            "via",
            "198.51.100.1",
            "proto",
            "bgp",
        ]);
        fib.remove(v4_prefix)
            .await
            .expect("IPv4 blackhole delete settles via ESRCH");
        let v4_rows = ip_cmd(&["-4", "route", "show", "table", "main", v4_text]);
        assert!(
            v4_rows.contains("198.51.100.1") && v4_rows.contains("proto bgp"),
            "{v4_rows}"
        );

        // 3. Replace IPv6 metric-1024 blackhole with foreign unicast metric 1024
        //    plus an unrelated blackhole proto bgp at metric 2048.
        ip_cmd(&["-6", "route", "del", "blackhole", v6_text, "metric", "1024"]);
        ip_cmd(&[
            "-6",
            "route",
            "add",
            v6_text,
            "via",
            "2001:db8:1::1",
            "proto",
            "bgp",
            "metric",
            "1024",
        ]);
        ip_cmd(&[
            "-6",
            "route",
            "add",
            "blackhole",
            v6_text,
            "proto",
            "bgp",
            "metric",
            "2048",
        ]);
        pass(&mut state, &mut fib, Vec::new()).await;
        assert!(state.missed.contains_key(&v6_prefix));
        let v6_rows = ip_cmd(&["-6", "route", "show", "table", "main", v6_text]);
        assert!(
            v6_rows
                .lines()
                .any(|r| r.contains("2001:db8:1::1") && r.contains("metric 1024")),
            "{v6_rows}"
        );
        assert!(
            v6_rows
                .lines()
                .any(|r| r.contains("blackhole") && r.contains("metric 2048")),
            "{v6_rows}"
        );
    }

    fn discard_hosts() -> Vec<Prefix> {
        (0..100_u32)
            .map(|i| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32)))
            .collect()
    }

    #[tokio::test]
    async fn discard_log_counts_changes_once_per_pass() {
        let hosts = discard_hosts();
        let mut state = actor(hosts[..60].iter().copied());
        let mut fib = FakeFib::default();
        fib.installed.extend(&hosts[..60]);
        state.adoption.reap_after = tokio::time::Instant::now();
        for (want, expected) in [
            (&hosts[20..], Some((40, 0, 60, 40, 20))),
            (&hosts[20..], None),
            (&hosts[..0], Some((0, 80, 0, 0, 0))),
        ] {
            let (log, _guard) = crate::test_support::capture_json_log();
            pass(&mut state, &mut fib, blackholed(want)).await;
            let rows = crate::test_support::json_log_rows(&log);
            assert_eq!(
                rows.len(),
                usize::from(expected.is_some()),
                "{:?}",
                rows.first()
            );
            if let Some((installed, removed, adopted, claimed, reaped)) = expected {
                assert_eq!(rows[0]["level"], "INFO");
                let fields = &rows[0]["fields"];
                assert_eq!(fields["message"], "changed BLACKHOLE discard routes");
                assert_eq!(fields["installed"], installed);
                assert_eq!(fields["removed"], removed);
                assert_eq!(fields["adopted"], adopted);
                assert_eq!(fields["claimed"], claimed);
                assert_eq!(fields["reaped"], reaped);
            }
        }
    }

    #[tokio::test]
    async fn discard_log_warns_for_each_new_install_cause() {
        let hosts = discard_hosts();
        let mut state = actor([]);
        let mut fib = FakeFib::default();
        let metrics = BgpMetrics::with_registry(Registry::new());
        let (status_tx, _) = watch::channel(Vec::new());
        let rib = rib_with_routes(blackholed(&hosts));
        for &prefix in &hosts {
            fib.fail_install.insert(prefix, "denied".into());
        }
        for (error, expected) in [("busy", 2), ("busy", 0), ("denied", 1)] {
            fib.fail_install.insert(hosts[99], error.into());
            let (log, _guard) = crate::test_support::capture_json_log();
            reconcile_once(enabled(), &rib, &mut fib, &metrics, &status_tx, &mut state).await;
            let rows = crate::test_support::json_log_rows(&log);
            assert_eq!(rows.len(), expected, "{:?}", rows.first());
            for row in rows {
                assert_eq!(row["level"], "WARN");
                let fields = &row["fields"];
                assert_eq!(
                    fields["message"],
                    "failed to install BLACKHOLE discard route"
                );
                if fields["error"] == "busy" {
                    assert_eq!(fields["routes"], 1);
                    assert_eq!(fields["prefix"], hosts[99].to_string());
                } else {
                    assert_eq!(fields["error"], "denied");
                    assert_eq!(fields["routes"], if expected == 2 { 99 } else { 100 });
                }
            }
        }
    }

    #[tokio::test]
    async fn discard_log_combines_failed_withdrawals_and_reaps() {
        let hosts = discard_hosts();
        let mut state = adopting(&hosts[..60], &hosts);
        state.adoption.pending.extend(&hosts[60..]);
        state.adoption.reap_after = tokio::time::Instant::now();
        let mut fib = FakeFib::default();
        fib.installed.extend(&hosts);
        for &prefix in &hosts {
            fib.fail_remove.insert(prefix, "denied".into());
        }
        let (log, _guard) = crate::test_support::capture_json_log();
        pass(&mut state, &mut fib, Vec::new()).await;
        let rows = crate::test_support::json_log_rows(&log);
        assert_eq!(rows.len(), 1, "{:?}", rows.first());
        assert_eq!(rows[0]["level"], "WARN");
        let fields = &rows[0]["fields"];
        assert_eq!(fields["routes"], 100);
        assert_eq!(fields["error"], "denied");
        assert!(fields["prefix"].is_string());
    }
}
