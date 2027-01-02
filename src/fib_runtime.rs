//! ADR-0061 general unicast Linux FIB reconciler.
//!
//! This actor is deliberately separate from the EVPN dataplane crates:
//! it consumes ordinary unicast Loc-RIB best routes and writes only the
//! explicit `[[fib_tables]]` route tables the operator configured. RIB
//! events name dirty prefixes. Exact reads and full page walks share the
//! projection, ownership diff and kernel acknowledgement path.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustbgpd_api::health_probe::DaemonGate;
use rustbgpd_evpn_linux::worker_progress::{WorkerProgress, WorkerProgressState};
#[cfg(test)]
use rustbgpd_rib::FibInstallCandidate;
use rustbgpd_rib::route::AspaContextId;
use rustbgpd_rib::{RibUpdate, RouteOrigin};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::{
    AcceptedConfigSnapshot, DEFAULT_FIB_PROTOCOL, FibTableConfig, MAIN_TABLE,
    keep_fib_maximum_paths,
};
use crate::confirm_journal::AtomicPublishError;
use crate::fib::{
    FibDrop, FibDropSampling, FibIntent, FibIntentBuilder, FibKernelRoute, FibKernelSnapshot,
    FibNextHop, FibNextHopScope, FibOp, FibOwnedState, FibPlan, FibRoute, FibRouteKey,
    FibRouteTarget, FibRouteValue, FibTableKey, ForeignRow, KeptOut, MAX_MISSED_READS,
    MISSED_READ_PAUSE, PendingOp, Replay, compute_fib_diff, fib_next_hop_installable,
    is_ipv6_link_local, ordered_lookup, prefix_of, prefix_range, record_fib_success,
    resolve_in_flight,
};
use crate::fib_common::{fib_prefix_family, prefix_and_nexthop_same_family, table_allows_prefix};
#[cfg(target_os = "linux")]
use crate::kernel_route_notify::RouteDumpCapability;
use crate::kernel_route_notify::{
    KernelRouteEvent, KernelRouteEventKind, KernelRouteType, recv_kernel_route_event,
};
#[cfg(target_os = "linux")]
use crate::netlink_request::{DumpError, RequestOutcome};
#[cfg(test)]
use crate::route_event_window::ROUTE_EVENT_DEBOUNCE;
use crate::route_event_window::RouteEventWindow;

#[cfg(target_os = "linux")]
mod continuity;
mod delta;
mod policy;
pub(crate) use policy::Policies;
mod delta_receipt;
mod resolution;
mod restart;
use crate::fib::FibRecovery;
pub(crate) use restart::RestartWindow;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
// One idle interval plus the bounded planning interval. Kernel waits are
// observed, never canceled by readiness; each applied operation checkpoints.
pub(crate) const READINESS_FRESHNESS: Duration =
    RECONCILE_INTERVAL.saturating_add(PLANNING_TIMEOUT);
const RIB_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const PLANNING_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(90);
/// Bounds one route write, including writes during shutdown. The drain's
/// opening kernel dump has a separate deadline; this is not a bound on the
/// whole drain.
const FIB_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Runtime config resolved from `[[fib_tables]]`.
#[derive(Clone)]
pub struct FibRuntimeConfig {
    pub(crate) policies: Policies,
    pub(crate) accepted: Option<policy::Source>,
    /// Explicit tables the daemon may write.
    pub tables: Vec<FibTableConfig>,
    /// Optional persisted owned-state file used to recover exact route
    /// ownership after an ungraceful process restart.
    pub owned_state_path: Option<PathBuf>,
    pub owned_state_directory: Option<std::sync::Arc<crate::PinnedRuntimeStateDirectory>>,
    /// ADR-0066 multipath-relax (global `[global].multipath_relax`): group
    /// equal-cost ECMP candidates by `AS_PATH` length rather than exact match.
    pub multipath_relax: bool,
    /// ADR-0068 weighted multipath (global `[global].link_bandwidth_weighted`):
    /// weight ECMP next-hops by their Link Bandwidth Extended Community when the
    /// whole group carries one; otherwise equal-cost.
    pub link_bandwidth_weighted: bool,
}

impl PartialEq for FibRuntimeConfig {
    fn eq(&self, other: &Self) -> bool {
        self.tables == other.tables
            && self.policies == other.policies
            && self.owned_state_path == other.owned_state_path
            && self.multipath_relax == other.multipath_relax
            && self.link_bandwidth_weighted == other.link_bandwidth_weighted
            && match (&self.owned_state_directory, &other.owned_state_directory) {
                (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

impl FibRuntimeConfig {
    fn uses_peer_groups(&self, table: &FibTableConfig) -> bool {
        !table.allowed_peer_groups.is_empty()
            || table
                .policy
                .as_ref()
                .and_then(|name| self.policies.chains.get(name))
                .is_some_and(|chain| chain.requires_peer_group())
    }

    /// Whether a pass has to keep additions out while neighbors come and go.
    /// The main table protects the address of each connected neighbor.
    fn follows_neighbors(&self, table: &FibTableConfig) -> bool {
        table.is_main() || self.uses_peer_groups(table)
    }

    /// Returns true when the actor should run.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.tables.is_empty()
    }
}

/// Runtime control messages for the FIB reconciler actor. Sent by the SIGHUP
/// reload path and the gRPC FIB-table CRUD handlers to mutate the live
/// `[[fib_tables]]` set without a restart.
pub enum FibRuntimeCommand {
    /// Replace the desired table set for an owned FIB CRUD mutation.
    ///
    /// Unlike the legacy reply, this preserves whether rejection happened
    /// before any reconcile effect or after the actor had to self-revert a
    /// partially applied candidate. The owner uses that distinction directly;
    /// it never infers settlement from an error string.
    OwnedReplaceTables {
        tables: Vec<FibTableConfig>,
        reply: oneshot::Sender<OwnedFibReplaceOutcome>,
    },
    /// Return the actor's current desired table set — its live source of truth.
    /// The gRPC CRUD control path reads this, applies the upsert/delete,
    /// validates the candidate, then issues an `OwnedReplaceTables`, all while
    /// holding the FIB-config coordinator lock so the read-modify-write is
    /// atomic against concurrent CRUD and SIGHUP reloads.
    GetTables {
        reply: oneshot::Sender<Vec<FibTableConfig>>,
    },
}

/// Typed terminality of an owned FIB table-set replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedFibReplaceOutcome {
    /// The desired set is active and the reconcile reached its apply phase.
    Applied,
    /// Reconcile stopped before its apply phase and the desired set was
    /// restored without an externally visible effect.
    RejectedNoEffect(String),
    /// Reconcile reached its apply phase, then restored the desired set after
    /// detecting an orphan, or the previous owned-state signatures could not be
    /// restored on disk. Kernel and owned-route compensation is not proved.
    CompensationAmbiguous(String),
}

pub use rustbgpd_api::fib_status::{
    FibNextHops, FibRuntimeSampling, FibRuntimeState, FibRuntimeStatus, FibStatusRows,
    FibStatusText, FibStatusValue,
};

/// Per-route FIB dataplane outcome emitted by the reconciler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibRuntimeEvent {
    pub kind: FibRuntimeEventKind,
    pub table_name: String,
    pub table_id: u32,
    pub metric: u32,
    pub prefix: Prefix,
    pub next_hop: Option<IpAddr>,
    pub peer: Option<IpAddr>,
    /// Interned interface of a scoped (IPv6 link-local) `peer`, recorded with
    /// its route (see [`crate::fib::source_scope`]).
    pub peer_scope: AspaContextId,
    /// Event time in Unix epoch milliseconds.
    pub timestamp_unix_ms: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FibRuntimeEventKind {
    Installed,
    Withdrawn,
    Failed,
}

/// Count only acknowledged deletes as complete. The actor may be interrupted
/// anywhere in the drain, including while the kernel reply is outstanding.
struct DrainProgress(BTreeMap<FibTableKey, AtomicUsize>);

impl DrainProgress {
    fn new(owned: &FibOwnedState) -> Self {
        let mut tables = BTreeMap::new();
        for key in owned.routes.keys() {
            let count: &mut AtomicUsize = tables.entry(key.table_key()).or_default();
            *count.get_mut() += 1;
        }
        Self(tables)
    }

    fn remaining(&self) -> usize {
        self.0.values().map(|n| n.load(Ordering::Relaxed)).sum()
    }

    fn report(&self) {
        for (key, count) in &self.0 {
            let remaining_owned_rows = count.load(Ordering::Relaxed);
            if remaining_owned_rows != 0 {
                warn!(
                    table_id = key.table_id,
                    metric = key.metric,
                    remaining_owned_rows,
                    "general FIB drain left unconfirmed routes"
                );
            }
        }
    }
}

/// Join handle wrapper used by main shutdown.
pub struct FibRuntimeHandle {
    keep: CancellationToken,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    cmd_tx: mpsc::Sender<FibRuntimeCommand>,
    pub(crate) next_hops: mpsc::Sender<rustbgpd_api::rib_service::NextHopQuery>,
    pub(crate) progress: watch::Receiver<WorkerProgressState>,
    // Set only on entry to the drain. A timeout before that has no count.
    drain_remaining: Arc<OnceLock<DrainProgress>>,
}

impl FibRuntimeHandle {
    /// Cloneable sender for runtime control messages (hot-swap `[[fib_tables]]`).
    /// Held by the SIGHUP reload path and gRPC FIB-table CRUD handlers.
    #[must_use]
    pub fn command_sender(&self) -> mpsc::Sender<FibRuntimeCommand> {
        self.cmd_tx.clone()
    }

    /// Fix the mode before peer teardown can withdraw the RIB.
    pub(crate) fn keep_routes(&self) {
        self.keep.cancel();
        self.shutdown.cancel();
    }

    #[cfg(test)]
    pub async fn shutdown(self) {
        self.shutdown_with_budget(tokio::time::Instant::now()).await;
    }

    /// The service allows 32 minutes from STOPPING; leave the last 30 s
    /// for the other forwarding owners and the final process teardown.
    pub(crate) async fn shutdown_with_budget(mut self, stopping: tokio::time::Instant) {
        let now = tokio::time::Instant::now();
        let deadline = (now + SHUTDOWN_TIMEOUT).min(stopping + Duration::from_secs(32 * 60 - 30));
        self.shutdown.cancel();
        let mut progress =
            tokio::time::interval_at(now + Duration::from_secs(5), Duration::from_secs(5));
        progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let result = loop {
            tokio::select! {
                biased;
                result=&mut self.task=>break Some(result),
                ()=tokio::time::sleep_until(deadline)=>{self.task.abort();break None;}
                _=progress.tick()=>{
                    let remaining_owned_rows=self.drain_remaining.get().map(DrainProgress::remaining);
                    info!(remaining_owned_rows, keep=self.keep.is_cancelled(), "general FIB shutdown in progress");
                }
            }
        };
        // Only the count crosses tasks, not the ownership map. An outstanding
        // delete still counts until the kernel confirms it.
        let remaining_owned_rows = self.drain_remaining.get().map(DrainProgress::remaining);
        if let Some(progress) = self.drain_remaining.get() {
            progress.report();
        }
        match result {
            Some(Ok(())) if remaining_owned_rows.is_some_and(|n| n > 0) => {
                warn!(
                    remaining_owned_rows,
                    "general FIB drain incomplete; next start reconciles remaining routes if the table configuration still matches"
                );
            }
            Some(Ok(())) => {
                info!(remaining_owned_rows, "general FIB shutdown complete");
            }
            Some(Err(e)) => {
                error!(error = %e, remaining_owned_rows, "general FIB task panicked during shutdown");
            }
            None => {
                warn!(
                    timeout_ms = deadline.saturating_duration_since(now).as_millis(),
                    remaining_owned_rows,
                    "general FIB shutdown timed out; routes may still forward until the next start removes unneeded rows in unchanged tables"
                );
            }
        }
    }
}

pub(crate) struct Startup {
    config: FibRuntimeConfig,
    owned: Option<FibOwnedState>,
    forwarding_state: Option<std::sync::Arc<crate::forwarding_state::ForwardingState>>,
    restart_window: Option<RestartWindow>,
}

/// Publish recovery responsibility before any neighbor can send an OPEN,
/// even if connecting to the kernel later fails. Pass these same rows to the worker.
pub(crate) fn prepare(
    config: FibRuntimeConfig,
    forwarding_state: Option<std::sync::Arc<crate::forwarding_state::ForwardingState>>,
    restart_window: Option<RestartWindow>,
) -> Startup {
    // Before the first acknowledged mutation both bits are already clear
    // on a dual-family installer. Its worker loads before taking commands.
    let owned = (!forwarding_state
        .as_ref()
        .is_some_and(|s| s.covers_both_unicast_families()))
    .then(|| load_recovery(&config, forwarding_state.as_deref()));
    Startup {
        config,
        owned,
        forwarding_state,
        restart_window,
    }
}

fn load_recovery(
    config: &FibRuntimeConfig,
    forwarding_state: Option<&crate::forwarding_state::ForwardingState>,
) -> FibOwnedState {
    #[cfg(test)]
    OWNED_READS.set(OWNED_READS.get() + 1);
    let owned = load_owned_state(config);
    if let Some(state) = forwarding_state {
        // The first pass withdraws a loaded row that no current table and
        // family covers. A kept table can have lost the family offline.
        let mut withdrawing = [false; 2];
        for key in owned.routes.keys().chain(owned.in_flight.keys()) {
            withdrawing[usize::from(matches!(key.prefix, Prefix::V6(_)))] |=
                !restart::configured(key, config);
        }
        state.record_fib_recovery(withdrawing);
    }
    owned
}

/// Why no route can be written, found at startup. Linux checks the capability
/// only when a route is written, so without this check a daemon that has no
/// routes yet looks fine.
#[must_use]
pub fn startup_error(started: bool, metrics: &BgpMetrics) -> Option<String> {
    if !started {
        return Some("the kernel route socket could not be opened; see the daemon log".to_string());
    }
    #[cfg(target_os = "linux")]
    if std::fs::read_to_string("/proc/self/status").is_ok_and(|status| lacks_net_admin(&status)) {
        metrics.record_fib_kernel_failure("setup");
        return Some(
            "the daemon has no CAP_NET_ADMIN, so Linux refuses every route in [[fib_tables]]. \
             In a container, add the capability NET_ADMIN. With systemd, install the drop-in \
             /usr/share/doc/rustbgpd/examples/rustbgpd-dataplane.conf in \
             /etc/systemd/system/rustbgpd.service.d/, run systemctl daemon-reload and restart \
             rustbgpd"
                .to_string(),
        );
    }
    None
}

/// Show the startup error in health only while tables are configured: they can
/// be removed and added back without a restart.
pub async fn watch_tables_error(
    gate: DaemonGate,
    reason: String,
    mut accepted: watch::Receiver<Arc<AcceptedConfigSnapshot>>,
) {
    loop {
        let configured = !(accepted.borrow_and_update().config_ref())
            .fib_tables
            .is_empty();
        gate.set_fib_tables_error(configured.then(|| reason.clone()));
        if accepted.changed().await.is_err() {
            return;
        }
    }
}

/// `status` is the text of `/proc/self/status`. An unexpected format is no
/// finding.
#[cfg(target_os = "linux")]
fn lacks_net_admin(status: &str) -> bool {
    const CAP_NET_ADMIN: u32 = 12;
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_NET_ADMIN) == 0)
}

/// Spawn the Linux-backed general FIB reconciler. Returns `None`
/// when no `[[fib_tables]]` are configured and no unfinished runtime
/// transition receipt needs recovery, or when the platform has no
/// Linux route primitive.
#[must_use]
pub fn spawn(
    startup: Startup,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Arc<FibStatusRows>>,
    event_tx: broadcast::Sender<FibRuntimeEvent>,
    shutdown: CancellationToken,
) -> Option<FibRuntimeHandle> {
    #[cfg(target_os = "linux")]
    {
        spawn_with_connector(
            startup,
            rib_tx,
            rib_query_tx,
            metrics,
            status_tx,
            event_tx,
            shutdown,
            LinuxUnicastFib::connect,
        )
    }
}

/// [`spawn`] for the table of a VRF: each route names an interface of `device`
/// as its output, so the kernel never resolves its gateway in another table.
#[cfg(target_os = "linux")]
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments of spawn and the device"
)]
pub(crate) fn spawn_in_vrf(
    device: &str,
    startup: Startup,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Arc<FibStatusRows>>,
    event_tx: broadcast::Sender<FibRuntimeEvent>,
    shutdown: CancellationToken,
) -> Option<FibRuntimeHandle> {
    spawn_with_connector(
        startup,
        rib_tx,
        rib_query_tx,
        metrics,
        status_tx,
        event_tx,
        shutdown,
        |metrics| {
            LinuxUnicastFib::connect(metrics).map(|fib| LinuxUnicastFib {
                vrf_device: Some(device.to_string()),
                ..fib
            })
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "actor startup wires runtime channels, shutdown, forwarding authority, and backend connector"
)]
fn spawn_with_connector<F, E>(
    startup: Startup,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Arc<FibStatusRows>>,
    event_tx: broadcast::Sender<FibRuntimeEvent>,
    shutdown: CancellationToken,
    connect: impl FnOnce(BgpMetrics) -> Result<F, E>,
) -> Option<FibRuntimeHandle>
where
    F: UnicastFib + Send + 'static,
    E: std::fmt::Display,
{
    let Startup {
        config,
        mut owned,
        forwarding_state,
        restart_window,
    } = startup;
    let recovery_only = !config.enabled();
    if recovery_only {
        let rows = owned.get_or_insert_with(|| load_recovery(&config, forwarding_state.as_deref()));
        if rows.routes.is_empty() && rows.in_flight.is_empty() {
            return None;
        }
    }
    match connect(metrics.clone()) {
        Ok(fib) => Some(spawn_with_fib_state(
            config,
            rib_tx,
            rib_query_tx,
            fib,
            metrics,
            status_tx,
            event_tx,
            shutdown,
            forwarding_state,
            owned,
            recovery_only,
            restart_window,
        )),
        Err(e) => {
            if owned.is_none() {
                load_recovery(&config, forwarding_state.as_deref());
            }
            metrics.record_fib_kernel_failure("setup");
            error!(error = %e, "general FIB install requested, but netlink setup failed");
            None
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "testable actor startup wiring includes event and status channels"
)]
fn spawn_with_fib<F>(
    config: FibRuntimeConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    fib: F,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Arc<FibStatusRows>>,
    event_tx: broadcast::Sender<FibRuntimeEvent>,
    shutdown: CancellationToken,
    forwarding_state: Option<std::sync::Arc<crate::forwarding_state::ForwardingState>>,
) -> FibRuntimeHandle
where
    F: UnicastFib + Send + 'static,
{
    let owned = load_owned_state(&config);
    spawn_with_fib_state(
        config,
        rib_tx,
        rib_query_tx,
        fib,
        metrics,
        status_tx,
        event_tx,
        shutdown,
        forwarding_state,
        Some(owned),
        false,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "actor startup wires runtime channels, shutdown, forwarding authority, and optional recovery state"
)]
fn spawn_with_fib_state<F>(
    config: FibRuntimeConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    fib: F,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Arc<FibStatusRows>>,
    event_tx: broadcast::Sender<FibRuntimeEvent>,
    shutdown: CancellationToken,
    forwarding_state: Option<std::sync::Arc<crate::forwarding_state::ForwardingState>>,
    owned: Option<FibOwnedState>,
    recovery_only: bool,
    restart_window: Option<RestartWindow>,
) -> FibRuntimeHandle
where
    F: UnicastFib + Send + 'static,
{
    let keep = CancellationToken::new();
    let task_keep = keep.clone();
    let task_shutdown = shutdown.clone();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (next_hops, reads) = mpsc::channel(8);
    let progress = fib.worker_progress().subscribe();
    let drain_remaining = Arc::new(OnceLock::new());
    let task_remaining = Arc::clone(&drain_remaining);
    let task = tokio::spawn(async move {
        let owned = owned.unwrap_or_else(|| load_recovery(&config, forwarding_state.as_deref()));
        run_loop(
            config,
            rib_tx,
            rib_query_tx,
            fib,
            metrics,
            status_tx,
            event_tx,
            cmd_rx,
            reads,
            task_shutdown,
            &task_remaining,
            forwarding_state,
            owned,
            recovery_only,
            restart_window,
            task_keep,
        )
        .await;
    });
    FibRuntimeHandle {
        keep,
        shutdown,
        task,
        cmd_tx,
        next_hops,
        progress,
        drain_remaining,
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "actor loop owns resolved runtime channels + shutdown handles; the \
              command arm + reconcile calls push it just over the line limit"
)]
async fn run_loop<F>(
    mut config: FibRuntimeConfig,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_query_tx: mpsc::Sender<RibUpdate>,
    mut fib: F,
    metrics: BgpMetrics,
    status_tx: watch::Sender<Arc<FibStatusRows>>,
    event_tx: broadcast::Sender<FibRuntimeEvent>,
    mut cmd_rx: mpsc::Receiver<FibRuntimeCommand>,
    mut reads: mpsc::Receiver<rustbgpd_api::rib_service::NextHopQuery>,
    shutdown: CancellationToken,
    drain_remaining: &OnceLock<DrainProgress>,
    forwarding_state: Option<std::sync::Arc<crate::forwarding_state::ForwardingState>>,
    mut owned: FibOwnedState,
    recovery_only: bool,
    mut restart_window: Option<RestartWindow>,
    keep: CancellationToken,
) where
    F: UnicastFib,
{
    enum Notice {
        Candidate(Result<Option<Prefix>, broadcast::error::RecvError>),
        Kernel(Option<KernelRouteEvent>),
    }

    if config.tables.iter().any(FibTableConfig::is_main)
        && let Err(error) = fib.hold_main(true)
    {
        error!(%error, "no BGP route can be installed in the main table");
    }
    let mut unresolved = UnresolvedHolds::default();
    let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    let mut window = RouteEventWindow::new();
    let mut held_retry_keys = BTreeSet::new();

    if recovery_only {
        loop {
            reconcile_once_with_events(
                &config,
                &rib_query_tx,
                &mut fib,
                &metrics,
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &shutdown,
            )
            .await;
            fib.worker_progress().complete_pass();
            if owned.routes.is_empty() && owned.in_flight.is_empty() {
                let saved_tables = std::mem::take(&mut owned.transition_tables);
                let saved_empty = std::mem::replace(&mut owned.transition_empty, false);
                if persist_owned_state(&config, &owned, &metrics).is_ok() {
                    return;
                }
                owned.transition_tables = saved_tables;
                owned.transition_empty = saved_empty;
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    if keep.is_cancelled() {
                        keep_for_next_start(&config, &mut owned, &metrics);
                        return;
                    }
                    let remaining = drain_remaining
                        .get_or_init(|| DrainProgress::new(&owned));
                    drain_owned_with_events(
                        &config,
                        &mut fib,
                        &metrics,
                        &status_tx,
                        &event_tx,
                        &mut owned,
                        remaining,
                    )
                    .await;
                    return;
                }
                _ = interval.tick() => {}
            }
        }
    }

    restart::begin(&mut restart_window, &mut owned, &config, &metrics);
    if owned.recovery.is_none() {
        restart_window = None;
    }
    let mut cmd_open = true;
    let mut accepted = config.accepted.take();

    #[cfg(target_os = "linux")]
    let mut lookup = resolution::Source::default();
    let mut deltas = delta::Queue::default();
    let mut candidate_changes = subscribe_fib_candidate_changes(&rib_tx, &shutdown).await;
    let mut kernel_route_events = fib.take_kernel_route_events();
    let started = tokio::time::Instant::now();
    let complete = reconcile_once_with_events(
        &config,
        &rib_query_tx,
        &mut fib,
        &metrics,
        &status_tx,
        &event_tx,
        &mut owned,
        &mut unresolved,
        HeldRetry::None,
        &shutdown,
    )
    .await;
    deltas.after_pass(
        complete,
        &mut fib,
        &config,
        &owned,
        &unresolved,
        &status_tx.borrow(),
    );
    window.completed(started);
    fib.worker_progress().complete_pass();

    loop {
        #[cfg(target_os = "linux")]
        {
            lookup.sync(&config, &owned, &mut unresolved.resolution);
            metrics.set_fib_next_hop_lookup_failing(lookup.failing());
            if !deltas.pending() {
                unresolved
                    .resolution
                    .wave(|prefix| deltas.enqueue(Some(prefix), &mut window));
            }
        }
        let mut read = None;
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                if keep.is_cancelled() {
                    info!(owned_rows=owned.routes.len(),"prepared restart: retaining general FIB routes");
                    keep_for_next_start(&config, &mut owned, &metrics);
                    return;
                }
                let remaining = drain_remaining.get_or_init(|| DrainProgress::new(&owned));
                if !owned.routes.is_empty() {
                    // If the process stops during cleanup, the next owner must
                    // not grant another replay window to unconfirmed deletes.
                    owned.recovery=Some(FibRecovery::default());
                    if persist_owned_state(&config,&owned,&metrics).is_err() {
                        warn!("failed to save the general FIB drain intent; withdrawing the routes anyway");
                    }
                }
                drain_owned_with_events(
                    &config,
                    &mut fib,
                    &metrics,
                    &status_tx,
                    &event_tx,
                    &mut owned,
                    remaining,
                )
                .await;
                metrics.set_fib_routes_unresolved(0);
                return;
            }
            released = restart::released(&mut restart_window,owned.recovery) => {
                owned.recovery=Some(released);
                // Even a partial release can leave every route unchanged. The
                // next full pass must save the new mask or retry on failure.
                owned.receipt_pending = true;
                if released.waiting == [false;2] {restart_window=None;}
                info!(ipv4=released.waiting[0],ipv6=released.waiting[1],"updated general FIB restart withdrawal hold");
                deltas.reset();
                window.changed();
            }
            snapshot = config.policies.changed(&mut accepted) => {
                match Policies::resolve(&config.tables, Some(&snapshot)) {
                    Ok(policies) if policies != config.policies => {
                        config.policies = policies;
                        deltas.reset();
                        window.changed();
                    }
                    Ok(_) => {}
                    Err(error) => error!(%error, "retaining previous FIB policy after catalog mismatch"),
                }
            }
            // Runtime [[fib_tables]] hot-swap, prioritized right after shutdown
            // (biased) so a SIGHUP / gRPC table change isn't starved behind a
            // sustained route-event stream while a caller awaits the ack.
            maybe_cmd = cmd_rx.recv(), if cmd_open => {
                match maybe_cmd {
                    Some(FibRuntimeCommand::OwnedReplaceTables { tables, reply }) => {
                        let snapshot = accepted.as_ref().map(|rx| Arc::clone(&rx.borrow()));
                        let policies = match Policies::resolve(&tables, snapshot.as_deref()) {
                            Ok(policies) => policies,
                            Err(error) => {
                                let _ = reply.send(OwnedFibReplaceOutcome::RejectedNoEffect(error));
                                continue;
                            }
                        };
                        if tables.iter().any(FibTableConfig::is_main)
                            && let Err(error) = fib.hold_main(true)
                        {
                            let _ = reply.send(OwnedFibReplaceOutcome::RejectedNoEffect(error));
                            continue;
                        }
                        let old_policies = std::mem::replace(&mut config.policies, policies);
                        let pending=deltas.pending();
                        deltas.reset();
                        if let Some(state) = &forwarding_state {
                            state.record_fib_attempt(&tables);
                            state.record_fib_removal(&tables).await;
                        }
                        // Tentatively swap to the new desired set, then make its
                        // table signatures durable BEFORE the reconcile can
                        // install anything into a candidate table. This also
                        // stamps a route-neutral edit (max_routes / families /
                        // allowed_neighbors, or an empty added table) so a later
                        // restart does not see a config mismatch and quarantine
                        // valid owned state. `Applied` therefore never depends on
                        // a write after the kernel changed, and a failed write
                        // leaves the kernel untouched.
                        // Both generations are recorded until the next change: the
                        // caller publishes the config file only after this
                        // reply, so a crash before that boots the previous set.
                        let previous = std::mem::replace(&mut config.tables, tables);
                        let unseen = reset_seen(&owned, [&previous, &config.tables]);
                        let prior_transition =
                            std::mem::replace(&mut owned.transition_tables, previous.clone());
                        let prior_transition_empty = owned.transition_empty;
                        merge_pending_transition_tables(
                            &mut owned.transition_tables,
                            &prior_transition,
                            &config.tables,
                            &owned.routes,
                            &owned.in_flight,
                        );
                        owned.transition_empty = previous.is_empty() && !config.tables.is_empty();
                        let signature_write = persist_owned_state(&config, &owned, &metrics);
                        let resolution = unresolved.resolution.clone();
                        let started = tokio::time::Instant::now();
                        let pass = if signature_write.is_ok() {
                            Some(
                                reconcile_once_inner(
                                    &config,
                                    &rib_query_tx,
                                    &mut fib,
                                    &metrics,
                                    &status_tx,
                                    &event_tx,
                                    &mut owned,
                                    &mut unresolved,
                                    HeldRetry::None,
                                    &shutdown,
                                )
                                .await,
                            )
                        } else {
                            None
                        };
                        let complete = pass == Some(ReconcilePassOutcome::ReachedApply);
                        let reached_apply = complete
                            || pass == Some(ReconcilePassOutcome::AppliedThenDumpFailed);
                        if signature_write.is_ok() {
                            // Table edits don't retry held keys or consume their wake.
                            window.completed(started);
                            fib.worker_progress().complete_pass();
                        }
                        // Orphan guard: if any owned route is now OUTSIDE the new
                        // table set, a withdraw for a removed table failed (its
                        // route stays owned + in the kernel). Keeping the new
                        // signature set — which no longer contains that table —
                        // would make load_owned_state drop the route on the next
                        // restart, stranding the kernel row.
                        // (Per-route *install* failures within the new set are not
                        // orphans — they stay owned + best-effort-retried.)
                        let orphaned =
                            owned.routes.keys().chain(owned.in_flight.keys()).any(|key| {
                                !config.tables.iter().any(|table| {
                                    table.table_id == key.table_id
                                        && table.metric == key.metric
                                        && table_allows_prefix(table, key.prefix)
                                })
                            });
                        let accepted = reached_apply && !orphaned;
                        if let Some(outcome) = pass {
                            record_planning_outcome(&metrics, outcome, accepted, &shutdown);
                        }
                        if accepted {
                            deltas.after_pass(complete, &mut fib, &config, &owned, &unresolved, &status_tx.borrow());
                            let _ = reply.send(OwnedFibReplaceOutcome::Applied);
                        } else {
                            if pending || reached_apply { window.changed(); }
                            for row in unseen.iter().filter_map(|key| owned.routes.get(key)) {
                                row.set_seen(true);
                            }
                            // Revert, and restore the previous signatures on disk
                            // unless the candidate write provably never landed.
                            // After an orphan the reconcile acted on the new set,
                            // so re-persisting also keeps still-owned routes
                            // adoptable on restart and retried by the periodic
                            // reconcile.
                            let candidate = std::mem::replace(&mut config.tables, previous);
                            config.policies = old_policies;
                            // The pass dropped next hops that only the previous
                            // set looks up.
                            unresolved.resolution = resolution;
                            #[cfg(target_os = "linux")]
                            unresolved.resolution.index.recheck_own_rows();
                            if pass.is_some() {
                                restore_rolled_back_table_names(&config, &mut owned, &mut unresolved, &status_tx);
                            }
                            let restored = if matches!(
                                signature_write,
                                Err(AtomicPublishError::NotPublished(_))
                            ) {
                                owned.transition_tables = prior_transition;
                                owned.transition_empty = prior_transition_empty;
                                true
                            } else {
                                // Keep the candidate as the other generation: a
                                // row the reconcile installed into a candidate-only
                                // table is then withdrawn after a restart instead
                                // of stranded.
                                let candidate_empty = candidate.is_empty();
                                owned.transition_tables = candidate;
                                merge_pending_transition_tables(
                                    &mut owned.transition_tables,
                                    &prior_transition,
                                    &config.tables,
                                    &owned.routes,
                                    &owned.in_flight,
                                );
                                owned.transition_empty =
                                    candidate_empty && !config.tables.is_empty();
                                persist_owned_state(&config, &owned, &metrics).is_ok()
                            };
                            let reason = if let Err(error) = &signature_write {
                                format!(
                                    "FIB table change could not persist owned-state \
                                     ({error}); table set unchanged"
                                )
                            } else if reached_apply {
                                "FIB table change left owned routes outside the new \
                                 set (a withdraw failed); reverted to keep them owned"
                                    .to_string()
                            } else {
                                "FIB reconcile did not reach the apply phase (RIB \
                                 query or kernel dump failed); table set unchanged"
                                    .to_string()
                            };
                            let _ = reply.send(if reached_apply || !restored {
                                OwnedFibReplaceOutcome::CompensationAmbiguous(reason)
                            } else {
                                OwnedFibReplaceOutcome::RejectedNoEffect(reason)
                            });
                        }
                    }
                    Some(FibRuntimeCommand::GetTables { reply }) => {
                        let _ = reply.send(config.tables.clone());
                    }
                    None => cmd_open = false,
                }
            }
            periodic = window.next(&mut interval) => {
                // Subscribe before discarding any keys covered by this scan.
                // If planning fails the old keys still require an event pass.
                let mut pending=deltas.pending();
                deltas.reset();
                if let Some(rx) = &mut candidate_changes {
                    let fresh=rx.resubscribe();
                    pending |= !rx.is_empty();
                    *rx=fresh;
                }
                let started = tokio::time::Instant::now();
                let retry = if periodic {
                    HeldRetry::All
                } else {
                    HeldRetry::Keys(std::mem::take(&mut held_retry_keys))
                };
                let complete = reconcile_once_with_events(
                    &config,
                    &rib_query_tx,
                    &mut fib,
                    &metrics,
                    &status_tx,
                    &event_tx,
                    &mut owned,
                    &mut unresolved,
                    retry,
                    &shutdown,
                ).await;
                if !complete && pending {window.changed();}
                deltas.after_pass(complete, &mut fib, &config, &owned, &unresolved, &status_tx.borrow());
                window.completed(started);
                fib.worker_progress().complete_pass();
            }
            () = deltas.due() => {
                if !deltas.apply(&config, &rib_query_tx, &mut fib, &metrics, &status_tx, &event_tx, &mut owned, &mut unresolved, &shutdown, candidate_changes.as_ref()).await {
                    deltas.enqueue(None, &mut window);
                }
                fib.worker_progress().complete_pass();
            }
            snapshot = async {
                #[cfg(target_os = "linux")]
                { lookup.next().await }
                #[cfg(not(target_os = "linux"))]
                { std::future::pending::<()>().await }
            } => {
                #[cfg(target_os = "linux")]
                if let Some(snapshot) = snapshot {
                    unresolved.resolution.update(snapshot);
                }
            }
            notice = async {
                tokio::select! {
                    change = recv_fib_candidate_change(&mut candidate_changes) => Notice::Candidate(change),
                    drift = recv_kernel_route_event(&mut kernel_route_events) => Notice::Kernel(drift),
                }
            } => match notice {
                Notice::Candidate(Ok(change)) => deltas.enqueue(change, &mut window),
                Notice::Candidate(Err(broadcast::error::RecvError::Lagged(_))) => deltas.enqueue(None, &mut window),
                Notice::Candidate(Err(broadcast::error::RecvError::Closed)) => {
                    deltas.enqueue(None, &mut window);
                    candidate_changes = subscribe_fib_candidate_changes(&rib_tx, &shutdown).await;
                }
                Notice::Kernel(None) => kernel_route_events = None,
                Notice::Kernel(Some(event)) => {
                    let matching_holds = matching_unresolved_holds(&event, &unresolved);
                    if !matching_holds.is_empty() || (kernel_route_drift_wakes(&event, &config.tables, &owned) && !deltas.confirmed_echo(&event, &mut fib)) || main_table_wakes(&event, &config.tables, &owned, &unresolved) {
                        held_retry_keys.extend(matching_holds);
                        debug!(
                            table_id = event.table_id,
                            metric = event.metric,
                            "kernel route change may affect owned or unresolved FIB state; \
                             coalesced reconcile follows"
                        );
                        deltas.enqueue(None, &mut window);
                    }
                }
            },
            Some(query) = reads.recv() => read = Some(query),
        }
        // A steady stream of notices wins the biased select. Serve at most
        // one cached page per turn, even when a notice won. The receive arm
        // above still wakes an idle worker.
        if let Some(query) = read.or_else(|| reads.try_recv().ok()) {
            #[cfg(target_os = "linux")]
            unresolved.resolution.index.read(query);
            #[cfg(not(target_os = "linux"))]
            query.answer(std::iter::empty());
        }
    }
}

/// Kernel route-event drift classifier — should this
/// `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` notification wake the
/// reconciler ahead of the 30 s periodic backstop?
///
/// The actor records the installed protocol for rows at the configured
/// `(table_id, metric)` identities, so:
///
/// - **`RTM_DELROUTE`** wakes when the deleted row carries our
///   protocol *and* sits on a configured table key or on the table key
///   of a still-owned route (the latter covers a table just removed
///   from config whose withdraws failed and stay owned). This is the
///   dominant external-interference shape (`ip route del` / `ip route
///   flush table N`); our own withdraws echo the same message and cost
///   one coalesced no-op pass, exactly like the evpn-linux FDB-drift
///   wake's self-echo.
/// - **`RTM_NEWROUTE`** wakes only when a *foreign*-protocol row lands
///   on an exact owned route identity `(table, metric, prefix)` — an
///   `ip route replace` clobbering our row emits exactly this (the
///   kernel sends no `DELROUTE` for the replaced row). Own-protocol
///   `NEWROUTE`s never wake: every install echoes one, and waking
///   there would re-reconcile after every programming pass (the
///   `RTM_NEWNEIGH` precedent from the evpn-linux drift classifier).
///   The cost is that a replace with the same protocol is
///   indistinguishable from our own echo and rides the periodic
///   backstop.
/// - **`RTM_NEWROUTE` of an on-link route** (no gateway) also wakes when
///   the next hop of an owned route, or of a write without an answer yet,
///   lies in its prefix. Linux drops every
///   IPv4 route of an interface that goes down without an `RTM_DELROUTE`,
///   so this is the first sign that such a route is gone and can be
///   installed again. It arrives with the interface's address, also after
///   the interface was deleted and created anew. Link messages alone cannot
///   tell: an IPv4 next hop carries no interface. Our own routes always
///   have a gateway, so an install never wakes this way.
///
/// Anything else — host churn in `main`, other daemons' tables, other
/// protocols — must not wake the actor.
fn kernel_route_drift_wakes(
    event: &KernelRouteEvent,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
) -> bool {
    let key = event.prefix.map(|prefix| FibRouteKey {
        table_id: event.table_id,
        metric: event.metric,
        prefix,
    });
    let recorded = |key: &FibRouteKey| owned.routes.get(key).or_else(|| owned.in_flight.get(key));
    // Linux can have either row of a write without an answer.
    let any_next_hop = |matches: &dyn Fn(&FibNextHop) -> bool| {
        let mut rows = owned.routes.values().chain(owned.in_flight.values());
        rows.any(|row| row.target.next_hops.iter().any(matches))
    };
    match event.kind {
        KernelRouteEventKind::Del => {
            // This actor only installs `RTN_UNICAST` rows
            // (`build_route_message` hardcodes Unicast), so a matching protocol
            // delete of any other type (blackhole / unreachable) in the
            // same owned table is not our drift and must not wake.
            event.route_type == KernelRouteType::Unicast
                && (tables.iter().any(|t| {
                    t.table_id == event.table_id
                        && t.metric == event.metric
                        && t.protocol == event.protocol
                }) || key.is_some_and(|key| {
                    recorded(&key).is_some_and(|row| row.protocol == event.protocol)
                }))
        }
        KernelRouteEventKind::New => {
            key.is_some_and(|key| recorded(&key).is_some_and(|row| row.protocol != event.protocol))
                || event.on_link
                    && event.route_type == KernelRouteType::Unicast
                    && event.prefix.is_some_and(|prefix| {
                        any_next_hop(&|next_hop| match next_hop.scope {
                            None => prefix_contains_addr(prefix, next_hop.addr),
                            // No subnet has to hold a gateway that is bound
                            // to its link.
                            Some(scope) => {
                                event.oif == Some(scope.ifindex)
                                    && !is_ipv6_link_local(next_hop.addr)
                            }
                        })
                    })
        }
        KernelRouteEventKind::LinkUp => event
            .oif
            .is_some_and(|oif| any_next_hop(&|nh| nh.scope.is_some_and(|s| s.ifindex == oif))),
    }
}

/// In the main table a row of another program at any metric decides whether
/// ours may be there. Wake when one comes for a prefix that we installed, when
/// one goes that kept our route out, and when the host's route to a contested
/// address changes.
fn main_table_wakes(
    event: &KernelRouteEvent,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    unresolved: &UnresolvedHolds,
) -> bool {
    let Some(prefix) = event.prefix else {
        return false;
    };
    event.table_id == MAIN_TABLE
        && tables.iter().filter(|table| table.is_main()).any(|table| {
            let key = FibRouteKey {
                table_id: MAIN_TABLE,
                metric: table.metric,
                prefix,
            };
            let (first, last) = prefix_range(prefix);
            let other = event.metric != table.metric;
            other && unresolved.contested.range(first..=last).next().is_some()
                || match event.kind {
                    KernelRouteEventKind::New => other && owned.routes.contains_key(&key),
                    KernelRouteEventKind::Del => unresolved.kept_out.contains_key(&key),
                    KernelRouteEventKind::LinkUp => false,
                }
        })
}

/// Held routes whose next-hop may now be installable because of `event`:
/// - Unscoped next hops match any route notification (`New` or `Del`, any
///   table/protocol/type/metric) whose prefix contains `next_hop.addr`.
/// - Scoped IPv6 link-local next hops match `New` route notifications whose
///   prefix contains `next_hop.addr` and whose `RTA_OIF` matches the hold's
///   scope `ifindex` (for example `fe80::/64 dev X` on link-up), or `LinkUp`
///   notifications whose interface index matches the hold's scope `ifindex`
///   (covering interfaces that emit no `fe80::/64` route on link-up, such as
///   `addrgenmode none`).
fn matching_unresolved_holds(
    event: &KernelRouteEvent,
    unresolved: &UnresolvedHolds,
) -> BTreeSet<FibRouteKey> {
    if event.kind == KernelRouteEventKind::LinkUp {
        let Some(oif) = event.oif else {
            return BTreeSet::new();
        };
        return unresolved
            .routes
            .iter()
            .filter_map(|(key, held)| {
                held.route
                    .target
                    .next_hops
                    .iter()
                    .any(|next_hop| next_hop.scope.is_some_and(|scope| scope.ifindex == oif))
                    .then_some(*key)
            })
            .collect();
    }
    let Some(prefix) = event.prefix else {
        return BTreeSet::new();
    };
    unresolved
        .routes
        .iter()
        .filter_map(|(key, held)| {
            held.route
                .target
                .next_hops
                .iter()
                .any(|next_hop| {
                    if next_hop.scope.is_some() {
                        event.kind == KernelRouteEventKind::New
                            && event.oif.is_some()
                            && event.oif == next_hop.scope.map(|scope| scope.ifindex)
                            && prefix_contains_addr(prefix, next_hop.addr)
                    } else {
                        prefix_contains_addr(prefix, next_hop.addr)
                    }
                })
                .then_some(*key)
        })
        .collect()
}

fn prefix_contains_addr(prefix: Prefix, addr: IpAddr) -> bool {
    match (prefix, addr) {
        (Prefix::V4(prefix), IpAddr::V4(addr)) => {
            let mask = if prefix.len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.len)
            };
            u32::from(prefix.addr) & mask == u32::from(addr) & mask
        }
        (Prefix::V6(prefix), IpAddr::V6(addr)) => {
            let mask = if prefix.len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.len)
            };
            u128::from(prefix.addr) & mask == u128::from(addr) & mask
        }
        (Prefix::V4(_), IpAddr::V6(_)) | (Prefix::V6(_), IpAddr::V4(_)) => false,
    }
}

async fn subscribe_fib_candidate_changes(
    rib_tx: &mpsc::Sender<RibUpdate>,
    shutdown: &CancellationToken,
) -> Option<broadcast::Receiver<Option<Prefix>>> {
    let subscribe = async {
        let (reply, rx) = oneshot::channel();
        if rib_tx
            .send(RibUpdate::SubscribeFibCandidateChanges { reply })
            .await
            .is_err()
        {
            warn!("general FIB task could not subscribe to RIB install-candidate changes");
            return None;
        }
        if let Ok(changes) = rx.await {
            Some(changes)
        } else {
            warn!("general FIB task install-candidate subscription reply dropped");
            None
        }
    };
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        changes = subscribe => changes,
    }
}

async fn recv_fib_candidate_change(
    rx: &mut Option<broadcast::Receiver<Option<Prefix>>>,
) -> Result<Option<Prefix>, broadcast::error::RecvError> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
async fn query_fib_install_candidates(
    rib_tx: &mpsc::Sender<RibUpdate>,
    max_paths: u32,
    relax: bool,
    weighted: bool,
) -> Result<Vec<FibInstallCandidate>, &'static str> {
    let deadline = tokio::time::Instant::now() + RIB_QUERY_TIMEOUT;
    let (reply, rx) = oneshot::channel();
    let query = async {
        rib_tx
            .send(RibUpdate::QueryFibInstallCandidates {
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            })
            .await
            .map_err(|_| "send_failed")?;
        rx.await.map_err(|_| {
            if tokio::time::Instant::now() >= deadline {
                "timeout"
            } else {
                "reply_dropped"
            }
        })
    };

    match tokio::time::timeout_at(deadline, query).await {
        Ok(Ok(candidates)) => Ok(candidates),
        Ok(Err("send_failed")) => {
            warn!("general FIB task could not query install candidates");
            Err("send_failed")
        }
        Ok(Err("reply_dropped")) => {
            warn!("general FIB task install-candidate reply dropped");
            Err("reply_dropped")
        }
        Ok(Err("timeout")) | Err(_) => {
            warn!("general FIB task install-candidate query timed out");
            Err("timeout")
        }
        Ok(Err(_)) => unreachable!("query uses only static classifications above"),
    }
}

fn planning_request_deadline(planning_deadline: tokio::time::Instant) -> tokio::time::Instant {
    planning_deadline.min(tokio::time::Instant::now() + RIB_QUERY_TIMEOUT)
}

async fn query_fib_install_candidate_pages(
    rib_tx: &mpsc::Sender<RibUpdate>,
    max_paths: u32,
    relax: bool,
    weighted: bool,
    planning_deadline: tokio::time::Instant,
    builder: &mut FibIntentBuilder,
    owned: &mut FibOwnedState,
) -> Result<(rustbgpd_rib::RoutePageVersion, bool), &'static str> {
    let mut after = None;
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
                .send(RibUpdate::QueryFibInstallCandidatesPage {
                    after,
                    max_paths,
                    relax,
                    weighted,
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
        if !builder.push_until(&page.candidates, planning_deadline, owned) {
            return Err("timeout");
        }
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => return Ok((first_version.ok_or("query_failed")?, churned)),
        }
    }
}

struct ExactRead {
    version: rustbgpd_rib::RoutePageVersion,
    churned: bool,
    /// The Loc-RIB's size at the last read, `[IPv4, IPv6]`.
    best_routes: [usize; 2],
}

#[expect(
    clippy::too_many_arguments,
    reason = "bounded exact query carries ECMP policy and streaming projection sinks"
)]
async fn query_fib_exact(
    rib_tx: &mpsc::Sender<RibUpdate>,
    prefixes: Vec<Prefix>,
    max_paths: u32,
    relax: bool,
    weighted: bool,
    planning_deadline: tokio::time::Instant,
    builder: &mut FibIntentBuilder,
    present: &mut BTreeSet<Prefix>,
    owned: &mut FibOwnedState,
) -> Result<ExactRead, &'static str> {
    let mut first_version = None;
    let mut best_routes = [0; 2];
    let mut churned = false;
    let chunk_size =
        (8_192usize / usize::try_from(max_paths.clamp(1, 256)).unwrap_or(256)).min(1_000);
    for chunk in prefixes.chunks(chunk_size) {
        let deadline = planning_request_deadline(planning_deadline);
        let (reply, rx) = oneshot::channel();
        let query = async {
            rib_tx
                .send(RibUpdate::QueryFibInstallCandidatesExact {
                    prefixes: chunk.to_vec(),
                    max_paths,
                    relax,
                    weighted,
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
        if let Some(first) = first_version {
            churned |= first != exact.observed_version;
        } else {
            first_version = Some(exact.observed_version);
        }
        best_routes = exact.best_routes;
        let candidates: Vec<_> = exact
            .candidates
            .into_iter()
            .flatten()
            .inspect(|candidate| {
                present.insert(candidate.best.prefix);
            })
            .collect();
        if !builder.push_until(&candidates, planning_deadline, owned) {
            return Err("timeout");
        }
    }
    Ok(ExactRead {
        version: first_version.ok_or("query_failed")?,
        churned,
        best_routes,
    })
}

/// Widest ECMP fan-out any configured table wants. The RIB returns candidates
/// capped at this width; projection re-caps per table. Unset / 1 ⇒ today's
/// single-next-hop behavior: at width 1 the RIB handler short-circuits the
/// equal-cost sibling scan, so a default config never pays for sibling gathering.
fn max_install_paths(config: &FibRuntimeConfig) -> u32 {
    config
        .tables
        .iter()
        .map(|table| {
            // Widest across the overall and per-class caps, so the RIB gathers
            // enough siblings for projection's per-class re-cap to reach any of
            // them.
            table
                .maximum_paths
                .into_iter()
                .chain(table.maximum_paths_ebgp)
                .chain(table.maximum_paths_ibgp)
                .max()
                .unwrap_or(1)
                .max(1)
        })
        .max()
        .unwrap_or(1)
}

async fn query_peer_groups_versioned(
    rib_tx: &mpsc::Sender<RibUpdate>,
    planning_deadline: tokio::time::Instant,
) -> Result<
    (
        BTreeMap<rustbgpd_rib::PeerId, String>,
        rustbgpd_rib::RoutePageVersion,
    ),
    &'static str,
> {
    let deadline = planning_request_deadline(planning_deadline);
    let (reply, rx) = oneshot::channel();
    let query = async {
        rib_tx
            .send(RibUpdate::QueryPeerGroupsVersioned { deadline, reply })
            .await
            .map_err(|_| "send_failed")?;
        rx.await
            .map_err(|_| "reply_dropped")?
            .map_err(|_| "query_failed")
    };
    let groups = tokio::time::timeout_at(deadline, query)
        .await
        .map_err(|_| "timeout")??;
    Ok((groups.groups.into_iter().collect(), groups.observed_version))
}

async fn query_versions(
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

/// Distinguishes a complete planning phase from a pre-kernel planning failure
/// so the outcome boundary can account for the consecutive-planning-failure
/// alarm. A kernel dump or apply failure after a complete plan is a separate
/// failure and cannot sustain that alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconcilePassOutcome {
    /// Reached apply, or had no tables and no owned routes to reconcile.
    ReachedApply,
    /// Planning completed, but the kernel snapshot was unavailable.
    DumpFailed,
    /// Changes were made, but the later read for missing withdrawals failed.
    AppliedThenDumpFailed,
    /// Planning failed before a plan existed.
    PlanningFailed,
    /// Cancelled before planning completed.
    Cancelled,
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single reconcile pass needs snapshots, metrics, status, events, and cancellation"
)]
async fn reconcile_once_inner<F>(
    config: &FibRuntimeConfig,
    rib_query_tx: &mpsc::Sender<RibUpdate>,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    owned: &mut FibOwnedState,
    unresolved: &mut UnresolvedHolds,
    retry_held: HeldRetry,
    shutdown: &CancellationToken,
) -> ReconcilePassOutcome
where
    F: UnicastFib,
{
    let started = tokio::time::Instant::now();
    fib.worker_progress().checkpoint();
    // Marks are scratch for one pass; clear any left by an earlier completed
    // or failed pass before the table block (or its no-table early return).
    for route in owned.routes.values().chain(owned.in_flight.values()) {
        route.clear_wanted();
    }
    // Nothing to reconcile: no configured tables and no owned routes — the
    // steady state after a N→0 delete. Skip the RIB query + kernel dump so a
    // deleted-to-empty FIB actor stays genuinely idle on timer ticks and
    // route events. (If routes are still owned, e.g. a withdraw is pending, we
    // must still reconcile to flush them.)
    let uses_main = config.tables.iter().any(FibTableConfig::is_main);
    // Without the hold, each write to the main table reports the error.
    let _ = fib.hold_main(uses_main || owned.has_main_rows());
    if config.tables.is_empty() && owned.routes.is_empty() && owned.in_flight.is_empty() {
        unresolved.routes.clear();
        unresolved.resolution = resolution::Resolution::default();
        unresolved.kept_out.clear();
        unresolved.contested.clear();
        metrics.set_fib_routes_unresolved(0);
        status_tx.send_replace(Arc::default());
        return ReconcilePassOutcome::ReachedApply;
    }

    let mut intent = FibIntent::default();
    let mut exact_restored_keys = BTreeSet::new();
    let mut route_churn = false;
    let mut peer_group_churn = false;
    let mut neighbors_read = rustbgpd_rib::RoutePageVersion::default();
    if !config.tables.is_empty() {
        let planning_deadline = tokio::time::Instant::now() + PLANNING_TIMEOUT;
        let (peer_groups, first_peer_group_version) = if config
            .tables
            .iter()
            .any(|table| config.follows_neighbors(table))
        {
            match tokio::select! {
                biased;
                () = shutdown.cancelled() => return ReconcilePassOutcome::Cancelled,
                result = query_peer_groups_versioned(rib_query_tx, planning_deadline) => result,
            } {
                Ok(groups) => groups,
                Err(reason) => {
                    metrics.record_dataplane_reconcile_planning_failure("general_fib", reason);
                    warn!(
                        actor = "general_fib",
                        reason,
                        stage = "peer_groups",
                        "dataplane reconcile planning failed"
                    );
                    return ReconcilePassOutcome::PlanningFailed;
                }
            }
        } else {
            (BTreeMap::new(), rustbgpd_rib::RoutePageVersion::default())
        };
        let mut builder = FibIntentBuilder::new(&config.tables, &peer_groups)
            .with_policies(&config.policies.chains);
        let (first_route_version, page_churn) = tokio::select! {
            biased;
            () = shutdown.cancelled() => return ReconcilePassOutcome::Cancelled,
            result = query_fib_install_candidate_pages(
                rib_query_tx, max_install_paths(config), config.multipath_relax,
                config.link_bandwidth_weighted, planning_deadline, &mut builder, owned,
            ) => match result {
                Ok(result) => result,
                Err(reason) => {
                    metrics.record_dataplane_reconcile_planning_failure("general_fib", reason);
                    warn!(actor = "general_fib", reason, stage = "route_pages", "dataplane reconcile planning failed");
                    return ReconcilePassOutcome::PlanningFailed;
                }
            },
        };
        route_churn = page_churn;
        intent = builder.finish();
        if uses_main {
            // A dynamic neighbor always has a group and is not configured by
            // address.
            intent.protected = peer_groups.keys().map(|peer| peer.addr()).collect();
        }
        let absent_prefixes: Vec<Prefix> = owned
            .routes
            .iter()
            .filter(|(key, route)| {
                !route.wanted()
                    && !intent.routes.contains_key(key)
                    && !intent.retained_keys.contains(key)
            })
            .map(|(key, _)| key.prefix)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut exact_present = BTreeSet::new();
        if !absent_prefixes.is_empty() {
            let mut exact_builder = FibIntentBuilder::new_exact(&config.tables, &peer_groups)
                .with_policies(&config.policies.chains);
            let result = tokio::select! {
                biased;
                () = shutdown.cancelled() => return ReconcilePassOutcome::Cancelled,
                result = query_fib_exact(
                    rib_query_tx,
                    absent_prefixes,
                    max_install_paths(config),
                    config.multipath_relax,
                    config.link_bandwidth_weighted,
                    planning_deadline,
                    &mut exact_builder,
                    &mut exact_present,
                    owned,
                ) => result,
            };
            let exact = match result {
                Ok(result) => result,
                Err(reason) => {
                    metrics.record_dataplane_reconcile_planning_failure("general_fib", reason);
                    warn!(
                        actor = "general_fib",
                        reason,
                        stage = "exact_routes",
                        "dataplane reconcile planning failed"
                    );
                    return ReconcilePassOutcome::PlanningFailed;
                }
            };
            route_churn |= exact.churned || exact.version != first_route_version;
            exact_restored_keys.extend(intent.merge_exact(
                exact_builder.finish(),
                &exact_present,
                owned,
            ));
            intent.freeze_over_limit(&config.tables, owned);
        }
        let seal = match tokio::select! {
            biased;
            () = shutdown.cancelled() => return ReconcilePassOutcome::Cancelled,
            result = query_versions(rib_query_tx, planning_deadline) => result,
        } {
            Ok(seal) => seal,
            Err(reason) => {
                metrics.record_dataplane_reconcile_planning_failure("general_fib", reason);
                warn!(
                    actor = "general_fib",
                    reason,
                    stage = "version_seal",
                    "dataplane reconcile planning failed"
                );
                return ReconcilePassOutcome::PlanningFailed;
            }
        };
        route_churn |= seal.routes != first_route_version;
        neighbors_read = first_peer_group_version;
        peer_group_churn = config
            .tables
            .iter()
            .any(|table| config.follows_neighbors(table))
            && seal.peer_groups != first_peer_group_version;
        if peer_group_churn {
            let group_tables: BTreeMap<FibTableKey, &FibTableConfig> = config
                .tables
                .iter()
                .filter(|table| config.uses_peer_groups(table))
                .map(|table| {
                    (
                        FibTableKey {
                            table_id: table.table_id,
                            metric: table.metric,
                        },
                        table,
                    )
                })
                .collect();
            // Keep the rows as they are: with a recursive lookup they name kernel
            // gateways, which must not be looked up as BGP next hops.
            for (key, route) in &owned.routes {
                if let Some(table) = group_tables.get(&key.table_key())
                    && table_allows_prefix(table, key.prefix)
                    && exact_present.contains(&key.prefix)
                    && !route.wanted()
                    && !intent.routes.contains_key(key)
                    && !intent.retained_keys.contains(key)
                {
                    intent.retained_keys.insert(*key);
                }
            }
        }
        if tokio::time::Instant::now() >= planning_deadline {
            metrics.record_dataplane_reconcile_planning_failure("general_fib", "timeout");
            warn!(
                actor = "general_fib",
                reason = "timeout",
                stage = "post_seal",
                "dataplane reconcile planning failed"
            );
            return ReconcilePassOutcome::PlanningFailed;
        }
    }
    #[cfg(target_os = "linux")]
    unresolved
        .resolution
        .project(config, &mut intent, owned, None);
    // Exact answers can restore best paths missed during the page walk.
    // Do not turn an omitted page entry into a withdrawal hold.
    restart::retain_missing(owned, config, &intent);
    if uses_main {
        // With a recursive lookup the routes name gateways from here on.
        #[cfg(target_os = "linux")]
        (intent.protected).extend(unresolved.resolution.next_hops());
        protect_addresses(config, &mut intent, owned);
        unresolved.contested = contested_addresses(config, &intent, owned);
    }
    let dump_tables = tables_to_dump(config, owned);
    fib.worker_progress().checkpoint();
    let (kernel, missing) = tokio::select! {
        biased;
        () = shutdown.cancelled() => {
            // Cancelling the multipart dump leaves the request socket busy
            // until it is retired; the drain needs a clean socket for its
            // own dump.
            fib.reset_after_timeout();
            return ReconcilePassOutcome::Cancelled;
        }
        result = dump_until_settled(fib, &dump_tables, owned, &intent) => match result {
            Ok(snapshot) => snapshot,
            Err(e) => {
                metrics.record_fib_kernel_failure("dump");
                warn!(error = %e, "failed to dump configured FIB tables");
                let previous = status_tx.borrow().clone();
                let statuses =
                    FibStatusRows::reconcile(&previous, failed_dump_statuses(&intent, owned, &e));
                status_tx.send_replace(Arc::new(statuses));
                return ReconcilePassOutcome::DumpFailed;
            }
        }
    };

    if uses_main && !peer_group_churn {
        // A neighbor that registered during the kernel read is not protected
        // in this pass: add nothing. The next pass takes out what came before
        // the neighbor.
        let deadline = tokio::time::Instant::now() + PLANNING_TIMEOUT;
        let now = tokio::select! {
            biased;
            () = shutdown.cancelled() => return ReconcilePassOutcome::Cancelled,
            result = query_versions(rib_query_tx, deadline) => result,
        };
        peer_group_churn = now.map_or(true, |now| now.peer_groups != neighbors_read);
    }

    let in_flight_resolved = resolve_in_flight(owned, &kernel);
    fib.worker_progress().checkpoint();
    let tables_by_key = indexed_tables(config);
    // Frozen routes retain their forwarding and provenance, not the old configuration label.
    let renamed = !intent.frozen_tables.is_empty()
        && FibRoute::rename_tables(
            owned
                .routes
                .values_mut()
                .filter(|route| intent.frozen_tables.contains_key(&route.key.table_key())),
            &tables_by_key,
        );
    let mut plan = compute_fib_diff(&intent, owned, &kernel);
    warn_drifted(&plan.drops, &kernel);
    warn_kept_out(&plan.drops, &mut unresolved.kept_out);
    drop(kernel);
    if !missing.is_empty() {
        // These withdrawals have no positive evidence yet. They still
        // occupy their slots while unrelated operations run.
        plan.ops.retain(
            |op| !matches!(op, PendingOp::Forget(key) if missing.binary_search(key).is_ok()),
        );
    }
    let capped_tables: BTreeSet<FibTableKey> = config
        .tables
        .iter()
        .filter(|table| table.max_routes.is_some())
        .map(|table| FibTableKey {
            table_id: table.table_id,
            metric: table.metric,
        })
        .collect();
    let group_tables: BTreeSet<FibTableKey> = config
        .tables
        .iter()
        .filter(|table| config.follows_neighbors(table))
        .map(|table| FibTableKey {
            table_id: table.table_id,
            metric: table.metric,
        })
        .collect();
    let mut deferred_holds = BTreeMap::new();
    let mut deferred_repairs = Vec::new();
    if route_churn || peer_group_churn {
        plan.ops.retain(|pending| {
            let op = &pending.expand(&intent, owned);
            let keep = keep_churn_op(
                op,
                route_churn,
                peer_group_churn,
                &capped_tables,
                &group_tables,
                &owned.routes,
                &exact_restored_keys,
            );
            if !keep && let Some(kind) = unresolved_op_kind(op) {
                let route = op_route(op);
                deferred_holds.insert(route.key, (route.clone(), kind));
                if kind == UnresolvedOpKind::Add && owned.routes.contains_key(&route.key) {
                    deferred_repairs.push(route.clone());
                }
            }
            keep
        });
    }
    for drop in &plan.drops {
        if drop.filter_kind().is_none() {
            metrics.record_fib_route_rejected(drop_reason(drop));
        }
    }
    for (&(_, kind), &count) in &intent.filter_drop_totals {
        metrics.record_fib_routes_rejected(kind.reason_label(), count);
    }
    let prior_keys = owned.routes.len();
    let planned = plan.ops.len();
    let mut outcome = apply_plan(
        config,
        fib,
        metrics,
        owned,
        unresolved,
        &mut plan,
        &intent,
        &deferred_holds,
        &retry_held,
        event_tx,
        shutdown,
        if missing.is_empty() {
            Batch::Full
        } else {
            Batch::PendingWithdrawals
        },
    )
    .await;
    plan.drops.append(&mut outcome.limit_drops);
    let mut retry_failure = None;
    if !missing.is_empty() && !shutdown.is_cancelled() && !outcome.interrupted {
        let mut later = FibKernelSnapshot::default();
        let result = tokio::select! {
            biased;
            () = shutdown.cancelled() => { fib.reset_after_timeout(); Err("cancelled".to_string()) },
            result = retry_missing(fib, &dump_tables, owned, &mut later, &missing) => result,
        };
        match result {
            Ok(()) => {
                let mut withdrawals = FibPlan::default();
                for key in missing {
                    crate::fib::plan_withdrawal(&mut withdrawals, &later, &owned.routes[&key]);
                }
                warn_drifted(&withdrawals.drops, &later);
                drop(later);
                for drop in &withdrawals.drops {
                    metrics.record_fib_route_rejected(drop_reason(drop));
                }
                // No new targets in this phase. Keep the first phase's holds.
                let mut tail = apply_plan(
                    config,
                    fib,
                    metrics,
                    owned,
                    unresolved,
                    &mut withdrawals,
                    &intent,
                    &deferred_holds,
                    &retry_held,
                    event_tx,
                    shutdown,
                    Batch::Withdrawals,
                )
                .await;
                outcome.owned_changed |= tail.owned_changed;
                outcome.changes.append(tail.changes);
                outcome.failures.append(&mut tail.failures);
                outcome.failed_keys.append(&mut tail.failed_keys);
                plan.drops.append(&mut withdrawals.drops);
            }
            Err(error) => {
                metrics.record_fib_kernel_failure("dump");
                warn!(%error, "could not verify missing FIB withdrawals; retaining ownership");
                retry_failure = Some(error);
            }
        }
    }
    outcome
        .changes
        .log(started, matches!(retry_held, HeldRetry::Keys(_)));
    // A new key is recorded verbatim before Add. Only if every op was
    // acknowledged AND grew the map is that publication already final.
    // A repair Add can instead carry an alternate, and an unconfirmed
    // request can grow the map without an acknowledgement.
    let already_durable = outcome.write_ahead_persisted
        && outcome.confirmed_adds == planned
        && owned.routes.len() == prior_keys + planned;
    // A row that could not be withdrawn carries its own mark from here on.
    let released =
        owned.recovery.is_some_and(|r| r.waiting == [false; 2]) && !shutdown.is_cancelled();
    if released {
        owned.end_recovery();
    }
    if owned.receipt_pending
        || in_flight_resolved
        || released
        || renamed
        || (!already_durable && (outcome.owned_changed || outcome.write_ahead_persisted))
    {
        // This cleanup drops unattempted targets from the batch receipt. If
        // the process stops before it runs, or publication fails and the
        // batch receipt survives, restart may claim a matching BGP row that
        // another writer installed for an unattempted target.
        owned.receipt_pending = persist_owned_state(config, owned, metrics).is_err();
    }
    if let Some(reason) = retry_failure {
        let previous = status_tx.borrow().clone();
        let statuses =
            FibStatusRows::reconcile(&previous, failed_dump_statuses(&intent, owned, &reason));
        status_tx.send_replace(Arc::new(statuses));
        return if outcome.owned_changed {
            ReconcilePassOutcome::AppliedThenDumpFailed
        } else {
            ReconcilePassOutcome::DumpFailed
        };
    }
    // The read showed no row for these owned routes, and routes that change
    // too fast put the repair off to a later pass.
    for route in deferred_repairs {
        if !unresolved.routes.contains_key(&route.key) {
            outcome.failed_keys.insert(route.key);
            outcome.failures.push(status_for_route(
                &route,
                FibRuntimeState::Rejected,
                "route_churn_deferred".to_string(),
            ));
        }
    }
    // A successful dump is still mandatory. Reuse only an exact installed
    // publication: the previous pass may have reported failures or drift.
    if planned == 0
        && plan.drops.is_empty()
        && outcome.failures.is_empty()
        && unresolved.routes.is_empty()
        && unresolved.resolution.blocked.is_empty()
        && intent.routes.is_empty()
        && owned
            .routes
            .iter()
            .all(|(key, route)| route.wanted() || intent.retained_keys.contains(key))
        && intent
            .retained_keys
            .iter()
            .all(|key| owned.routes.contains_key(key))
    {
        let previous = status_tx.borrow().clone();
        if previous.len() == owned.routes.len()
            && previous
                .iter()
                .zip(owned.routes.values())
                .all(|(status, route)| {
                    status.prefix == route.key.prefix && matches_installed(status, route, owned)
                })
        {
            return ReconcilePassOutcome::ReachedApply;
        }
    }
    // A failed withdrawal has its own row.
    plan.drops.retain(|drop| {
        !matches!(drop, FibDrop::KeptOut { route, .. } if outcome.failed_keys.contains(&route.key))
    });
    let failures = outcome.failures;
    let previous = status_tx.borrow().clone();
    let statuses = FibStatusRows::reconcile(
        &previous,
        build_statuses(
            &tables_by_key,
            &intent,
            owned,
            unresolved,
            &plan,
            &outcome.failed_keys,
            &previous,
        )
        .chain(failures),
    );
    if statuses != *previous {
        status_tx.send_replace(Arc::new(statuses));
    }
    ReconcilePassOutcome::ReachedApply
}

/// Add the addresses this daemon must keep reaching to those of the connected
/// neighbors: configured neighbors, the neighbors that installed routes came
/// from, and the next hops.
fn protect_addresses(config: &FibRuntimeConfig, intent: &mut FibIntent, owned: &FibOwnedState) {
    let addresses = &mut intent.protected;
    addresses.extend(&config.policies.neighbors);
    let mut last = None;
    for route in intent.routes.values().chain(owned.routes.values()) {
        // Neighboring prefixes mostly share the peer and the next hops.
        let source = (route.peer, &route.target.next_hops);
        if last == Some(source) {
            continue;
        }
        last = Some(source);
        addresses.insert(route.peer);
        addresses.extend(route.target.next_hops.iter().map(|hop| hop.addr));
    }
    addresses.retain(|addr| !addr.is_unspecified() && !is_ipv6_link_local(*addr));
}

/// The protected addresses that a route of ours in the main table would carry,
/// whether it is there or kept out. A change of the host's own route to one of
/// them decides about ours.
fn contested_addresses(
    config: &FibRuntimeConfig,
    intent: &FibIntent,
    owned: &FibOwnedState,
) -> BTreeSet<IpAddr> {
    let metrics = || (config.tables.iter()).filter_map(|t| t.is_main().then_some(t.metric));
    let carried = |addr: IpAddr| {
        (1..=if addr.is_ipv4() { 32 } else { 128 }).any(|len| {
            metrics().any(|metric| {
                let key = FibRouteKey {
                    table_id: MAIN_TABLE,
                    metric,
                    prefix: prefix_of(addr, len),
                };
                intent.routes.contains_key(&key) || owned.routes.contains_key(&key)
            })
        })
    };
    (intent.protected.iter().copied())
        .filter(|addr| carried(*addr))
        .collect()
}

fn indexed_tables(config: &FibRuntimeConfig) -> BTreeMap<FibTableKey, &FibTableConfig> {
    config
        .tables
        .iter()
        .map(|table| {
            (
                FibTableKey {
                    table_id: table.table_id,
                    metric: table.metric,
                },
                table,
            )
        })
        .collect()
}

// Reconcile may have published candidate labels before another table's
// withdrawal failed. Keep candidate-only rows identifiable for cleanup.
fn restore_rolled_back_table_names(
    config: &FibRuntimeConfig,
    owned: &mut FibOwnedState,
    unresolved: &mut UnresolvedHolds,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
) {
    let names = indexed_tables(config);
    FibRoute::rename_tables(
        owned
            .routes
            .values_mut()
            .chain(owned.in_flight.values_mut())
            .chain(unresolved.routes.values_mut().map(|held| &mut held.route)),
        &names,
    );
    let shared_names: BTreeMap<FibTableKey, FibStatusText> = names
        .iter()
        .map(|(key, table)| (*key, FibStatusText::new(&table.name)))
        .collect();
    let restored_name = |status: &FibRuntimeStatus| {
        let table = FibTableKey {
            table_id: status.table_id,
            metric: status.metric,
        };
        shared_names
            .get(&table)
            .filter(|name| name.as_str() != status.table_name.as_str())
    };
    let current = status_tx.borrow().clone();
    if !current.iter().any(|row| restored_name(row).is_some()) {
        return;
    }
    let mut renamed = BTreeMap::new();
    let restored = FibStatusRows::reconcile(
        &current,
        current.iter().map(|row| match restored_name(row) {
            Some(name) => {
                let replacement = renamed
                    .entry(Arc::as_ptr(row.shared_value()))
                    .or_insert_with(|| {
                        let mut value = row.shared_value().as_ref().clone();
                        value.table_name = name.clone();
                        Arc::new(value)
                    });
                FibRuntimeStatus::with_shared_value(row.prefix, Arc::clone(replacement))
            }
            None => row.clone(),
        }),
    );
    status_tx.send_replace(Arc::new(restored));
}

/// Runs one active reconcile pass, accounts for its planning outcome, and
/// reports whether it reached the apply phase (a plan computed against a
/// successful RIB query and kernel dump, or a genuinely idle empty
/// configuration). A tentative `OwnedReplaceTables` candidate calls
/// `reconcile_once_inner` directly so a rejected edit cannot clear the alarm.
#[expect(
    clippy::too_many_arguments,
    reason = "single reconcile pass needs snapshots, metrics, status, events, and cancellation"
)]
async fn reconcile_once_with_events<F>(
    config: &FibRuntimeConfig,
    rib_query_tx: &mpsc::Sender<RibUpdate>,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    owned: &mut FibOwnedState,
    unresolved: &mut UnresolvedHolds,
    retry_held: HeldRetry,
    shutdown: &CancellationToken,
) -> bool
where
    F: UnicastFib,
{
    let outcome = reconcile_once_inner(
        config,
        rib_query_tx,
        fib,
        metrics,
        status_tx,
        event_tx,
        owned,
        unresolved,
        retry_held,
        shutdown,
    )
    .await;
    record_planning_outcome(metrics, outcome, true, shutdown);
    outcome == ReconcilePassOutcome::ReachedApply
}

fn keep_churn_op(
    op: &FibOp,
    route_churn: bool,
    peer_group_churn: bool,
    capped_tables: &BTreeSet<FibTableKey>,
    group_tables: &BTreeSet<FibTableKey>,
    owned: &BTreeMap<FibRouteKey, FibRoute>,
    exact_restored_keys: &BTreeSet<FibRouteKey>,
) -> bool {
    let (key, exact_repair) = match op {
        FibOp::Add(route) => (
            route.key,
            owned.contains_key(&route.key) && exact_restored_keys.contains(&route.key),
        ),
        FibOp::Replace { desired, .. } => (desired.key, exact_restored_keys.contains(&desired.key)),
        FibOp::Adopt(_) | FibOp::Remove(_) | FibOp::Forget(_) => return true,
    };
    let group_frozen = peer_group_churn && group_tables.contains(&key.table_key());
    let route_frozen = route_churn && capped_tables.contains(&key.table_key());
    !group_frozen && (!route_frozen || exact_repair)
}

/// Applies one pass outcome to the consecutive-planning-failure alarm.
/// Pre-kernel planning failures always count. A completed pass clears the
/// streak only when it was active — an ordinary pass or an accepted table
/// edit; a rejected tentative edit and a cancelled pass are neutral.
fn record_planning_outcome(
    metrics: &BgpMetrics,
    outcome: ReconcilePassOutcome,
    active: bool,
    shutdown: &CancellationToken,
) {
    match outcome {
        ReconcilePassOutcome::PlanningFailed => metrics.record_fib_planning_failure(),
        ReconcilePassOutcome::ReachedApply
        | ReconcilePassOutcome::DumpFailed
        | ReconcilePassOutcome::AppliedThenDumpFailed => {
            if active && !shutdown.is_cancelled() {
                metrics.reset_fib_planning_failures();
            }
        }
        ReconcilePassOutcome::Cancelled => {}
    }
}

#[cfg(test)]
async fn reconcile_once<F>(
    config: &FibRuntimeConfig,
    rib_query_tx: &mpsc::Sender<RibUpdate>,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
    owned: &mut FibOwnedState,
    shutdown: &CancellationToken,
) where
    F: UnicastFib,
{
    let (event_tx, _) = broadcast::channel(16);
    let mut unresolved = UnresolvedHolds::default();
    reconcile_once_with_events(
        config,
        rib_query_tx,
        fib,
        metrics,
        status_tx,
        &event_tx,
        owned,
        &mut unresolved,
        HeldRetry::All,
        shutdown,
    )
    .await;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct UnresolvedHolds {
    resolution: resolution::Resolution,
    routes: BTreeMap<FibRouteKey, UnresolvedHold>,
    /// Wanted routes that the last pass kept out, to report only changes.
    kept_out: BTreeMap<FibRouteKey, KeptOut>,
    /// See [`contested_addresses`].
    contested: BTreeSet<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnresolvedHold {
    route: FibRoute,
    op_kind: UnresolvedOpKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnresolvedOpKind {
    Add,
    Replace,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum HeldRetry {
    #[default]
    None,
    All,
    Keys(BTreeSet<FibRouteKey>),
}

impl HeldRetry {
    fn includes(&self, key: FibRouteKey) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Keys(keys) => keys.contains(&key),
        }
    }
}

/// Ownership ends with this pass, so each change is reported once.
fn warn_drifted(drops: &[FibDrop], kernel: &FibKernelSnapshot) {
    let hops = |target: &FibRouteTarget| {
        let hops: Vec<_> = target
            .next_hops
            .iter()
            .map(|hop| hop.addr.to_string())
            .collect();
        hops.join(", ")
    };
    let mut drifted = drops.iter().filter_map(|drop| match drop {
        FibDrop::OwnedRouteDrifted { route } => Some(route),
        _ => None,
    });
    let Some(route) = drifted.next() else {
        return;
    };
    let now = kernel.routes.get(&route.key);
    warn!(
        table = %route.table_name,
        table_id = route.key.table_id,
        metric = route.key.metric,
        prefix = %route.key.prefix,
        our_next_hop = %hops(&route.target),
        our_protocol = route.protocol,
        kernel_next_hop = %now.map(|row| hops(&row.target)).unwrap_or_default(),
        kernel_protocol = now.map(|row| row.protocol),
        routes = 1 + drifted.count(),
        "another program changed a BGP route in Linux or joined it; leaving the route alone. \
         To get ours back, delete the changed route. This metric is reserved for rustbgpd: let \
         the other program use another one"
    );
}

/// Report the routes that this pass keeps out and the previous one did not, or
/// for another reason: one line for each kind. A changed row of ours has its
/// own line in the pass that finds it, so the next pass says nothing.
fn warn_kept_out(drops: &[FibDrop], known: &mut BTreeMap<FibRouteKey, KeptOut>) {
    let now: BTreeMap<_, _> = drops
        .iter()
        .filter_map(|drop| match drop {
            FibDrop::KeptOut { route, why } => Some((route.key, why.clone())),
            FibDrop::OwnedRouteDrifted { route } => Some((route.key, at_our_metric(route.key))),
            _ => None,
        })
        .collect();
    let drifted = |key: &FibRouteKey, why: &KeptOut| {
        known.get(key) == Some(&at_our_metric(*key))
            && matches!(why, KeptOut::Foreign(row) if row.metric == key.metric)
    };
    let mut foreign = Vec::new();
    let mut covers = Vec::new();
    let mut missing = Vec::new();
    for (key, why) in &now {
        if known.get(key) == Some(why) || *why == at_our_metric(*key) || drifted(key, why) {
            continue;
        }
        match why {
            KeptOut::Foreign(row) => foreign.push((key, row)),
            KeptOut::CoversOwn(addr) => covers.push((key, addr)),
            KeptOut::SourceMissing(addr) => missing.push((key, addr)),
        }
    }
    if let Some((key, addr)) = missing.first() {
        warn!(
            table_id = key.table_id,
            metric = key.metric,
            prefix = %key.prefix,
            address = %addr,
            routes = missing.len(),
            "the preferred source address is not on this host, or not in the VRF of this table; the \
             table gets no route of this address family until it is"
        );
    }
    if let Some((key, row)) = foreign.first() {
        warn!(
            table_id = key.table_id,
            metric = key.metric,
            prefix = %key.prefix,
            other = %describe_foreign_row(row, &mut BTreeMap::new()),
            routes = foreign.len(),
            "another program has a route for this prefix; the BGP route stays out of the table"
        );
    }
    if let Some((key, addr)) = covers.first() {
        warn!(
            table_id = key.table_id,
            metric = key.metric,
            prefix = %key.prefix,
            address = %addr,
            routes = covers.len(),
            "this BGP route would take over the path to a neighbor or next hop; it stays out of \
             the main table"
        );
    }
    *known = now;
}

/// Stands for the row that replaced or joined ours, until the next pass reads
/// it as a row of another program.
fn at_our_metric(key: FibRouteKey) -> KeptOut {
    KeptOut::Foreign(ForeignRow {
        next_hop: None,
        metric: key.metric,
        protocol: 0,
        ifindex: None,
        kind: "",
    })
}

/// What to change when another program writes at the metric of a table.
fn reserved_metric(metric: u32) -> String {
    format!("metric {metric} is reserved for rustbgpd, use another one for that route")
}

/// The row as `ip route` shows it after the prefix. `devices` keeps the names
/// that one pass already looked up.
fn describe_foreign_row(row: &ForeignRow, devices: &mut BTreeMap<u32, String>) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    if !row.kind.is_empty() {
        let _ = write!(text, "{} ", row.kind);
    }
    if let Some(next_hop) = row.next_hop {
        let _ = write!(text, "via {next_hop} ");
    }
    if let Some(index) = row.ifindex {
        let device = devices
            .entry(index)
            .or_insert_with(|| device_name(index).unwrap_or_else(|| format!("if{index}")));
        let _ = write!(text, "dev {device} ");
    }
    let protocol = match row.protocol {
        2 => "kernel",
        3 => "boot",
        4 => "static",
        9 => "ra",
        11 => "zebra",
        12 => "bird",
        16 => "dhcp",
        186 => "bgp",
        187 => "isis",
        188 => "ospf",
        _ => "",
    };
    let _ = write!(text, "metric {} proto ", row.metric);
    if protocol.is_empty() {
        let _ = write!(text, "{}", row.protocol);
    } else {
        text.push_str(protocol);
    }
    text
}

fn device_name(index: u32) -> Option<String> {
    nix::net::if_::if_indextoname(index)
        .ok()?
        .into_string()
        .ok()
}

/// A small update or a pass that a route event started can run several times a
/// second for ever. It writes its line at INFO only from this many changes on.
const INFO_ROUTE_CHANGES: u64 = 1_000;

/// What one pass or small update changed, per table and address family.
#[derive(Default)]
struct RouteChanges(BTreeMap<(FibTableKey, bool), RouteChangeCounts>);

#[derive(Default)]
struct RouteChangeCounts {
    table: String,
    installed: u64,
    replaced: u64,
    removed: u64,
    released: u64,
    refreshed: u64,
}

impl RouteChanges {
    fn of(&mut self, route: &FibRoute) -> &mut RouteChangeCounts {
        let family = matches!(route.key.prefix, Prefix::V6(_));
        let counts = self.0.entry((route.key.table_key(), family)).or_default();
        if counts.table.is_empty() {
            counts.table.clone_from(&route.table_name);
        }
        counts
    }

    fn append(&mut self, other: Self) {
        for (key, more) in other.0 {
            let counts = self.0.entry(key).or_default();
            if counts.table.is_empty() {
                counts.table = more.table;
            }
            counts.installed += more.installed;
            counts.replaced += more.replaced;
            counts.removed += more.removed;
            counts.released += more.released;
            counts.refreshed += more.refreshed;
        }
    }

    /// `frequent`: a route event started this work, not a start, a table
    /// change or the periodic pass.
    fn log(self, started: tokio::time::Instant, frequent: bool) {
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let changes: u64 = self.0.values().map(RouteChangeCounts::total).sum();
        for ((key, ipv6), counts) in self.0 {
            macro_rules! line {
                ($level:ident) => {
                    $level!(
                        table = %counts.table,
                        table_id = key.table_id,
                        metric = key.metric,
                        family = if ipv6 { "ipv6" } else { "ipv4" },
                        installed = counts.installed,
                        replaced = counts.replaced,
                        removed = counts.removed,
                        released = counts.released,
                        refreshed = counts.refreshed,
                        elapsed_ms,
                        "changed general FIB routes"
                    )
                };
            }
            if frequent && changes < INFO_ROUTE_CHANGES {
                line!(debug);
            } else {
                line!(info);
            }
        }
    }
}

impl RouteChangeCounts {
    fn total(&self) -> u64 {
        self.installed + self.replaced + self.removed + self.released + self.refreshed
    }
}

#[derive(Default)]
struct ApplyPlanOutcome {
    changes: RouteChanges,
    limit_drops: Vec<FibDrop>,
    interrupted: bool,
    failures: Vec<FibRuntimeStatus>,
    failed_keys: BTreeSet<FibRouteKey>,
    owned_changed: bool,
    /// A published batch may need cleanup even if no operation succeeded.
    write_ahead_persisted: bool,
    confirmed_adds: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Batch {
    Full,
    Withdrawals,
    PendingWithdrawals,
    Delta,
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "keeps success/failure handling for one FIB diff plan in one place"
)]
async fn apply_plan<F>(
    config: &FibRuntimeConfig,
    fib: &mut F,
    metrics: &BgpMetrics,
    owned: &mut FibOwnedState,
    unresolved: &mut UnresolvedHolds,
    plan: &mut FibPlan,
    intent: &FibIntent,
    deferred_holds: &BTreeMap<FibRouteKey, (FibRoute, UnresolvedOpKind)>,
    retry_held: &HeldRetry,
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    shutdown: &CancellationToken,
    batch: Batch,
) -> ApplyPlanOutcome
where
    F: UnicastFib,
{
    let mut outcome = ApplyPlanOutcome::default();
    if batch != Batch::Withdrawals {
        refresh_unresolved_holds(unresolved, plan, intent, owned, deferred_holds);
    }
    // Write-ahead: durably record every Add/Replace target this pass will
    // send to the kernel before sending any, so a crash between a kernel
    // apply and the post-apply persist leaves the row adoptable on restart.
    // If the record cannot be written, hold those installs for this pass
    // (the next pass retries); removals and metadata-only ops still run.
    let write_ahead = match batch {
        Batch::Full | Batch::PendingWithdrawals => {
            let attempted = plan.ops.iter().filter_map(|pending| {
                let (key, kind) = pending_install(*pending)?;
                let route = &intent.routes[&key];
                (!skips_unchanged_hold(route, Some(kind), unresolved, retry_held)).then_some(route)
            });
            persist_write_ahead(config, owned, attempted, metrics)
        }
        Batch::Delta | Batch::Withdrawals => None,
    };
    outcome.write_ahead_persisted = matches!(write_ahead, Some(Ok(())));
    let write_ahead_error = write_ahead.and_then(Result::err);
    // Stop after the first unconfirmed request rather than waiting once per
    // remaining route on an unresponsive dependency.
    let mut dependency_unresponsive = false;
    // One cause, such as a lost permission, fails the whole plan: one line for
    // each action has the first error; the route states have the others.
    let mut failed_actions = Vec::<(&str, String, u64)>::new();
    let mut growth = None;
    // A missing receipt can precede a withdrawal in key order. In capped
    // tables, settle withdrawals before admitting either kind of Add.
    let capped = matches!(batch, Batch::Full | Batch::PendingWithdrawals)
        && config.tables.iter().any(|table| table.max_routes.is_some());
    for pending in plan.ops.drain(capped) {
        fib.worker_progress().checkpoint();
        if batch == Batch::Delta
            && (!fib.delta_current()
                || dependency_unresponsive
                || !unresolved.routes.is_empty()
                || !outcome.failures.is_empty())
        {
            outcome.interrupted = true;
            break;
        }
        if shutdown.is_cancelled() {
            break;
        }
        let op = &pending.expand(intent, owned);
        if let FibOp::Adopt(route) = op {
            outcome.owned_changed |= record_fib_success(owned, op);
            outcome.changes.of(route).refreshed += 1;
            debug!(
                table = %route.table_name,
                table_id = route.key.table_id,
                metric = route.key.metric,
                prefix = %route.key.prefix,
                next_hop = %route.target.primary(),
                "refreshed general FIB route metadata"
            );
            continue;
        }
        if let FibOp::Forget(key) = op {
            if let Some(route) = owned.routes.get(key) {
                outcome.changes.of(route).released += 1;
            }
            outcome.owned_changed |= record_fib_success(owned, op);
            debug!(
                table_id = key.table_id,
                metric = key.metric,
                prefix = %key.prefix,
                "released general FIB route ownership after kernel change"
            );
            continue;
        }
        let route = op_route(op);
        let op_kind = unresolved_op_kind(op);
        if skips_unchanged_hold(route, op_kind, unresolved, retry_held) {
            continue;
        }
        if let Some(error) = &write_ahead_error
            && op_kind.is_some()
        {
            outcome.failed_keys.insert(route.key);
            outcome.failures.push(status_for_route(
                route,
                FibRuntimeState::Failed,
                format!("owned_state_persist_failed:{error}"),
            ));
            continue;
        }
        if dependency_unresponsive {
            // No request was sent. Leave in-memory ownership unchanged so
            // the post-pass receipt rewrite excludes this target.
            if !unresolved.routes.contains_key(&route.key) {
                outcome.failed_keys.insert(route.key);
                outcome.failures.push(status_for_route(
                    route,
                    FibRuntimeState::Failed,
                    format!("{}_not_attempted", op_action(op)),
                ));
            }
            continue;
        }
        // The diff emits all removals and forgets before any new Add. A
        // conflicting alias or refused delete still occupies its slot. Count
        // once, after those outcomes, never once per waiting prefix. A clean
        // pass counts too: after a crash there can be more receipts than slots.
        if capped
            && matches!(op, FibOp::Add(_))
            && !growth
                .get_or_insert_with(|| {
                    crate::fib::FibSlots::after(&config.tables, owned.routes.keys())
                })
                .admit(
                    route,
                    owned,
                    intent.frozen_tables.contains_key(&route.key.table_key()),
                    &mut outcome.limit_drops,
                )
        {
            if owned.routes.contains_key(&route.key) {
                outcome.failed_keys.insert(route.key);
            }
            metrics.record_fib_route_rejected("route_limit_exceeded");
            continue;
        }
        let result = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                // The request may already have reached the kernel even though
                // its reply was never seen. Keep the write-ahead target in
                // owned state so the post-apply persist does not drop it; the
                // shutdown drain (or the first dump after a restart) settles
                // it against the kernel.
                outcome.owned_changed |= record_write_ahead(owned, op_route(op));
                break;
            }
            result = apply_with_deadline(fib, op) => result,
        };
        match result {
            Ok(()) => {
                unresolved.routes.remove(&route.key);
                match op {
                    FibOp::Add(route) => {
                        outcome.confirmed_adds += 1;
                        metrics.record_fib_route_installed();
                        emit_fib_event(
                            event_tx,
                            FibRuntimeEventKind::Installed,
                            route,
                            "installed",
                        );
                        outcome.changes.of(route).installed += 1;
                        debug!(
                            table = %route.table_name,
                            table_id = route.key.table_id,
                            metric = route.key.metric,
                            prefix = %route.key.prefix,
                            next_hop = %route.target.primary(),
                            "installed general FIB route"
                        );
                    }
                    FibOp::Adopt(_) => unreachable!("adopt handled before kernel apply"),
                    FibOp::Forget(_) => unreachable!("forget handled before kernel apply"),
                    FibOp::Replace { desired, .. } => {
                        metrics.record_fib_route_installed();
                        emit_fib_event(
                            event_tx,
                            FibRuntimeEventKind::Installed,
                            desired,
                            "replaced",
                        );
                        outcome.changes.of(desired).replaced += 1;
                        debug!(
                            table = %desired.table_name,
                            table_id = desired.key.table_id,
                            metric = desired.key.metric,
                            prefix = %desired.key.prefix,
                            next_hop = %desired.target.primary(),
                            "replaced general FIB route"
                        );
                    }
                    FibOp::Remove(route) => {
                        metrics.record_fib_route_withdrawn();
                        emit_fib_event(
                            event_tx,
                            FibRuntimeEventKind::Withdrawn,
                            route,
                            "withdrawn",
                        );
                        outcome.changes.of(route).removed += 1;
                        debug!(
                            table = %route.table_name,
                            table_id = route.key.table_id,
                            metric = route.key.metric,
                            prefix = %route.key.prefix,
                            "removed general FIB route"
                        );
                    }
                }
                // These two sent the receipt itself. Replacing it with a clone
                // would discard the pass mark used to publish status.
                if let PendingOp::Repair(key) | PendingOp::Resource(key) = pending {
                    if let Some(row) = owned.routes.get(&key) {
                        row.set_seen(true);
                    }
                } else {
                    outcome.owned_changed |= record_fib_success(owned, op);
                }
            }
            Err(FibApplyError::Unresolved) => {
                unresolved.routes.insert(
                    route.key,
                    UnresolvedHold {
                        route: route.clone(),
                        op_kind: op_kind.expect("only add/replace can classify unresolved"),
                    },
                );
            }
            Err(FibApplyError::Unknown(e)) => {
                // The request may have taken effect. Never report it as
                // applied or withdrawn; keep the target write-ahead owned so
                // the next dump settles the kernel value. One unconfirmed
                // outcome already describes a dependency that cannot confirm
                // work, so this pass issues no further kernel ops.
                dependency_unresponsive = true;
                fib.reset_after_timeout();
                unresolved.routes.remove(&route.key);
                record_unconfirmed_apply(
                    &mut outcome,
                    metrics,
                    owned,
                    event_tx,
                    op,
                    route,
                    format!("{}_unknown:{e}", op_action(op)),
                );
            }
            Err(FibApplyError::Other(e)) => {
                unresolved.routes.remove(&route.key);
                let action = op_action(op);
                metrics.record_fib_kernel_failure(action);
                match failed_actions.iter_mut().find(|(a, ..)| *a == action) {
                    Some((.., routes)) => *routes += 1,
                    None => failed_actions.push((action, e.clone(), 1)),
                }
                outcome.failed_keys.insert(op_route(op).key);
                emit_fib_event(
                    event_tx,
                    FibRuntimeEventKind::Failed,
                    op_route(op),
                    format!("{action}_failed:{e}"),
                );
                outcome.failures.push(status_for_route(
                    op_route(op),
                    FibRuntimeState::Failed,
                    format!("{action}_failed:{e}"),
                ));
            }
        }
    }
    outcome.interrupted |= dependency_unresponsive;
    if let Some(slots) = growth {
        slots.annotate(&mut outcome.limit_drops);
    }
    for (action, error, routes) in failed_actions {
        warn!(action, %error, routes, "failed to apply general FIB route op");
    }
    metrics
        .set_fib_routes_unresolved(unresolved.routes.len() + unresolved.resolution.blocked.len());
    outcome
}

/// Record an apply whose kernel outcome is unknown: the request may or may
/// not have taken effect. The target stays write-ahead owned so restart and
/// the next dump reconcile it, and the op surfaces as Failed — never as an
/// install or withdrawal.
fn record_unconfirmed_apply(
    outcome: &mut ApplyPlanOutcome,
    metrics: &BgpMetrics,
    owned: &mut FibOwnedState,
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    op: &FibOp,
    route: &FibRoute,
    reason: String,
) {
    outcome.owned_changed |= record_write_ahead(owned, route);
    let action = op_action(op);
    metrics.record_fib_kernel_failure(action);
    warn!(action, reason = %reason, "general FIB route outcome is unknown");
    outcome.failed_keys.insert(route.key);
    emit_fib_event(event_tx, FibRuntimeEventKind::Failed, route, reason.clone());
    outcome
        .failures
        .push(status_for_route(route, FibRuntimeState::Failed, reason));
}

/// Await one kernel apply under the shared per-request deadline. A deadline
/// is an unconfirmed outcome (the request may already have reached the
/// kernel), never a success; the caller decides how to retire the backend.
async fn apply_with_deadline<F>(fib: &mut F, op: &FibOp) -> Result<(), FibApplyError>
where
    F: UnicastFib,
{
    match tokio::time::timeout(FIB_REQUEST_TIMEOUT, fib.apply(op)).await {
        Ok(result) => result,
        Err(_) => Err(FibApplyError::Unknown(format!(
            "kernel route {} timeout: reply did not arrive within {FIB_REQUEST_TIMEOUT:?}",
            op_action(op)
        ))),
    }
}

/// Whether `apply_plan` leaves this op alone because it re-targets an
/// unchanged unresolved hold that this pass does not retry.
fn skips_unchanged_hold(
    route: &FibRoute,
    op_kind: Option<UnresolvedOpKind>,
    unresolved: &UnresolvedHolds,
    retry_held: &HeldRetry,
) -> bool {
    unresolved
        .routes
        .get(&route.key)
        .is_some_and(|held| held.route.same_installation(route) && Some(held.op_kind) == op_kind)
        && !retry_held.includes(route.key)
}

/// Stage just this batch under the actor's exclusive borrow. The preceding
/// dump settled every alternate. `record_write_ahead` never overwrites a
/// prior route, so undo needs only the keys added to a nonempty map.
/// Keep this synchronous: restore ownership before any await or error return.
fn persist_write_ahead<'a>(
    config: &FibRuntimeConfig,
    owned: &mut FibOwnedState,
    attempted: impl Iterator<Item = &'a FibRoute>,
    metrics: &BgpMetrics,
) -> Option<Result<(), AtomicPublishError>> {
    debug_assert!(owned.in_flight.is_empty());
    let prior = owned.routes.len();
    let mut added = Vec::new();
    for desired in attempted {
        let before = owned.routes.len();
        record_write_ahead(owned, desired);
        if prior != 0 && owned.routes.len() != before {
            added.push(&desired.key);
        }
    }
    if owned.routes.len() == prior && owned.in_flight.is_empty() {
        return None;
    }

    let result = persist_owned_state(config, owned, metrics);
    owned.in_flight.clear();
    if prior == 0 {
        owned.routes.clear();
    } else {
        for key in added {
            owned.routes.remove(key);
        }
    }
    Some(result)
}

/// Record `desired` as a possible kernel value: as owned when the key is
/// new, or as the in-flight alternate of a key owned at another target.
/// Returns whether the owned state changed.
fn record_write_ahead(owned: &mut FibOwnedState, desired: &FibRoute) -> bool {
    let slot = match owned.routes.get(&desired.key) {
        Some(current) if current.same_installation(desired) => return false,
        Some(_) => &mut owned.in_flight,
        None => &mut owned.routes,
    };
    slot.insert(desired.key, desired.clone().recorded_only())
        .as_ref()
        != Some(desired)
}

/// A full table puts back what this process had in the kernel. That does not
/// carry over to a table that a change added again or gave another protocol.
/// Returns the rows it reset, for a change that is then rejected.
fn reset_seen(owned: &FibOwnedState, before_and_after: [&[FibTableConfig]; 2]) -> Vec<FibRouteKey> {
    let mut unseen = Vec::new();
    for row in owned.routes.values() {
        let same = |table: &FibTableConfig| {
            table.table_id == row.key.table_id
                && table.metric == row.key.metric
                && table.protocol == row.protocol
        };
        if !before_and_after
            .iter()
            .all(|tables| tables.iter().any(same))
        {
            if row.seen() {
                unseen.push(row.key);
            }
            row.set_seen(false);
        }
    }
    unseen
}

/// Carry forward transition-table signatures from `prior` that still have
/// outstanding owned or in-flight routes and are not covered by `config_tables`
/// or `target`. Prevents a later runtime edit from erasing the recovery
/// signature of an unfinished withdrawal.
fn merge_pending_transition_tables(
    target: &mut Vec<FibTableConfig>,
    prior: &[FibTableConfig],
    config_tables: &[FibTableConfig],
    owned_routes: &BTreeMap<FibRouteKey, FibRoute>,
    in_flight: &BTreeMap<FibRouteKey, FibRoute>,
) {
    for table in prior {
        let has_outstanding = owned_routes
            .keys()
            .chain(in_flight.keys())
            .any(|key| key.table_id == table.table_id && key.metric == table.metric);
        if !has_outstanding {
            continue;
        }
        let already_covered = target
            .iter()
            .chain(config_tables.iter())
            .any(|known| known.table_id == table.table_id && known.metric == table.metric);
        if !already_covered {
            target.push(table.clone());
        }
    }
}

fn union_family(families: &mut Vec<String>, family: &str) {
    if !families.iter().any(|existing| existing == family) {
        families.push(family.to_string());
    }
}

/// Read the kernel tables, and read them again while the result would end the
/// ownership of a route that the read may have skipped. After
/// [`MAX_MISSED_READS`] reads the last answer counts.
async fn dump_until_settled<F>(
    fib: &mut F,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    intent: &FibIntent,
) -> Result<(FibKernelSnapshot, Vec<FibRouteKey>), String>
where
    F: UnicastFib,
{
    let mut snapshot = fib.dump(tables, DumpScope::Compare(owned, intent)).await?;
    let main_metrics: Vec<u32> = (tables.iter())
        .filter(|table| table.is_main())
        .map(|table| table.metric)
        .collect();
    snapshot.settle_kept_out(&main_metrics, owned, intent);
    let unsettled = snapshot.unsettled_keys(owned, Some(intent));
    // When an alternate, held row or drift needs settlement before the
    // diff, include missing withdrawals in the same reads, never a second
    // series. Otherwise run the healthy part before the retry pauses.
    if unsettled.iter().all(|key| {
        !snapshot.routes.contains_key(key)
            && !owned.in_flight.contains_key(key)
            && !owned.routes[key].held()
    }) {
        return Ok((snapshot, unsettled));
    }
    retry_missing(fib, tables, owned, &mut snapshot, &unsettled).await?;
    Ok((snapshot, Vec::new()))
}

async fn retry_missing<F: UnicastFib>(
    fib: &mut F,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    snapshot: &mut FibKernelSnapshot,
    keys: &[FibRouteKey],
) -> Result<(), String> {
    let mut unsettled = std::borrow::Cow::Borrowed(keys);
    for read in 1..MAX_MISSED_READS {
        if unsettled.is_empty() {
            break;
        }
        tokio::time::sleep(MISSED_READ_PAUSE).await;
        fib.worker_progress().checkpoint();
        let later = fib.dump(tables, DumpScope::Retry(&unsettled)).await?;
        for &key in unsettled.iter() {
            snapshot.update_key(key, &later);
        }
        if read + 1 < MAX_MISSED_READS {
            unsettled = std::borrow::Cow::Owned(
                unsettled
                    .iter()
                    .copied()
                    .filter(|key| {
                        !snapshot.routes.get(key).is_some_and(|first| {
                            snapshot.contains_owned(first, &owned.routes[key])
                                || owned
                                    .in_flight
                                    .get(key)
                                    .is_some_and(|other| snapshot.contains_owned(first, other))
                        })
                    })
                    .collect(),
            );
        }
    }
    // A live row omitted by every complete read can remain in Linux.
    // Never trade that gap for a delete of an unseen foreign route.
    Ok(())
}

/// The tables a kernel dump must cover: the configured set plus any
/// transition-generation table (or narrowed family) that still has owned or
/// in-flight routes, plus the family of every still-owned or in-flight route,
/// so rows left behind by a table or family edit are checked against the
/// kernel before withdrawal or release without dumping empty retired tables.
fn tables_to_dump(config: &FibRuntimeConfig, owned: &FibOwnedState) -> Vec<FibTableConfig> {
    let mut tables = config.tables.clone();
    for table in &owned.transition_tables {
        let has_owned = owned
            .routes
            .keys()
            .chain(owned.in_flight.keys())
            .any(|key| key.table_id == table.table_id && key.metric == table.metric);
        if !has_owned {
            continue;
        }
        if let Some(known) = tables
            .iter_mut()
            .find(|known| known.table_id == table.table_id && known.metric == table.metric)
        {
            for family in &table.families {
                union_family(&mut known.families, family);
            }
        } else {
            tables.push(table.clone());
        }
    }
    for key in owned.routes.keys().chain(owned.in_flight.keys()) {
        let family = fib_prefix_family(key.prefix);
        if let Some(known) = tables
            .iter_mut()
            .find(|known| known.table_id == key.table_id && known.metric == key.metric)
        {
            union_family(&mut known.families, family);
        } else {
            tables.push(FibTableConfig {
                name: String::new(),
                protocol: DEFAULT_FIB_PROTOCOL,
                resolve_via_table: None,
                table_id: key.table_id,
                vrf: None,
                metric: key.metric,
                families: vec![family.to_string()],
                allowed_peer_groups: Vec::new(),
                policy: None,
                allow_default_route: false,
                preferred_sources: Vec::new(),
                allowed_neighbors: Vec::new(),
                max_routes: None,
                maximum_paths: None,
                maximum_paths_ebgp: None,
                maximum_paths_ibgp: None,
            });
        }
    }
    tables
}

fn pending_install(op: PendingOp) -> Option<(FibRouteKey, UnresolvedOpKind)> {
    match op {
        PendingOp::Add(key) => Some((key, UnresolvedOpKind::Add)),
        PendingOp::Replace(key) => Some((key, UnresolvedOpKind::Replace)),
        // A repair reinstalls the recorded value, not an alternate.
        PendingOp::Repair(_)
        | PendingOp::Resource(_)
        | PendingOp::Adopt(_)
        | PendingOp::Remove(_)
        | PendingOp::Forget(_) => None,
    }
}

fn refresh_unresolved_holds(
    unresolved: &mut UnresolvedHolds,
    plan: &FibPlan,
    intent: &FibIntent,
    owned: &FibOwnedState,
    deferred_holds: &BTreeMap<FibRouteKey, (FibRoute, UnresolvedOpKind)>,
) {
    if unresolved.routes.is_empty() {
        return;
    }
    let planned: BTreeMap<FibRouteKey, (&FibRoute, UnresolvedOpKind)> = plan
        .ops
        .iter()
        .filter_map(|op| {
            if let PendingOp::Repair(key) = *op {
                unresolved.routes.get(&key)?;
                return Some((key, (&owned.routes[&key], UnresolvedOpKind::Add)));
            }
            let (key, kind) = pending_install(*op)?;
            unresolved.routes.get(&key)?;
            Some((key, (&intent.routes[&key], kind)))
        })
        .collect();
    unresolved.routes.retain(|key, held| {
        let Some((desired, op_kind)) = planned
            .get(key)
            .copied()
            .or_else(|| deferred_holds.get(key).map(|(route, kind)| (route, *kind)))
        else {
            return false;
        };
        if !held.route.same_installation(desired) || held.op_kind != op_kind {
            return false;
        }
        held.route = desired.clone();
        true
    });
}

fn unresolved_op_kind(op: &FibOp) -> Option<UnresolvedOpKind> {
    match op {
        FibOp::Add(_) => Some(UnresolvedOpKind::Add),
        FibOp::Replace { .. } => Some(UnresolvedOpKind::Replace),
        FibOp::Adopt(_) | FibOp::Remove(_) | FibOp::Forget(_) => None,
    }
}

/// Delete the owned routes that a read shows, and read again up to
/// [`MAX_MISSED_READS`] times while one is missing. A route that no read shows
/// stays in the persisted state, and the next start decides. No delete is sent
/// for it: Linux could apply the request to another program's nexthop-object or
/// multipath route.
async fn drain_owned_with_events<F>(
    config: &FibRuntimeConfig,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    owned: &mut FibOwnedState,
    remaining: &DrainProgress,
) where
    F: UnicastFib,
{
    for read in 1..=MAX_MISSED_READS {
        if drain_shown(config, fib, metrics, status_tx, event_tx, owned, remaining).await {
            break;
        }
        if read < MAX_MISSED_READS {
            tokio::time::sleep(MISSED_READ_PAUSE).await;
        }
    }
}

/// One read of [`drain_owned_with_events`]. Returns `false` if another read can
/// help: this one was complete, but it left out an owned route.
async fn drain_shown<F>(
    config: &FibRuntimeConfig,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    owned: &mut FibOwnedState,
    remaining: &DrainProgress,
) -> bool
where
    F: UnicastFib,
{
    let snapshot = match fib
        .dump(&tables_to_dump(config, owned), DumpScope::Full)
        .await
    {
        Ok(snapshot) => snapshot,
        Err(e) => {
            metrics.record_fib_kernel_failure("dump");
            warn!(error = %e, "failed to dump configured FIB tables before shutdown drain");
            let previous = status_tx.borrow().clone();
            let statuses = FibStatusRows::reconcile(
                &previous,
                failed_dump_statuses(&FibIntent::default(), owned, &e),
            );
            status_tx.send_replace(Arc::new(statuses));
            if owned.receipt_pending {
                owned.receipt_pending = persist_owned_state(config, owned, metrics).is_err();
            }
            return true;
        }
    };
    let missing: BTreeSet<_> = snapshot.unsettled_keys(owned, None).into_iter().collect();
    if !missing.is_empty() {
        warn!(
            routes = missing.len(),
            "kernel read before the shutdown drain does not show every general FIB route; keeping the missing ones in the owned state"
        );
    }
    let mut undecided = owned.in_flight.clone();
    undecided.retain(|key, _| missing.contains(key));
    let mut owned_changed = resolve_in_flight(owned, &snapshot);
    owned.in_flight.append(&mut undecided);
    // Only shown rows may be drained. Walk the immutable dump in key order;
    // carry one owned value across the await, not another table of clones.
    let mut dependency_unresponsive = false;
    // One cause can hold every route: count, with the first one as an example.
    let mut ambiguous = None;
    let mut failed = None;
    for (key, first) in &snapshot.routes {
        let Some(route) = owned.routes.get(key) else {
            continue;
        };
        if missing.contains(key) {
            continue;
        }
        if snapshot.delete_conflict(first, route) {
            ambiguous.get_or_insert((*key, 0_u64)).1 += 1;
            continue;
        }
        let op = FibOp::Remove(route.clone());
        let result = apply_with_deadline(fib, &op).await;
        match result {
            Ok(()) => {
                metrics.record_fib_route_withdrawn();
                emit_fib_event(
                    event_tx,
                    FibRuntimeEventKind::Withdrawn,
                    route,
                    "shutdown_drain",
                );
                owned_changed |= record_fib_success(owned, &op);
                remaining.0[&key.table_key()].fetch_sub(1, Ordering::Relaxed);
            }
            Err(error @ FibApplyError::Unknown(_)) => {
                // An unconfirmed delete ends the drain's kernel work; the
                // row stays owned for the next boot.
                dependency_unresponsive = true;
                fib.reset_after_timeout();
                metrics.record_fib_kernel_failure("remove");
                warn!(table_id = key.table_id, metric = key.metric, prefix = %key.prefix, %error, "general FIB route removal was not confirmed; stopping the shutdown drain");
                break;
            }
            Err(error) => {
                metrics.record_fib_kernel_failure("remove");
                failed.get_or_insert((*key, error, 0_u64)).2 += 1;
            }
        }
    }
    if let Some((key, routes)) = ambiguous {
        warn!(routes, table_id = key.table_id, metric = key.metric, prefix = %key.prefix, "preserving ambiguous general FIB aliases during shutdown drain");
    }
    if let Some((key, error, routes)) = failed {
        warn!(
            routes,
            table_id = key.table_id,
            metric = key.metric,
            prefix = %key.prefix,
            %error,
            "failed to drain general FIB route"
        );
    }
    if owned_changed || owned.receipt_pending {
        owned.receipt_pending = persist_owned_state(config, owned, metrics).is_err();
    }
    status_tx.send_replace(Arc::default());
    missing.is_empty() || dependency_unresponsive
}

#[cfg(test)]
async fn drain_owned<F>(
    config: &FibRuntimeConfig,
    fib: &mut F,
    metrics: &BgpMetrics,
    status_tx: &watch::Sender<Arc<FibStatusRows>>,
    owned: &mut FibOwnedState,
) where
    F: UnicastFib,
{
    let (event_tx, _) = broadcast::channel(16);
    let remaining = DrainProgress::new(owned);
    drain_owned_with_events(
        config, fib, metrics, status_tx, &event_tx, owned, &remaining,
    )
    .await;
}

fn emit_fib_event(
    event_tx: &broadcast::Sender<FibRuntimeEvent>,
    kind: FibRuntimeEventKind,
    route: &FibRoute,
    reason: impl Into<String>,
) {
    let _ = event_tx.send(FibRuntimeEvent {
        kind,
        table_name: route.table_name.clone(),
        table_id: route.key.table_id,
        metric: route.key.metric,
        prefix: route.key.prefix,
        next_hop: Some(route.target.primary()),
        peer: Some(route.peer),
        peer_scope: route.peer_scope,
        timestamp_unix_ms: rustbgpd_rib::event::unix_time_ms_now(),
        reason: reason.into(),
    });
}

/// v5 records the chosen next hop and its link-local scope as well as the
/// full weighted set. v0.87.0 was the last reader that upgraded older files.
const OWNED_STATE_VERSION: u32 = 5;
/// Readers of v5 assume BGP for every row. A different version keeps them
/// from treating a coincidentally matching BGP route as a custom installation.
const PROTOCOL_STATE_VERSION: u32 = 6;
/// Bounded read buffer for the streaming owned-state receipt parser.
const OWNED_STATE_READ_BUFFER_BYTES: usize = 64 * 1024;

// On read we need the decoded rows for validation and recovery. On write,
// serialize one row at a time into the receipt envelope, in map order.
trait ReceiptRows {
    fn is_empty(&self) -> bool;
}

impl ReceiptRows for Vec<PersistedFibRoute> {
    fn is_empty(&self) -> bool {
        Vec::is_empty(self)
    }
}

struct LiveRows<'a> {
    rows: &'a BTreeMap<FibRouteKey, FibRoute>,
    explicit_protocol: bool,
}

impl ReceiptRows for LiveRows<'_> {
    fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl Serialize for LiveRows<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.rows.values().map(|route| {
            let mut row = PersistedFibRoute::from(route);
            if self.explicit_protocol {
                row.protocol = Some(route.protocol);
            }
            row
        }))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedFibOwnedState<Rows: ReceiptRows = Vec<PersistedFibRoute>> {
    version: u32,
    /// Unique token for the full receipt generation this file holds. A delta
    /// sidecar may apply only to the exact generation it was staged over.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    base_generation: String,
    /// Before the long rows: the delta sidecar checks it without reading them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_id: Option<String>,
    tables: Vec<PersistedFibTableSignature>,
    routes: Rows,
    /// Write-ahead alternates for owned keys (see `FibOwnedState::in_flight`).
    /// Optional and additive, so the envelope version is unchanged: an older
    /// build ignores the field and loads `routes` exactly as before.
    #[serde(default, skip_serializing_if = "ReceiptRows::is_empty")]
    in_flight: Rows,
    /// The other `[[fib_tables]]` generation of the latest runtime table
    /// change (see `FibOwnedState::transition_tables`). Optional and
    /// additive like `in_flight`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transition_tables: Vec<PersistedFibTableSignature>,
    /// True when the other generation of the latest runtime table change was
    /// empty (see `FibOwnedState::transition_empty`). Optional and additive:
    /// omitted when false, defaults to false on older files, and ignored by
    /// older readers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    transition_empty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<FibRecovery>,
    /// See `FibOwnedState::kept_on_purpose`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    kept_on_purpose: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedFibTableSignature {
    name: String,
    table_id: u32,
    metric: u32,
    families: Vec<String>,
    allowed_peer_groups: Vec<String>,
    allowed_neighbors: Vec<String>,
    max_routes: Option<u32>,
    /// ECMP width. `#[serde(default)]` so a v1 file (which lacked the field)
    /// deserializes as `None`, matching a config with `maximum_paths` unset —
    /// preserving crash-restart owned-state across the v1→v2 upgrade. Changing
    /// `maximum_paths` changes this signature and forces a clean re-projection,
    /// except between unset and its default `1`; see [`Self::same_table`].
    #[serde(default)]
    maximum_paths: Option<u32>,
    /// v3 per-class ECMP caps. These are part of the daemon-owned route-shape
    /// contract for the table, so changing either cap invalidates prior owned
    /// rows the same way changing `maximum_paths` does.
    #[serde(default)]
    maximum_paths_ebgp: Option<u32>,
    #[serde(default)]
    maximum_paths_ibgp: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedFibRoute {
    // v5 rows and default-protocol delta entries omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<u8>,
    table_name: String,
    table_id: u32,
    metric: u32,
    prefix_addr: IpAddr,
    prefix_len: u8,
    /// The selected best, not necessarily the first hop in canonical order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_hop: Option<IpAddr>,
    /// v5 output ifindex for the scalar best next-hop when it is IPv6
    /// link-local. This disambiguates duplicate link-local addresses on
    /// different interfaces across crash-restart owned-state reloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_hop_ifindex: Option<u32>,
    /// Canonical next hops with positionally aligned weights and scopes.
    next_hops: Vec<IpAddr>,
    weights: Vec<u16>,
    /// Zero means unscoped.
    next_hop_ifindexes: Vec<u32>,
    peer: IpAddr,
    /// Interface of a scoped (IPv6 link-local) `peer`, so a restored row
    /// reports it and matches the re-projected route without a metadata
    /// refresh. Absent for numbered peers and in files that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_interface: Option<String>,
    origin_type: PersistedRouteOrigin,
    path_id: u32,
    /// The row outlived a restart hold (see [`Replay::Ended`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    hold_ended: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PersistedRouteOrigin {
    Ebgp,
    Ibgp,
    Local,
}

impl From<RouteOrigin> for PersistedRouteOrigin {
    fn from(origin: RouteOrigin) -> Self {
        match origin {
            RouteOrigin::Ebgp => Self::Ebgp,
            RouteOrigin::Ibgp => Self::Ibgp,
            RouteOrigin::Local => Self::Local,
        }
    }
}

impl From<PersistedRouteOrigin> for RouteOrigin {
    fn from(origin: PersistedRouteOrigin) -> Self {
        match origin {
            PersistedRouteOrigin::Ebgp => Self::Ebgp,
            PersistedRouteOrigin::Ibgp => Self::Ibgp,
            PersistedRouteOrigin::Local => Self::Local,
        }
    }
}

#[cfg(test)]
thread_local! { static ENCODED_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

impl From<&FibRoute> for PersistedFibRoute {
    fn from(route: &FibRoute) -> Self {
        #[cfg(test)]
        ENCODED_ROWS.set(ENCODED_ROWS.get() + 1);
        Self {
            protocol: (route.protocol != DEFAULT_FIB_PROTOCOL).then_some(route.protocol),
            table_name: route.table_name.clone(),
            table_id: route.key.table_id,
            metric: route.key.metric,
            prefix_addr: prefix_addr(route.key.prefix),
            prefix_len: route.key.prefix.prefix_len(),
            // Persist the best next-hop as the legacy scalar so a reload (and a
            // v1 reader) recovers a representative consistent with the row's
            // peer / path_id; `next_hops` carries the full canonical set.
            next_hop: Some(route.target.primary()),
            next_hop_ifindex: route
                .target
                .primary_next_hop()
                .scope
                .map(|scope| scope.ifindex),
            next_hops: route.target.next_hops.iter().map(|nh| nh.addr).collect(),
            // ADR-0068: persist weights positionally aligned with `next_hops`.
            weights: route.target.next_hops.iter().map(|nh| nh.weight).collect(),
            // ADR-0069: persist link-local output ifindexes positionally.
            next_hop_ifindexes: route
                .target
                .next_hops
                .iter()
                .map(|nh| nh.scope.map_or(0, |scope| scope.ifindex))
                .collect(),
            peer: route.peer,
            peer_interface: route
                .peer_scope
                .peer_interface()
                .map(|interface| interface.to_string()),
            origin_type: route.origin_type.into(),
            path_id: route.path_id,
            hold_ended: route.replay == Replay::Ended,
        }
    }
}

impl PersistedFibTableSignature {
    fn key(&self) -> FibTableKey {
        FibTableKey {
            table_id: self.table_id,
            metric: self.metric,
        }
    }

    /// Whether both describe the same table. A reload takes a default that is
    /// written out as no change, so the record can still have the other form.
    fn same_table(&self, saved: &Self) -> bool {
        let mut current = self.clone();
        keep_fib_maximum_paths(&mut current.maximum_paths, saved.maximum_paths);
        current == *saved
    }
}

/// Reconstruct a pending withdrawal scope. Protocol, like next hop, belongs
/// to each installed row, not the compatibility signature: an offline edit
/// must retain the old evidence until the replacement is confirmed.
impl From<PersistedFibTableSignature> for FibTableConfig {
    fn from(signature: PersistedFibTableSignature) -> Self {
        Self {
            name: signature.name,
            vrf: None,
            protocol: DEFAULT_FIB_PROTOCOL,
            resolve_via_table: None,
            table_id: signature.table_id,
            metric: signature.metric,
            families: signature.families,
            allowed_peer_groups: signature.allowed_peer_groups,
            allowed_neighbors: signature.allowed_neighbors,
            // A filter edit must not orphan a receipt. Withdrawal scopes
            // describe the old table, never its admission rules.
            policy: None,
            allow_default_route: false,
            preferred_sources: Vec::new(),
            max_routes: signature.max_routes,
            maximum_paths: signature.maximum_paths,
            maximum_paths_ebgp: signature.maximum_paths_ebgp,
            maximum_paths_ibgp: signature.maximum_paths_ibgp,
        }
    }
}

impl From<&FibTableConfig> for PersistedFibTableSignature {
    fn from(table: &FibTableConfig) -> Self {
        Self {
            name: table.name.clone(),
            table_id: table.table_id,
            metric: table.metric,
            families: table.families.clone(),
            allowed_peer_groups: table.allowed_peer_groups.clone(),
            allowed_neighbors: table.allowed_neighbors.clone(),
            max_routes: table.max_routes,
            maximum_paths: table.maximum_paths,
            maximum_paths_ebgp: table.maximum_paths_ebgp,
            maximum_paths_ibgp: table.maximum_paths_ibgp,
        }
    }
}

impl PersistedFibRoute {
    fn target(&self, prefix: Prefix) -> Option<FibRouteTarget> {
        // The shape check validated both positional arrays before recovery.
        let next_hops: Vec<FibNextHop> = self
            .next_hops
            .iter()
            .zip(&self.weights)
            .zip(&self.next_hop_ifindexes)
            .map(|((&addr, &weight), &ifindex)| FibNextHop {
                addr,
                weight,
                scope: (ifindex != 0).then_some(FibNextHopScope { ifindex }),
            })
            .filter(|next_hop| fib_next_hop_installable(prefix, next_hop).is_ok())
            .collect();
        if next_hops.is_empty() {
            return None;
        }
        // The persisted scalar is the best; v5 also carries the ifindex when
        // the scalar is link-local. Fall back to the lowest surviving member if
        // the scalar is absent or was filtered out by the family/scope check.
        let best_scope = self
            .next_hop_ifindex
            .filter(|ifindex| *ifindex != 0)
            .map(|ifindex| FibNextHopScope { ifindex });
        let best = self
            .next_hop
            .and_then(|addr| {
                next_hops.iter().copied().find(|nh| {
                    nh.addr == addr && best_scope.is_none_or(|scope| nh.scope == Some(scope))
                })
            })
            .unwrap_or(next_hops[0]);
        Some(FibRouteTarget::from_set_with_best_hop(best, next_hops))
    }

    fn into_route(self) -> Option<FibRoute> {
        let prefix = prefix_from_addr_len(self.prefix_addr, self.prefix_len)?;
        let target = self.target(prefix)?;
        let key = FibRouteKey {
            table_id: self.table_id,
            metric: self.metric,
            prefix,
        };
        let mut route = FibRoute::with_value(
            key,
            Arc::new(FibRouteValue {
                table_name: self.table_name,
                protocol: self.protocol.unwrap_or(DEFAULT_FIB_PROTOCOL),
                target,
                peer: self.peer,
                peer_scope: AspaContextId::DEFAULT,
                origin_type: self.origin_type.into(),
                path_id: self.path_id,
            }),
        );
        if self.hold_ended {
            route.replay = Replay::Ended;
        }
        Some(route.recorded_only())
    }
}

/// Check both route lists before using either as ownership evidence. The
/// category goes into a warning, never the contents of the route.
fn owned_state_shape_mismatch(route: &PersistedFibRoute) -> Option<&'static str> {
    if route.protocol.is_some_and(|number| {
        crate::config::fib_protocol(u32::from(number), &route.table_name).is_err()
    }) {
        return Some("invalid_protocol");
    }
    if route.next_hops.is_empty() {
        return Some("missing_next_hops");
    }
    if let Some(next_hop) = route.next_hop
        && !route.next_hops.contains(&next_hop)
    {
        return Some("scalar_best_not_in_set");
    }
    if route.weights.len() != route.next_hops.len() {
        return Some("weights_misaligned");
    }
    if route
        .weights
        .iter()
        .any(|weight| !(1..=256).contains(weight))
    {
        return Some("weight_out_of_range");
    }
    if route.next_hop_ifindexes.len() != route.next_hops.len() {
        return Some("ifindexes_misaligned");
    }
    if route.next_hop_ifindex.is_some() && route.next_hop.is_none() {
        return Some("scalar_ifindex_without_scalar_next_hop");
    }
    None
}

/// Decode one row at a time. The envelope can put signatures after rows:
/// defer their check until parsing and both shape checks have succeeded.
#[derive(Default)]
struct RowSink {
    implicit_protocol: bool,
    explicit_protocol: bool,
    // Interning a peer interface is permanent. Keep scoped names local until
    // the whole receipt passes version and shape validation.
    interfaces: BTreeMap<FibRouteKey, String>,
    rows: BTreeMap<FibRouteKey, FibRoute>,
    shape_mismatch: Option<&'static str>,
    invalid_rows: usize,
}

impl ReceiptRows for RowSink {
    fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl<'de> Deserialize<'de> for RowSink {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(RouteList)
    }
}

struct RouteList;

impl<'de> Visitor<'de> for RouteList {
    type Value = RowSink;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a sequence of persisted FIB routes")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<RowSink, A::Error> {
        let mut sink = RowSink::default();
        let mut values = crate::fib::FibRouteValueSharer::default();
        while let Some(mut row) = sequence.next_element::<PersistedFibRoute>()? {
            if sink.shape_mismatch.is_some() {
                continue;
            }
            if let Some(detail) = owned_state_shape_mismatch(&row) {
                sink.shape_mismatch = Some(detail);
                sink.rows.clear();
                sink.interfaces.clear();
                continue;
            }
            sink.implicit_protocol |= row.protocol.is_none();
            sink.explicit_protocol |= row.protocol.is_some();
            let interface = row.peer_interface.take();
            if let Some(route) = row.into_route() {
                let key = route.key;
                let replaced = sink.rows.insert(key, values.reuse(route));
                if let Some(interface) = interface {
                    sink.interfaces.insert(key, interface);
                } else if replaced.is_some() {
                    sink.interfaces.remove(&key);
                }
            } else {
                sink.invalid_rows += 1;
            }
        }
        Ok(sink)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one load path validates the envelope, table signatures, and both route lists"
)]
pub(crate) fn load_owned_state(config: &FibRuntimeConfig) -> FibOwnedState {
    let Some(path) = &config.owned_state_path else {
        return FibOwnedState::default();
    };
    let directory = config.owned_state_directory.as_ref().map(|dir| &dir.file);
    let mut file = match open_owned_state_file(path, directory, false) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            delta_receipt::discard_unusable_base(config, "base_missing");
            return FibOwnedState::default();
        }
        Err(e) => {
            warn!(path = %path.display(), error = %e, "failed to read general FIB owned-state file");
            // Don't turn a refused symlink, FIFO or directory into evidence.
            // Check the pinned directory, just like the read and rename.
            let regular = if let Some(directory) = directory {
                use nix::sys::stat::{SFlag, fstatat};
                fstatat(
                    directory,
                    path.file_name().expect("owned state name"),
                    nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
                )
                .is_ok_and(|s| {
                    SFlag::from_bits_truncate(s.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG
                })
            } else {
                path.symlink_metadata().is_ok_and(|m| m.is_file())
            };
            if regular {
                quarantine_owned_state_file(config, "read_error");
            }
            return FibOwnedState::default();
        }
    };
    let mut reader = std::io::BufReader::with_capacity(OWNED_STATE_READ_BUFFER_BYTES, &mut file);
    let decoded = match serde_json::from_reader::<_, PersistedFibOwnedState<RowSink>>(&mut reader) {
        Ok(decoded) => decoded,
        Err(e) if e.is_io() => {
            warn!(path = %path.display(), error = %e, "failed to read general FIB owned-state file");
            quarantine_owned_state_file(config, "read_error");
            return FibOwnedState::default();
        }
        Err(e) => {
            warn!(path = %path.display(), error = %e, "failed to parse general FIB owned-state file");
            quarantine_owned_state_file(config, "parse_error");
            return FibOwnedState::default();
        }
    };
    drop(reader);
    let PersistedFibOwnedState {
        version,
        base_generation,
        tables,
        routes: mut route_sink,
        in_flight: mut in_flight_sink,
        transition_tables,
        transition_empty,
        boot_id,
        recovery,
        kept_on_purpose,
    } = decoded;
    // Only the boot ID proves that the rows are still the ones left behind.
    let kept_on_purpose = kept_on_purpose && boot_id.is_some();
    // Older v5 receipts have no boot identity; keep the existing exact
    // kernel and table checks for those upgrade receipts.
    if let Some(boot_id) = boot_id
        && current_boot_id().as_ref() != Some(&boot_id)
    {
        warn!(path=%path.display(), "discarding general FIB receipt from a different or unverifiable boot");
        quarantine_owned_state_file(config, "boot_mismatch");
        return FibOwnedState::default();
    }

    let supported = match version {
        OWNED_STATE_VERSION => !route_sink.explicit_protocol && !in_flight_sink.explicit_protocol,
        PROTOCOL_STATE_VERSION => {
            !route_sink.implicit_protocol && !in_flight_sink.implicit_protocol
        }
        _ => false,
    };
    if !supported {
        warn!(
            path = %path.display(),
            version,
            latest_version = PROTOCOL_STATE_VERSION,
            "ignoring general FIB owned-state with unsupported version or protocol encoding"
        );
        quarantine_owned_state_file(config, "unsupported_version");
        return FibOwnedState::default();
    }
    if let Some(detail) = route_sink.shape_mismatch.or(in_flight_sink.shape_mismatch) {
        warn!(
            path = %path.display(),
            version,
            detail,
            "ignoring general FIB owned-state whose payload shape \
             contradicts its declared version"
        );
        quarantine_owned_state_file(config, "generation_shape_mismatch");
        return FibOwnedState::default();
    }
    let routes = route_sink.invalid_rows + in_flight_sink.invalid_rows;
    if routes != 0 {
        warn!(
            path = %path.display(),
            routes,
            "skipping invalid general FIB owned-state route"
        );
    }
    // ADR-0079: per-table, set-wise signature comparison. A persisted
    // table's routes survive iff the SAME signature still exists in
    // the startup config — matched by `(table_id, metric)`, the same
    // identity the routes themselves carry — so reordering
    // `[[fib_tables]]` stanzas or editing/removing one table no longer
    // quarantine-freezes every other table's rows. Only the changed
    // table re-projects from scratch; its prior rows fall out of
    // ownership exactly as a whole-file mismatch dropped them before.
    let current_by_key: BTreeMap<FibTableKey, PersistedFibTableSignature> = config
        .tables
        .iter()
        .map(|table| {
            (
                FibTableKey {
                    table_id: table.table_id,
                    metric: table.metric,
                },
                PersistedFibTableSignature::from(table),
            )
        })
        .collect();
    // A file written during a runtime table change records both
    // generations, because the config file is published only after the
    // actor applies the change and a restart may boot either one. A table
    // matching either generation keeps its rows. Only a table unique to
    // one generation can need withdrawal. Exclude metric zero: Linux IPv4
    // RTM_DELROUTE treats it as a wildcard matching any priority.
    let persisted_keys: BTreeSet<FibTableKey> =
        tables.iter().map(PersistedFibTableSignature::key).collect();
    let transition_keys: BTreeSet<FibTableKey> = transition_tables
        .iter()
        .map(PersistedFibTableSignature::key)
        .collect();
    let generations = || tables.iter().chain(&transition_tables);
    // If neither generation was empty, booting with no tables is an
    // offline edit, not an interrupted transition to or from zero tables.
    let changing = transition_empty
        || (!transition_tables.is_empty() && (config.enabled() || tables.is_empty()));
    let mut valid_tables: BTreeSet<FibTableKey> = BTreeSet::new();
    let mut withdraw_tables: BTreeMap<FibTableKey, &PersistedFibTableSignature> = BTreeMap::new();
    for signature in generations() {
        let key = signature.key();
        match current_by_key.get(&key) {
            Some(current) if current.same_table(signature) || kept_on_purpose => {
                valid_tables.insert(key);
            }
            None if signature.metric != 0
                && (kept_on_purpose
                    || (changing
                        && persisted_keys.contains(&key) != transition_keys.contains(&key))) =>
            {
                withdraw_tables.entry(key).or_insert(signature);
            }
            _ => {}
        }
    }
    let mut dropped_tables: Vec<&str> = generations()
        .filter(|signature| {
            let key = signature.key();
            !valid_tables.contains(&key) && !withdraw_tables.contains_key(&key)
        })
        .map(|signature| signature.name.as_str())
        .collect();
    dropped_tables.sort_unstable();
    dropped_tables.dedup();
    if !dropped_tables.is_empty() {
        warn!(
            path = %path.display(),
            tables = ?dropped_tables,
            "dropping owned-state for [[fib_tables]] entries whose signature \
             changed; unchanged tables keep their owned routes"
        );
        // Copy — not rename — the evidence aside: the surviving subset
        // is still live state, and the original must stay loadable in
        // case the daemon crashes again before the next persist
        // overwrites it (a rename would strand the unchanged tables'
        // rows as foreign on that second restart). Stream the copy from
        // the already validated descriptor instead of a second read.
        preserve_stale_owned_state_copy(config, &mut file, "config_mismatch");
    }

    let mut skipped = None;
    for sink in [&mut route_sink, &mut in_flight_sink] {
        let mut values = crate::fib::FibRouteValueSharer::default();
        for (key, name) in std::mem::take(&mut sink.interfaces) {
            let route = sink
                .rows
                .get_mut(&key)
                .expect("interface belongs to a decoded row");
            route.restore_peer_scope(crate::fib::interface_scope(&name));
            *route = values.reuse(route.clone());
        }
        sink.rows.retain(|key, _| {
            let table = key.table_key();
            if valid_tables.contains(&table) || withdraw_tables.contains_key(&table) {
                return true;
            }
            skipped.get_or_insert((*key, 0_u64)).1 += 1;
            false
        });
    }
    if let Some((key, routes)) = skipped {
        warn!(
            path = %path.display(),
            routes,
            table_id = key.table_id,
            metric = key.metric,
            prefix = %key.prefix,
            "skipping general FIB owned-state routes outside the \
             signature-matched table set"
        );
    }
    let mut owned = FibOwnedState {
        // The mark is for one start. Replace it even if nothing else changes.
        receipt_pending: kept_on_purpose,
        kept_on_purpose: false,
        routes: route_sink.rows,
        in_flight: in_flight_sink.rows,
        transition_tables: Vec::new(),
        transition_empty: false,
        recovery,
    };
    let allowed_tables: BTreeSet<FibTableKey> = valid_tables
        .iter()
        .copied()
        .chain(withdraw_tables.keys().copied())
        .collect();
    delta_receipt::apply_loaded(config, &base_generation, &allowed_tables, &mut owned);
    if kept_on_purpose {
        FibRoute::rename_tables(
            owned
                .routes
                .values_mut()
                .chain(owned.in_flight.values_mut()),
            &indexed_tables(config),
        );
    }
    let pending_withdraw_tables: Vec<FibTableConfig> = withdraw_tables
        .into_iter()
        .filter(|(table_key, _)| {
            owned
                .routes
                .keys()
                .chain(owned.in_flight.keys())
                .any(|key| key.table_key() == *table_key)
        })
        .map(|(_, signature)| FibTableConfig::from(signature.clone()))
        .collect();
    if !pending_withdraw_tables.is_empty() {
        let mut kept_keys: BTreeSet<FibTableKey> = pending_withdraw_tables
            .iter()
            .map(|table| FibTableKey {
                table_id: table.table_id,
                metric: table.metric,
            })
            .collect();
        owned.transition_tables = pending_withdraw_tables;
        // Keep shared valid signatures alongside any retained withdraw table so
        // a subsequent persist never reduces a shared table to one generation
        // only (which would make a later offline removal withdraw it), and
        // prefer the non-booted generation's signature when the shared table
        // changed between generations so restarting under the other config
        // still recognizes it.
        for &key in &valid_tables {
            if !persisted_keys.contains(&key)
                || !transition_keys.contains(&key)
                || !kept_keys.insert(key)
            {
                continue;
            }
            let current = current_by_key.get(&key);
            let other = generations()
                .find(|signature| {
                    signature.key() == key
                        && current.is_none_or(|current| !current.same_table(signature))
                })
                .or_else(|| generations().find(|signature| signature.key() == key));
            if let Some(signature) = other {
                owned
                    .transition_tables
                    .push(FibTableConfig::from(signature.clone()));
            }
        }
    }
    if !owned.routes.is_empty() {
        info!(
            path = %path.display(),
            routes = owned.routes.len(),
            "loaded persisted general FIB owned-state"
        );
    }
    owned
}

/// A prepared restart leaves the routes in the kernel. Say so in the receipt:
/// the operator may have edited a table for the next start, and a changed
/// signature alone would leave its rows without an owner.
fn keep_for_next_start(config: &FibRuntimeConfig, owned: &mut FibOwnedState, metrics: &BgpMetrics) {
    if owned.routes.is_empty() && owned.in_flight.is_empty() && !owned.receipt_pending {
        return;
    }
    owned.kept_on_purpose = true;
    if persist_owned_state(config, owned, metrics).is_err() {
        warn!(
            "could not mark the general FIB routes as kept; the next start takes them over only in tables with unchanged settings"
        );
    }
}

fn persist_owned_state(
    config: &FibRuntimeConfig,
    owned: &FibOwnedState,
    metrics: &BgpMetrics,
) -> Result<(), AtomicPublishError> {
    let Some(path) = &config.owned_state_path else {
        return Ok(());
    };
    let base_generation = uuid::Uuid::new_v4().simple().to_string();
    let result = write_owned_state_at(
        path,
        config
            .owned_state_directory
            .as_deref()
            .map(|directory| &directory.file),
        &config.tables,
        owned,
        &base_generation,
    );
    match result {
        Ok(()) => {
            delta_receipt::retire_after_base(config);
            Ok(())
        }
        Err(e) => {
            metrics.record_fib_owned_state_persist_failure();
            warn!(
                path = %path.display(),
                error = %e,
                "failed to persist general FIB owned-state"
            );
            Err(e)
        }
    }
}

fn quarantine_owned_state_file(config: &FibRuntimeConfig, reason: &'static str) {
    let Some(path) = &config.owned_state_path else {
        return;
    };
    let stale_path = stale_owned_state_path(path);
    let result = if let Some(directory) = &config.owned_state_directory {
        nix::fcntl::renameat(
            &directory.file,
            path.file_name().expect("owned state name"),
            &directory.file,
            stale_path.file_name().expect("stale state name"),
        )
        .map_err(io::Error::from)
    } else {
        std::fs::rename(path, &stale_path)
    };
    if let Err(e) = result {
        warn!(
            path = %path.display(),
            stale_path = %stale_path.display(),
            reason,
            error = %e,
            "failed to quarantine stale general FIB owned-state"
        );
    } else {
        warn!(
            path = %path.display(),
            stale_path = %stale_path.display(),
            reason,
            "quarantined stale general FIB owned-state"
        );
        delta_receipt::discard_unusable_base(config, reason);
    }
}

/// Preserve a `.stale` copy of the owned-state file as operator
/// evidence while leaving the original in place. Used for the
/// per-table signature mismatch, where part of the file is still live
/// state — contrast [`quarantine_owned_state_file`], which renames a
/// file this build cannot use at all (unsupported version).
fn preserve_stale_owned_state_copy(
    config: &FibRuntimeConfig,
    source: &mut (impl std::io::Read + std::io::Seek),
    reason: &'static str,
) {
    let Some(path) = &config.owned_state_path else {
        return;
    };
    let stale_path = stale_owned_state_path(path);
    let copy = |file: &mut std::fs::File| {
        source.rewind()?;
        std::io::copy(source, file).map(|_| ())
    };
    let result = if let Some(directory) = &config.owned_state_directory {
        crate::confirm_journal::write_state_at_with(&directory.file, &stale_path, true, copy)
    } else {
        crate::confirm_journal::write_state_atomic_with(&stale_path, copy)
    };
    if let Err(e) = result {
        warn!(
            path = %path.display(),
            stale_path = %stale_path.display(),
            reason,
            error = %e,
            "failed to preserve stale general FIB owned-state copy"
        );
    } else {
        warn!(
            path = %path.display(),
            stale_path = %stale_path.display(),
            reason,
            "preserved stale general FIB owned-state copy"
        );
    }
}

#[cfg(test)]
thread_local! { static OWNED_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// Open the owned-state receipt only if it is a regular file owned by this
/// user and not group- or world-writable. It decides which kernel routes the
/// daemon may replace or delete, so a symlink, a FIFO, or a file another user
/// could have written is refused rather than trusted.
fn open_owned_state_file(
    path: &Path,
    directory: Option<&std::fs::File>,
    writable: bool,
) -> io::Result<std::fs::File> {
    use nix::fcntl::OFlag;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = if let Some(directory) = directory {
        std::fs::File::from(
            nix::fcntl::openat(
                directory,
                path.file_name()
                    .ok_or_else(|| io::Error::other("owned state has no name"))?,
                (if writable {
                    OFlag::O_RDWR
                } else {
                    OFlag::O_RDONLY
                }) | OFlag::O_NOFOLLOW
                    | OFlag::O_NONBLOCK
                    | OFlag::O_CLOEXEC,
                nix::sys::stat::Mode::empty(),
            )
            .map_err(io::Error::from)?,
        )
    } else {
        std::fs::OpenOptions::new()
            .read(true)
            .write(writable)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "owned-state file is not a regular file owned by the daemon user and private to it",
        ));
    }
    Ok(file)
}

fn stale_owned_state_path(path: &Path) -> PathBuf {
    path.with_extension("json.stale")
}

#[cfg(test)]
fn write_owned_state(
    path: &Path,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
) -> Result<(), AtomicPublishError> {
    write_owned_state_at(path, None, tables, owned, "")
}

/// Bound on the buffer between the JSON serializer and the staged state file.
/// Rows are serialized one at a time and flushed in this size, so a full
/// table's owned-state file never gets a second, file-sized in-memory copy.
const OWNED_STATE_WRITE_BUFFER_BYTES: usize = 64 * 1024;

// Test-only: what this thread reads as the boot ID. An empty text is none.
#[cfg(test)]
thread_local! { static BOOT_ID: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) }; }

fn current_boot_id() -> Option<String> {
    #[cfg(test)]
    if let Some(text) = BOOT_ID.get() {
        return crate::gr_restart_marker::canonical_boot_id(text).ok();
    }
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    crate::gr_restart_marker::canonical_boot_id(value.trim()).ok()
}

fn write_owned_state_json(
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    base_generation: &str,
    writer: &mut impl io::Write,
) -> Result<(), serde_json::Error> {
    // Include old values during rollback and withdrawal, even if every
    // configured table has already reverted to BGP.
    let explicit_protocol = tables.iter().any(|t| t.protocol != DEFAULT_FIB_PROTOCOL)
        || owned
            .routes
            .values()
            .chain(owned.in_flight.values())
            .any(|r| r.protocol != DEFAULT_FIB_PROTOCOL);
    let persisted = PersistedFibOwnedState {
        version: if explicit_protocol {
            PROTOCOL_STATE_VERSION
        } else {
            OWNED_STATE_VERSION
        },
        base_generation: base_generation.to_string(),
        tables: table_signatures(tables),
        routes: LiveRows {
            rows: &owned.routes,
            explicit_protocol,
        },
        in_flight: LiveRows {
            rows: &owned.in_flight,
            explicit_protocol,
        },
        transition_tables: table_signatures(&owned.transition_tables),
        transition_empty: owned.transition_empty,
        boot_id: current_boot_id(),
        recovery: owned.recovery,
        kept_on_purpose: owned.kept_on_purpose,
    };
    serde_json::to_writer(writer, &persisted)
}

/// In-memory encoding for the state-file fuzz target's round-trip fixture.
/// Production persistence streams directly into the staged file instead.
#[cfg(any(test, feature = "bench-internals"))]
#[allow(
    dead_code,
    reason = "called from the fuzz harness built from the library target"
)]
pub(crate) fn encode_owned_state(
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    write_owned_state_json(tables, owned, "", &mut bytes)
        .map_err(|e| format!("serialize owned-state: {e}"))?;
    Ok(bytes)
}

fn write_buffered_receipt(
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    base_generation: &str,
    file: impl io::Write,
) -> io::Result<()> {
    use std::io::Write as _;
    let mut writer = io::BufWriter::with_capacity(OWNED_STATE_WRITE_BUFFER_BYTES, file);
    write_owned_state_json(tables, owned, base_generation, &mut writer).map_err(|error| {
        let message = format!("serialize owned-state: {error}");
        match error.io_error_kind() {
            Some(kind) => io::Error::new(kind, message),
            None => io::Error::other(message),
        }
    })?;
    writer.flush()
}
fn write_owned_state_at(
    path: &Path,
    directory: Option<&std::fs::File>,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    base_generation: &str,
) -> Result<(), AtomicPublishError> {
    if directory.is_none()
        && let Some(parent) = path.parent()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            AtomicPublishError::NotPublished(io::Error::other(format!("create state dir: {e}")))
        })?;
    }
    let write =
        |file: &mut std::fs::File| write_buffered_receipt(tables, owned, base_generation, file);
    if let Some(directory) = directory {
        crate::confirm_journal::write_state_at_with(directory, path, true, write)
    } else {
        crate::confirm_journal::write_state_atomic_with(path, write)
    }
}

fn table_signatures(tables: &[FibTableConfig]) -> Vec<PersistedFibTableSignature> {
    tables
        .iter()
        .map(PersistedFibTableSignature::from)
        .collect()
}

fn op_action(op: &FibOp) -> &'static str {
    match op {
        FibOp::Add(_) => "install",
        FibOp::Adopt(_) => "adopt",
        FibOp::Replace { .. } => "replace",
        FibOp::Remove(_) => "remove",
        FibOp::Forget(_) => "forget",
    }
}

fn op_route(op: &FibOp) -> &FibRoute {
    match op {
        FibOp::Add(route) | FibOp::Adopt(route) | FibOp::Remove(route) => route,
        FibOp::Forget(_) => unreachable!("forget handled before kernel apply"),
        FibOp::Replace { desired, .. } => desired,
    }
}

fn drop_reason(drop: &FibDrop) -> &'static str {
    match drop {
        FibDrop::NextHopFamilyUnsupported { .. } => "next_hop_family_unsupported",
        FibDrop::LinkLocalNextHopScopeMissing { .. } => "link_local_next_hop_scope_missing",
        FibDrop::NextHopUnspecified { .. } => "next_hop_unspecified",
        FibDrop::ForeignRouteExists { .. } => "foreign_route_exists",
        FibDrop::OwnedRouteDrifted { .. } => "owned_route_drifted",
        FibDrop::PeerNotAllowed { .. } => "peer_not_allowed",
        FibDrop::PolicyDenied { .. } => "policy_denied",
        FibDrop::DefaultRouteNotAllowed { .. } => "default_route_not_allowed",
        FibDrop::KeptOut { why, .. } => match why {
            KeptOut::Foreign(_) => "foreign_route_exists",
            KeptOut::CoversOwn(_) => "covers_neighbor_or_next_hop",
            KeptOut::SourceMissing(_) => "preferred_source_missing",
        },
        FibDrop::RouteLimitExceeded { .. } => "route_limit_exceeded",
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered stream for drops, installed rows, and unresolved holds"
)]
fn build_statuses<'a>(
    tables_by_key: &'a BTreeMap<FibTableKey, &'a FibTableConfig>,
    intent: &'a FibIntent,
    owned: &'a FibOwnedState,
    unresolved: &'a UnresolvedHolds,
    plan: &'a FibPlan,
    failed_keys: &'a BTreeSet<FibRouteKey>,
    previous: &'a FibStatusRows,
) -> impl Iterator<Item = FibRuntimeStatus> + 'a {
    let table_labels: Arc<BTreeMap<FibTableKey, FibStatusText>> = Arc::new(
        tables_by_key
            .iter()
            .map(|(key, table)| (*key, FibStatusText::new(&table.name)))
            .collect(),
    );
    let dropped_keys = plan
        .drops
        .iter()
        .filter_map(|drop| match drop {
            FibDrop::ForeignRouteExists { key } => Some(*key),
            FibDrop::OwnedRouteDrifted { route } | FibDrop::KeptOut { route, .. } => {
                Some(route.key)
            }
            FibDrop::NextHopFamilyUnsupported { .. }
            | FibDrop::LinkLocalNextHopScopeMissing { .. }
            | FibDrop::NextHopUnspecified { .. }
            | FibDrop::PeerNotAllowed { .. }
            | FibDrop::PolicyDenied { .. }
            | FibDrop::DefaultRouteNotAllowed { .. }
            | FibDrop::RouteLimitExceeded { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let owned_reason = FibStatusText::new(OWNED_REASON);
    let hold_reason = FibStatusText::new(RESTART_HOLD_REASON);
    let unresolved_reason = FibStatusText::new("next_hop_unresolved");

    let drops = {
        let labels = Arc::clone(&table_labels);
        let mut drop_reasons = BTreeMap::new();
        let mut devices = BTreeMap::new();
        plan.drops.iter().map(move |drop| {
            status_for_drop(
                tables_by_key,
                labels.as_ref(),
                &mut drop_reasons,
                &mut devices,
                intent,
                owned,
                drop,
            )
        })
    };

    let owned_rows = {
        let labels = Arc::clone(&table_labels);
        let mut desired = ordered_lookup(&intent.routes);
        let mut previous_rows = previous
            .iter()
            .filter(|row| row.state == FibRuntimeState::Installed)
            .peekable();
        let mut last_installed: Option<FibRuntimeStatus> = None;
        owned.routes.iter().filter_map(move |(key, route)| {
            if !(route.wanted()
                || desired(key).is_some()
                || intent.retained_keys.contains(key)
                || intent.frozen_tables.contains_key(&key.table_key()))
                || failed_keys.contains(&route.key)
                || unresolved.routes.contains_key(&route.key)
                || dropped_keys.contains(&route.key)
            {
                return None;
            }
            while let Some(previous_row) = previous_rows.peek() {
                if status_route_key(previous_row) < *key {
                    previous_rows.next();
                } else {
                    break;
                }
            }
            let reused = if previous_rows
                .peek()
                .is_some_and(|row| status_route_key(row) == *key)
            {
                let previous_row = previous_rows.next().expect("peeked");
                matches_installed(previous_row, route, owned).then(|| previous_row.clone())
            } else {
                None
            };
            let row = reused.unwrap_or_else(|| {
                let shared_value = last_installed
                    .as_ref()
                    .filter(|row| matches_installed(row, route, owned))
                    .map(|row| Arc::clone(row.shared_value()));
                if let Some(shared_value) = shared_value {
                    FibRuntimeStatus::with_shared_value(route.key.prefix, shared_value)
                } else {
                    status_for_route_in(
                        route,
                        shared_table_name(&route.table_name, key.table_key(), labels.as_ref()),
                        FibRuntimeState::Installed,
                        if owned.awaits_best(route) {
                            hold_reason.clone()
                        } else {
                            owned_reason.clone()
                        },
                    )
                }
            });
            last_installed = Some(row.clone());
            Some(row)
        })
    };

    let unresolved_rows = {
        let labels = Arc::clone(&table_labels);
        let mut previous_rows = previous
            .iter()
            .filter(|row| row.state == FibRuntimeState::Unresolved)
            .peekable();
        let reason = unresolved_reason;
        unresolved.routes.values().map(move |held| {
            let route = &held.route;
            let key = route.key;
            while let Some(previous_row) = previous_rows.peek() {
                if status_route_key(previous_row) < key {
                    previous_rows.next();
                } else {
                    break;
                }
            }
            let reused = if previous_rows
                .peek()
                .is_some_and(|row| status_route_key(row) == key)
            {
                let previous_row = previous_rows.next().expect("peeked");
                matches_unresolved(previous_row, route).then(|| previous_row.clone())
            } else {
                None
            };
            reused.unwrap_or_else(|| {
                status_for_route_in(
                    route,
                    shared_table_name(&route.table_name, key.table_key(), labels.as_ref()),
                    FibRuntimeState::Unresolved,
                    reason.clone(),
                )
            })
        })
    };

    drops.chain(owned_rows).chain(unresolved_rows).chain(
        unresolved
            .resolution
            .blocked
            .iter()
            .filter(|(key, _)| !failed_keys.contains(key) && !owned.routes.contains_key(key))
            .map(|(_, row)| row.clone()),
    )
}

fn status_route_key(status: &FibRuntimeStatus) -> FibRouteKey {
    FibRouteKey {
        table_id: status.table_id,
        metric: status.metric,
        prefix: status.prefix,
    }
}

fn matches_route_status(
    status: &FibRuntimeStatus,
    route: &FibRoute,
    state: FibRuntimeState,
    reason: &str,
) -> bool {
    if status.state != state
        || status.reason.as_str() != reason
        || status.sampling.is_some()
        || status.table_name.as_str() != route.table_name
        || status.table_id != route.key.table_id
        || status.metric != route.key.metric
        || status.protocol != route.protocol
        || status.next_hop != Some(route.target.primary())
        || status.peer != Some(route.peer)
        || status.peer_scope != route.peer_scope
    {
        return false;
    }
    let rendered = status.next_hops.as_slice();
    let desired = &route.target.next_hops;
    rendered.len() == desired.len()
        && rendered
            .iter()
            .zip(desired)
            .all(|(next_hop, route_hop)| *next_hop == route_hop.addr)
}

const OWNED_REASON: &str = "owned";
/// Installed, but only because a restart still waits for a best path.
const RESTART_HOLD_REASON: &str = "restart_hold";

fn installed_reason(route: &FibRoute, owned: &FibOwnedState) -> &'static str {
    if owned.awaits_best(route) {
        RESTART_HOLD_REASON
    } else {
        OWNED_REASON
    }
}

fn matches_installed(status: &FibRuntimeStatus, route: &FibRoute, owned: &FibOwnedState) -> bool {
    matches_route_status(
        status,
        route,
        FibRuntimeState::Installed,
        installed_reason(route, owned),
    )
}

fn matches_unresolved(status: &FibRuntimeStatus, route: &FibRoute) -> bool {
    matches_route_status(
        status,
        route,
        FibRuntimeState::Unresolved,
        "next_hop_unresolved",
    )
}

fn shared_table_name(
    table_name: &str,
    table_key: FibTableKey,
    table_labels: &BTreeMap<FibTableKey, FibStatusText>,
) -> FibStatusText {
    match table_labels.get(&table_key) {
        Some(label) if label.as_str() == table_name => label.clone(),
        _ => FibStatusText::new(table_name),
    }
}

fn shared_reason(
    reasons: &mut BTreeMap<&'static str, FibStatusText>,
    reason: &'static str,
) -> FibStatusText {
    reasons
        .entry(reason)
        .or_insert_with(|| FibStatusText::new(reason))
        .clone()
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per FibDrop variant maps the drop to its status row"
)]
fn status_for_drop(
    tables_by_key: &BTreeMap<FibTableKey, &FibTableConfig>,
    table_labels: &BTreeMap<FibTableKey, FibStatusText>,
    drop_reasons: &mut BTreeMap<&'static str, FibStatusText>,
    devices: &mut BTreeMap<u32, String>,
    intent: &FibIntent,
    owned: &FibOwnedState,
    drop: &FibDrop,
) -> FibRuntimeStatus {
    let protocol = |key: FibTableKey| {
        tables_by_key
            .get(&key)
            .map_or(DEFAULT_FIB_PROTOCOL, |t| t.protocol)
    };
    match drop {
        FibDrop::NextHopFamilyUnsupported {
            table_name,
            table_key,
            prefix,
            next_hop,
            sampling,
        } => status_for_next_hop_drop(
            shared_table_name(table_name, *table_key, table_labels),
            *table_key,
            protocol(*table_key),
            *prefix,
            *next_hop,
            shared_reason(drop_reasons, "next_hop_family_unsupported"),
            sampling,
        ),
        FibDrop::LinkLocalNextHopScopeMissing {
            table_name,
            table_key,
            prefix,
            next_hop,
            sampling,
        } => status_for_next_hop_drop(
            shared_table_name(table_name, *table_key, table_labels),
            *table_key,
            protocol(*table_key),
            *prefix,
            *next_hop,
            shared_reason(drop_reasons, "link_local_next_hop_scope_missing"),
            sampling,
        ),
        FibDrop::NextHopUnspecified {
            table_name,
            table_key,
            prefix,
            next_hop,
            sampling,
        } => status_for_next_hop_drop(
            shared_table_name(table_name, *table_key, table_labels),
            *table_key,
            protocol(*table_key),
            *prefix,
            *next_hop,
            shared_reason(drop_reasons, "next_hop_unspecified"),
            sampling,
        ),
        FibDrop::ForeignRouteExists { key } => {
            let reason = shared_reason(drop_reasons, "foreign_route_exists");
            let route = intent.routes.get(key).or_else(|| owned.routes.get(key));
            if let Some(route) = route {
                let table_name =
                    shared_table_name(&route.table_name, route.key.table_key(), table_labels);
                status_for_route_in(route, table_name, FibRuntimeState::Rejected, reason)
            } else {
                FibRuntimeStatus::new(
                    key.prefix,
                    FibStatusValue {
                        table_name: table_name_for_key(tables_by_key, table_labels, *key),
                        table_id: key.table_id,
                        metric: key.metric,
                        protocol: protocol(key.table_key()),
                        next_hop: None,
                        next_hops: FibNextHops::None,
                        peer: None,
                        peer_scope: AspaContextId::DEFAULT,
                        state: FibRuntimeState::Rejected,
                        reason,
                        sampling: None,
                        detail: None,
                    },
                )
            }
        }
        FibDrop::KeptOut { route, why } => {
            let table_name =
                shared_table_name(&route.table_name, route.key.table_key(), table_labels);
            let reason = shared_reason(drop_reasons, drop_reason(drop));
            let mut status =
                status_for_route_in(route, table_name, FibRuntimeState::Rejected, reason);
            status.detail = Some(
                match why {
                    KeptOut::Foreign(row) if row.metric == route.key.metric => format!(
                        "{}; {}",
                        describe_foreign_row(row, devices),
                        reserved_metric(row.metric)
                    ),
                    KeptOut::Foreign(row) => describe_foreign_row(row, devices),
                    KeptOut::CoversOwn(addr) | KeptOut::SourceMissing(addr) => addr.to_string(),
                }
                .into(),
            );
            status
        }
        FibDrop::OwnedRouteDrifted { route } => {
            let table_name =
                shared_table_name(&route.table_name, route.key.table_key(), table_labels);
            let mut status = status_for_route_in(
                route,
                table_name,
                FibRuntimeState::Rejected,
                shared_reason(drop_reasons, "owned_route_drifted"),
            );
            status.detail = Some(reserved_metric(route.key.metric).into());
            status
        }
        FibDrop::PolicyDenied {
            table_name,
            table_key,
            prefix,
            peer,
            peer_scope,
            sampling,
        }
        | FibDrop::DefaultRouteNotAllowed {
            table_name,
            table_key,
            prefix,
            peer,
            peer_scope,
            sampling,
        }
        | FibDrop::PeerNotAllowed {
            table_name,
            table_key,
            prefix,
            peer,
            peer_scope,
            sampling,
        } => FibRuntimeStatus::new(
            *prefix,
            FibStatusValue {
                table_name: shared_table_name(table_name, *table_key, table_labels),
                table_id: table_key.table_id,
                metric: table_key.metric,
                protocol: protocol(*table_key),
                next_hop: None,
                next_hops: FibNextHops::None,
                peer: Some(*peer),
                peer_scope: *peer_scope,
                state: FibRuntimeState::Rejected,
                reason: shared_reason(drop_reasons, drop_reason(drop)),
                sampling: filter_drop_sampling(sampling),
                detail: None,
            },
        ),
        FibDrop::RouteLimitExceeded {
            table_name,
            key,
            next_hop,
            peer,
            peer_scope,
            ..
        } => FibRuntimeStatus::new(
            key.prefix,
            FibStatusValue {
                table_name: shared_table_name(table_name, key.table_key(), table_labels),
                table_id: key.table_id,
                metric: key.metric,
                protocol: protocol(key.table_key()),
                next_hop: Some(*next_hop),
                next_hops: FibNextHops::Single(*next_hop),
                peer: Some(*peer),
                peer_scope: *peer_scope,
                state: FibRuntimeState::Rejected,
                reason: shared_reason(drop_reasons, "route_limit_exceeded"),
                sampling: route_limit_sampling(drop),
                detail: None,
            },
        ),
    }
}

fn status_for_next_hop_drop(
    table_name: FibStatusText,
    table_key: FibTableKey,
    protocol: u8,
    prefix: Prefix,
    next_hop: IpAddr,
    reason: FibStatusText,
    sampling: &FibDropSampling,
) -> FibRuntimeStatus {
    FibRuntimeStatus::new(
        prefix,
        FibStatusValue {
            table_name,
            table_id: table_key.table_id,
            protocol,
            metric: table_key.metric,
            next_hop: Some(next_hop),
            next_hops: FibNextHops::Single(next_hop),
            peer: None,
            peer_scope: AspaContextId::DEFAULT,
            state: FibRuntimeState::Rejected,
            reason,
            sampling: filter_drop_sampling(sampling),
            detail: None,
        },
    )
}

fn filter_drop_sampling(sampling: &FibDropSampling) -> Option<Box<FibRuntimeSampling>> {
    if sampling.suppressed_rows == 0 {
        return None;
    }
    Some(Box::new(FibRuntimeSampling {
        sampled_rows: sampling.sampled_rows,
        suppressed_rows: sampling.suppressed_rows,
        total_rows: sampling.total_rows,
        max_routes: 0,
        sample_limit: sampling.sample_limit,
    }))
}

fn route_limit_sampling(drop: &FibDrop) -> Option<Box<FibRuntimeSampling>> {
    let FibDrop::RouteLimitExceeded {
        limit,
        sampled_rows,
        suppressed_rows,
        total_rows,
        sample_limit,
        ..
    } = drop
    else {
        return None;
    };
    Some(Box::new(FibRuntimeSampling {
        sampled_rows: *sampled_rows,
        suppressed_rows: *suppressed_rows,
        total_rows: *total_rows,
        max_routes: *limit,
        sample_limit: *sample_limit,
    }))
}

fn table_name_for_key(
    tables_by_key: &BTreeMap<FibTableKey, &FibTableConfig>,
    table_labels: &BTreeMap<FibTableKey, FibStatusText>,
    key: FibRouteKey,
) -> FibStatusText {
    tables_by_key.get(&key.table_key()).map_or_else(
        || FibStatusText::from(format!("table-{}", key.table_id)),
        |table| shared_table_name(&table.name, key.table_key(), table_labels),
    )
}

fn failed_dump_statuses<'a>(
    intent: &'a FibIntent,
    owned: &'a FibOwnedState,
    error: &str,
) -> impl Iterator<Item = FibRuntimeStatus> + 'a {
    let reason = FibStatusText::from(format!("dump_failed:{error}"));
    let mut labels = BTreeMap::new();
    // Report a desired value once, even if the previous receipt differs.
    // A shutdown drain has no intent and reports every receipt.
    owned
        .routes
        .iter()
        .filter(|(key, _)| !intent.routes.contains_key(key))
        .map(|(_, route)| route)
        .chain(intent.routes.values())
        .map(move |route| {
            let label = labels
                .entry(route.table_name.as_str())
                .or_insert_with(|| FibStatusText::new(&route.table_name));
            status_for_route_in(
                route,
                label.clone(),
                FibRuntimeState::Failed,
                reason.clone(),
            )
        })
}

fn route_value(
    route: &FibRoute,
    table_name: FibStatusText,
    state: FibRuntimeState,
    reason: impl Into<FibStatusText>,
) -> FibStatusValue {
    FibStatusValue {
        table_name,
        table_id: route.key.table_id,
        protocol: route.protocol,
        metric: route.key.metric,
        next_hop: Some(route.target.primary()),
        next_hops: next_hops_for_route(route),
        peer: Some(route.peer),
        peer_scope: route.peer_scope,
        state,
        reason: reason.into(),
        sampling: None,
        detail: None,
    }
}

fn status_for_route_in(
    route: &FibRoute,
    table_name: FibStatusText,
    state: FibRuntimeState,
    reason: impl Into<FibStatusText>,
) -> FibRuntimeStatus {
    FibRuntimeStatus::new(
        route.key.prefix,
        route_value(route, table_name, state, reason),
    )
}

fn next_hops_for_route(route: &FibRoute) -> FibNextHops {
    match route.target.next_hops.as_slice() {
        [] => FibNextHops::None,
        [only] => FibNextHops::Single(only.addr),
        next_hops => FibNextHops::Multi(Arc::from(
            next_hops
                .iter()
                .map(|next_hop| next_hop.addr)
                .collect::<Vec<_>>(),
        )),
    }
}

fn status_for_route(
    route: &FibRoute,
    state: FibRuntimeState,
    reason: impl Into<FibStatusText>,
) -> FibRuntimeStatus {
    status_for_route_in(route, FibStatusText::new(&route.table_name), state, reason)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FibApplyError {
    Unresolved,
    /// The request may have reached the kernel, but no confirmation arrived
    /// (deadline, closed or reset request connection). Never a success.
    Unknown(String),
    Other(String),
}

impl std::fmt::Display for FibApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved => f.write_str("next hop unresolved"),
            Self::Unknown(reason) | Self::Other(reason) => f.write_str(reason),
        }
    }
}

/// A normal pass compares rows as they arrive. Shutdown still needs to
/// enumerate the rows it can delete. A settling reread can only replace
/// observations for the sorted keys that were ambiguous on the first read.
#[derive(Clone, Copy)]
enum DumpScope<'a> {
    Full,
    Compare(&'a FibOwnedState, &'a FibIntent),
    Retry(&'a [FibRouteKey]),
}

trait UnicastFib {
    fn delta_current(&mut self) -> bool {
        false
    }

    fn worker_progress(&self) -> &WorkerProgress;

    fn dump<'a>(
        &'a mut self,
        tables: &'a [FibTableConfig],
        scope: DumpScope<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<FibKernelSnapshot, String>> + Send + 'a>>;

    fn apply<'a>(
        &'a mut self,
        op: &'a FibOp,
    ) -> Pin<Box<dyn Future<Output = Result<(), FibApplyError>> + Send + 'a>>;

    /// Take or release the right to write to the main table of this network
    /// namespace, which only one rustbgpd has at a time.
    fn hold_main(&mut self, _wanted: bool) -> Result<(), String> {
        Ok(())
    }

    /// Called once after an apply request exceeded its deadline, before the
    /// pass stops issuing kernel ops. The backend may discard connection
    /// state whose pending reply can no longer be matched; the default
    /// (fakes, non-Linux) has nothing to discard.
    fn reset_after_timeout(&mut self) {}

    /// Take the kernel route-change notification stream, if the
    /// backing can surface one. Called once at actor startup; `None`
    /// (fakes, non-Linux, subscription unavailable) leaves kernel-side
    /// drift repair to the periodic reconcile backstop.
    fn take_kernel_route_events(&mut self) -> Option<mpsc::Receiver<KernelRouteEvent>> {
        None
    }
}

/// Ceiling on one route-dump request (a family or table). Dumps run after the
/// planning-deadline check and are not covered by it, so each request needs
/// its own bound or a dead reply stalls the actor.
#[cfg(target_os = "linux")]
const NETLINK_DUMP_REQUEST_TIMEOUT: Duration = PLANNING_TIMEOUT;

#[cfg(target_os = "linux")]
struct LinuxUnicastFib {
    absence: crate::kernel_route_notify::absence::Retry,
    continuity: Option<continuity::Continuity>,
    progress: WorkerProgress,
    /// Programming socket: route writes and dumps. Kept separate from the
    /// multicast notification socket so route-event storms on the host cannot
    /// fill the receive buffer that carries this socket's unicast ACKs.
    requests: Option<crate::netlink_request::RequestSocket>,
    kernel_route_events: Option<mpsc::Receiver<KernelRouteEvent>>,
    route_dump_capability: RouteDumpCapability,
    /// Held while this process may write to the main table.
    main_hold: Option<std::os::unix::net::UnixListener>,
    /// The preferred source of each table and family, as of the last full
    /// read. `None`: the setting is gone, and its source is being taken out of
    /// the routes. Where there is no entry, the source is left alone.
    sources: BTreeMap<(FibTableKey, bool), Option<IpAddr>>,
    /// The VRF device whose table this writes, `None` for the global tables.
    vrf_device: Option<String>,
}

/// Name of the abstract socket that stands for the main table. Linux keeps
/// these names per network namespace, like the table itself, and frees them
/// with the process. Nothing is sent over it.
#[cfg(target_os = "linux")]
const MAIN_HOLD_NAME: &str = "rustbgpd-main-table";

#[cfg(target_os = "linux")]
impl LinuxUnicastFib {
    fn connect(metrics: BgpMetrics) -> Result<Self, String> {
        let (requests, route_dump_capability) = crate::netlink_request::RequestSocket::connect(
            rustbgpd_telemetry::metrics::NetlinkSubscriber::GeneralFib.as_str(),
            true,
        )?;
        let kernel_route_events = match crate::kernel_route_notify::subscribe_kernel_route_events(
            rustbgpd_telemetry::metrics::NetlinkSubscriber::GeneralFib,
            metrics,
        ) {
            Ok(events) => Some(events),
            Err(error) => {
                warn!(
                    error = %error,
                    "kernel route-event subscription failed; kernel-side drift repair \
                     degrades to the periodic reconcile backstop"
                );
                None
            }
        };
        Ok(Self {
            absence: crate::kernel_route_notify::absence::Retry::default(),
            continuity: None,
            progress: WorkerProgress::default(),
            requests: Some(requests),
            kernel_route_events,
            route_dump_capability,
            main_hold: None,
            sources: BTreeMap::new(),
            vrf_device: None,
        })
    }

    /// Clone the programming socket's handle, opening a fresh connection when
    /// the previous one was retired. A retired bundle is dropped together with
    /// its driver so a request whose reply can never be matched does not
    /// accumulate.
    fn request_handle(&mut self) -> Result<(rtnetlink::Handle, RouteDumpCapability), String> {
        if self.requests.is_none() {
            let (requests, capability) = crate::netlink_request::RequestSocket::connect(
                rustbgpd_telemetry::metrics::NetlinkSubscriber::GeneralFib.as_str(),
                true,
            )?;
            self.requests = Some(requests);
            self.route_dump_capability = capability;
            debug!("opened general FIB netlink request socket");
        }
        let requests = self
            .requests
            .as_ref()
            .expect("request socket was just opened");
        Ok((requests.handle().clone(), self.route_dump_capability))
    }

    #[cfg(test)]
    fn test_request_handle(&self) -> &rtnetlink::Handle {
        self.requests
            .as_ref()
            .expect("test request socket is open")
            .handle()
    }

    #[cfg(test)]
    fn for_test(
        requests: Option<crate::netlink_request::RequestSocket>,
        route_dump_capability: RouteDumpCapability,
    ) -> Self {
        Self {
            absence: crate::kernel_route_notify::absence::Retry::default(),
            continuity: None,
            progress: WorkerProgress::default(),
            requests,
            kernel_route_events: None,
            route_dump_capability,
            main_hold: None,
            sources: BTreeMap::new(),
            vrf_device: None,
        }
    }
}

#[cfg(target_os = "linux")]
impl UnicastFib for LinuxUnicastFib {
    fn delta_current(&mut self) -> bool {
        if self
            .continuity
            .as_mut()
            .is_some_and(|monitor| monitor.current(None))
        {
            return true;
        }
        self.continuity = None;
        false
    }

    fn worker_progress(&self) -> &WorkerProgress {
        &self.progress
    }

    fn hold_main(&mut self, wanted: bool) -> Result<(), String> {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixListener};
        if !wanted {
            self.main_hold = None;
        } else if self.main_hold.is_none() {
            let hold = SocketAddr::from_abstract_name(MAIN_HOLD_NAME)
                .and_then(|name| UnixListener::bind_addr(&name))
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AddrInUse {
                        format!(
                            "another rustbgpd writes to the main table (254) of this network \
                             namespace; find it with: ss -xlp | grep {MAIN_HOLD_NAME}"
                        )
                    } else {
                        format!("cannot reserve the main table (254): {error}")
                    }
                })?;
            self.main_hold = Some(hold);
        }
        Ok(())
    }

    fn dump<'a>(
        &'a mut self,
        tables: &'a [FibTableConfig],
        scope: DumpScope<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<FibKernelSnapshot, String>> + Send + 'a>> {
        Box::pin(async move {
            let (handle, capability) = self
                .request_handle()
                .map_err(|error| format!("open NETLINK_ROUTE request socket: {error}"))?;
            self.continuity = if matches!(scope, DumpScope::Compare(..)) {
                continuity::Continuity::subscribe(tables)
                    .map_err(|error| debug!(%error, "FIB continuity subscription unavailable"))
                    .ok()
            } else {
                None
            };
            if matches!(scope, DumpScope::Compare(..)) {
                self.sources = (tables.iter())
                    .flat_map(|table| [(table, true), (table, false)])
                    .filter_map(|(table, v4)| {
                        let key = FibTableKey {
                            table_id: table.table_id,
                            metric: table.metric,
                        };
                        let source = table.preferred_source(v4);
                        (source.is_some() || self.sources.contains_key(&(key, v4)))
                            .then_some(((key, v4), source))
                    })
                    .collect();
            }
            let sources = &mut self.sources;
            let read = async {
                let mut result = dump_configured_routes(&handle, tables, capability, scope).await;
                if let Ok(snapshot) = &mut result {
                    (snapshot.wrong_source).retain(|key| sources.contains_key(&key.table_family()));
                    if let DumpScope::Compare(owned, _) = scope
                        && sources.values().any(Option::is_none)
                    {
                        let left = snapshot.sources_unsure(owned);
                        sources.retain(|key, source| source.is_some() || left.contains(key));
                    }
                }
                if matches!(&result, Err(error) if error.retires_socket()) {
                    self.requests = None;
                }
                result.map_err(|error| error.to_string())
            };
            let result = if let DumpScope::Retry(keys) = scope
                && keys.iter().any(|k| matches!(k.prefix, Prefix::V6(_)))
            {
                let watched = |id| {
                    keys[keys.partition_point(|k| k.table_id < id)..]
                        .iter()
                        .take_while(|k| k.table_id == id)
                        .any(|k| matches!(k.prefix, Prefix::V6(_)))
                };
                self.absence.read(watched, read).await
            } else {
                read.await
            };
            if !matches!(&result, Ok(snapshot) if !snapshot.untracked && snapshot.aliases.is_empty() && snapshot.nexthop_object_rows.is_empty() && snapshot.reordered_multipath.is_empty())
            {
                self.continuity = None;
            }
            result
        })
    }

    fn apply<'a>(
        &'a mut self,
        op: &'a FibOp,
    ) -> Pin<Box<dyn Future<Output = Result<(), FibApplyError>> + Send + 'a>> {
        Box::pin(async move {
            if op_route(op).key.table_id == MAIN_TABLE {
                self.hold_main(true).map_err(FibApplyError::Other)?;
            }
            let (handle, _capability) = self.request_handle().map_err(FibApplyError::Other)?;
            let key = op_route(op).key;
            let source = self.sources.get(&key.table_family()).copied().flatten();
            let interfaces = match (&self.vrf_device, op) {
                (Some(device), FibOp::Add(route) | FibOp::Replace { desired: route, .. }) => {
                    match vrf_next_hop_interfaces(&handle, device, route).await {
                        Ok(Some(interfaces)) => interfaces,
                        Ok(None) => return Err(FibApplyError::Unresolved),
                        Err(error) => {
                            if error.retires_socket() {
                                self.requests = None;
                            }
                            return Err(FibApplyError::Other(error.to_string()));
                        }
                    }
                }
                _ => Vec::new(),
            };
            let outcome = request_route_op(&handle, op, source, &interfaces).await;
            if outcome.retires_socket() {
                self.requests = None;
            }
            let result = apply_outcome(outcome, op);
            if result.is_err()
                || self
                    .continuity
                    .as_mut()
                    .is_some_and(|monitor| !monitor.current(Some(op)))
            {
                self.continuity = None;
            }
            result
        })
    }

    fn reset_after_timeout(&mut self) {
        self.requests = None;
    }

    fn take_kernel_route_events(&mut self) -> Option<mpsc::Receiver<KernelRouteEvent>> {
        self.kernel_route_events.take()
    }
}

/// The one conversion from a request outcome to the actor's apply result.
#[cfg(target_os = "linux")]
fn apply_outcome(outcome: RequestOutcome, op: &FibOp) -> Result<(), FibApplyError> {
    match outcome {
        RequestOutcome::Confirmed => Ok(()),
        RequestOutcome::Rejected(error) => Err(linux_rejected_apply_error(op, &error)),
        RequestOutcome::Build(error) | RequestOutcome::NotSent(error) => {
            Err(FibApplyError::Other(error))
        }
        RequestOutcome::Unconfirmed(reason) => Err(FibApplyError::Unknown(reason)),
    }
}

#[cfg(all(target_os = "linux", test))]
async fn apply_linux_op(handle: &rtnetlink::Handle, op: &FibOp) -> Result<(), FibApplyError> {
    apply_outcome(request_route_op(handle, op, None, &[]).await, op)
}

/// The output interface of each next hop of `route` inside the VRF of `device`.
///
/// Linux looks for a gateway that the VRF's table does not reach in the main
/// table too, and would install the route through an interface outside the VRF.
/// So ask which table answers, accept a directly connected gateway in the
/// route's own table alone, and name its interface in the route. `None` for any
/// other answer: the route waits for the gateway.
#[cfg(target_os = "linux")]
async fn vrf_next_hop_interfaces(
    handle: &rtnetlink::Handle,
    device: &str,
    route: &FibRoute,
) -> Result<Option<Vec<u32>>, DumpError> {
    let Ok(vrf) = nix::net::if_::if_nametoindex(device) else {
        return Ok(None);
    };
    let mut interfaces = Vec::with_capacity(route.target.next_hops.len());
    for next_hop in &route.target.next_hops {
        // The session learned a link-local address on an interface of the VRF,
        // but the interface can have left the VRF since.
        let asked = match next_hop.scope {
            Some(scope) if is_ipv6_link_local(next_hop.addr) => scope.ifindex,
            _ => vrf,
        };
        let table = route.key.table_id;
        let found = connected_gateway_interface(handle, asked, table, next_hop.addr).await?;
        let Some(interface) = found else {
            return Ok(None);
        };
        interfaces.push(interface);
    }
    Ok(Some(interfaces))
}

/// The interface that connects `gateway` in `table`, asked as the device
/// `asked` asks: a VRF device, or an interface for its link-local addresses.
/// `None` when another table answers or none does.
#[cfg(target_os = "linux")]
async fn connected_gateway_interface(
    handle: &rtnetlink::Handle,
    asked: u32,
    table: u32,
    gateway: IpAddr,
) -> Result<Option<u32>, DumpError> {
    use netlink_packet_route::route::RouteFlags;

    let mut flags = RouteFlags::FibMatch;
    if gateway.is_ipv4() {
        // Without it, IPv4 replies always name the main table.
        flags |= RouteFlags::LookupTable;
    }
    let found = lookup_route(handle, gateway, asked, flags).await?;
    Ok(found.and_then(|found| connected_interface(&found, table)))
}

/// The output interface of `found` if it is a connected route of `table`.
#[cfg(target_os = "linux")]
fn connected_interface(
    found: &netlink_packet_route::route::RouteMessage,
    table: u32,
) -> Option<u32> {
    use netlink_packet_route::route::{RouteAttribute, RouteType};

    let mut answered = u32::from(found.header.table);
    let mut interface = None;
    for attribute in &found.attributes {
        match attribute {
            RouteAttribute::Table(id) => answered = *id,
            RouteAttribute::Oif(index) => interface = Some(*index),
            RouteAttribute::Gateway(_) | RouteAttribute::Via(_) | RouteAttribute::MultiPath(_) => {
                return None;
            }
            _ => {}
        }
    }
    interface.filter(|_| answered == table && found.header.kind == RouteType::Unicast)
}

/// Name the output interface of each next hop, in the order of the route's.
#[cfg(target_os = "linux")]
fn pin_next_hop_interfaces(
    message: &mut netlink_packet_route::route::RouteMessage,
    interfaces: &[u32],
) {
    use netlink_packet_route::route::RouteAttribute;

    let hops = message.attributes.iter_mut().find_map(|attribute| {
        if let RouteAttribute::MultiPath(hops) = attribute {
            Some(hops)
        } else {
            None
        }
    });
    if let Some(hops) = hops {
        for (hop, interface) in hops.iter_mut().zip(interfaces) {
            hop.interface_index = *interface;
        }
    } else if let [interface] = interfaces {
        message
            .attributes
            .retain(|attribute| !matches!(attribute, RouteAttribute::Oif(_)));
        message.attributes.push(RouteAttribute::Oif(*interface));
    }
}

/// Build the netlink message for `op`; the shared request path owns the ACK
/// requirement. `interfaces` pins the next hops of a VRF route, and is empty
/// for the global tables, where the kernel finds them.
#[cfg(target_os = "linux")]
async fn request_route_op(
    handle: &rtnetlink::Handle,
    op: &FibOp,
    source: Option<IpAddr>,
    interfaces: &[u32],
) -> RequestOutcome {
    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage,
    };

    // DELROUTE needs the same gateway selector as an install: the first
    // BGP alias need not be the one identified by our receipt.
    let (route, flags, action) = match op {
        FibOp::Add(route) => (route, NLM_F_CREATE | NLM_F_EXCL, "add"),
        FibOp::Replace { desired, .. } => (desired, NLM_F_CREATE | NLM_F_REPLACE, "replace"),
        FibOp::Remove(route) => (route, 0, "del"),
        FibOp::Adopt(_) | FibOp::Forget(_) => return RequestOutcome::Confirmed,
    };
    let mut route = match build_route_message(route) {
        Ok(route) => route,
        Err(error) => return RequestOutcome::Build(error),
    };
    pin_next_hop_interfaces(&mut route, interfaces);
    let delete = matches!(op, FibOp::Remove(_));
    // A delete with a source would miss a row that lost it.
    if let Some(source) = source.filter(|_| !delete) {
        let source = ip_to_route_address(source);
        (route.attributes).push(netlink_packet_route::route::RouteAttribute::PrefSource(
            source,
        ));
    }
    let mut message = NetlinkMessage::from(if delete {
        RouteNetlinkMessage::DelRoute(route)
    } else {
        RouteNetlinkMessage::NewRoute(route)
    });
    message.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;

    crate::netlink_request::request_route_ack(handle, message, action, delete).await
}

#[cfg(target_os = "linux")]
fn linux_rejected_apply_error(op: &FibOp, error: &rtnetlink::Error) -> FibApplyError {
    match op {
        FibOp::Add(_) | FibOp::Replace { .. } => {
            let action = match op {
                FibOp::Add(_) => "add",
                FibOp::Replace { .. } => "replace",
                FibOp::Adopt(_) | FibOp::Remove(_) | FibOp::Forget(_) => {
                    unreachable!("only add/replace reach this arm")
                }
            };
            classify_linux_apply_error(op, error, action)
        }
        FibOp::Remove(_) => FibApplyError::Other(format!("kernel route del: {error}")),
        FibOp::Adopt(_) | FibOp::Forget(_) => {
            unreachable!("metadata-only ops do not send kernel requests")
        }
    }
}

#[cfg(target_os = "linux")]
fn classify_linux_apply_error(op: &FibOp, error: &rtnetlink::Error, action: &str) -> FibApplyError {
    if is_next_hop_unresolved(op, error) {
        FibApplyError::Unresolved
    } else {
        FibApplyError::Other(format!("kernel route {action}: {error}"))
    }
}

#[cfg(target_os = "linux")]
fn is_next_hop_unresolved(op: &FibOp, error: &rtnetlink::Error) -> bool {
    let rtnetlink::Error::NetlinkError(message) = error else {
        return false;
    };
    let route = match op {
        FibOp::Add(route) | FibOp::Replace { desired: route, .. } => route,
        FibOp::Adopt(_) | FibOp::Remove(_) | FibOp::Forget(_) => return false,
    };
    next_hop_unresolved_for_raw_errno(route, message.raw_code())
}

#[cfg(target_os = "linux")]
fn next_hop_unresolved_for_raw_errno(route: &FibRoute, raw_errno: i32) -> bool {
    if raw_errno == -libc::ENETDOWN {
        return route.target.next_hops.iter().any(|hop| hop.scope.is_some());
    }
    match route.key.prefix {
        Prefix::V4(_) if raw_errno == -libc::ENETUNREACH => {
            route.target.next_hops.iter().all(|next_hop| {
                next_hop.scope.is_none()
                    && matches!(next_hop.addr, IpAddr::V4(addr) if !addr.is_link_local())
            })
        }
        Prefix::V6(_) if raw_errno == -libc::EHOSTUNREACH => {
            route.target.next_hops.iter().all(|next_hop| {
                next_hop.scope.is_none()
                    && matches!(next_hop.addr, IpAddr::V6(addr) if !addr.is_unicast_link_local())
            })
        }
        Prefix::V4(_) | Prefix::V6(_) => false,
    }
}

/// Linux keeps the own addresses outside VRFs in this table.
#[cfg(target_os = "linux")]
const LOCAL_TABLE: u32 = 255;

/// The IPv4 preferred sources, and for each the longest route that a dump has
/// shown to it in its own table and in the local table. Linux takes a source
/// that is local in one of the two. It looks there directly, so rules for
/// policy routing don't count, as they would if we asked for a route.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct LocalSources(BTreeMap<(u32, std::net::Ipv4Addr), Option<LongestRoute>>);

/// Prefix length, then the lower metric, and whether the route is local.
#[cfg(target_os = "linux")]
type LongestRoute = ((u8, std::cmp::Reverse<u32>), bool);

#[cfg(target_os = "linux")]
impl LocalSources {
    fn of(tables: &[FibTableConfig]) -> Self {
        let mut longest = BTreeMap::new();
        for table in tables {
            for addr in &table.preferred_sources {
                if let IpAddr::V4(addr) = addr {
                    longest.insert((LOCAL_TABLE, *addr), None);
                    // Linux looks in the local table for the main table too.
                    if table.table_id != MAIN_TABLE {
                        longest.insert((table.table_id, *addr), None);
                    }
                }
            }
        }
        Self(longest)
    }

    fn observe(&mut self, route: &netlink_packet_route::route::RouteMessage) {
        if self.0.is_empty() || route.header.tos != 0 {
            return;
        }
        let Some(Prefix::V4(prefix)) = extract_prefix(route) else {
            return;
        };
        let table = extract_table_id(route);
        for ((of_table, addr), longest) in &mut self.0 {
            if *of_table != table || Ipv4Prefix::new(*addr, prefix.len) != prefix {
                continue;
            }
            let rank = (prefix.len, std::cmp::Reverse(extract_metric(route)));
            if longest.is_none_or(|(known, _)| rank > known) {
                let local = route.header.kind == netlink_packet_route::route::RouteType::Local;
                *longest = Some((rank, local));
            }
        }
    }

    /// Whether Linux takes `addr` as the source of a route in `table`.
    fn has(&self, table: u32, addr: std::net::Ipv4Addr) -> bool {
        [table, LOCAL_TABLE]
            .iter()
            .any(|table| matches!(self.0.get(&(*table, addr)), Some(Some((_, true)))))
    }
}

/// Ask Linux for its route to `addr`, as the device `asked` asks. `None` when
/// it has none, or one that refuses the address.
#[cfg(target_os = "linux")]
async fn lookup_route(
    handle: &rtnetlink::Handle,
    addr: IpAddr,
    asked: u32,
    flags: netlink_packet_route::route::RouteFlags,
) -> Result<Option<netlink_packet_route::route::RouteMessage>, DumpError> {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::route::{RouteProtocol, RouteType};
    use rtnetlink::packet_core::{NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};

    let failed = |error: &dyn std::fmt::Display| format!("look up the route to {addr}: {error}");
    let mut query = rtnetlink::RouteMessageBuilder::<IpAddr>::new()
        .destination_prefix(addr, if addr.is_ipv4() { 32 } else { 128 })
        .map_err(|error| DumpError::NotSent(failed(&error)))?
        .output_interface(asked)
        .build();
    // The request socket checks headers strictly: a lookup leaves these empty.
    query.header.table = 0;
    query.header.protocol = RouteProtocol::Unspec;
    query.header.kind = RouteType::Unspec;
    query.header.flags = flags;
    let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(query));
    message.header.flags = NLM_F_REQUEST;
    let mut replies =
        (handle.clone().request(message)).map_err(|error| DumpError::NotSent(failed(&error)))?;
    let answer = async {
        while let Some(reply) = futures::StreamExt::next(&mut replies).await {
            match reply.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(found)) => {
                    return Ok(Some(found));
                }
                NetlinkPayload::Error(error)
                    if [-libc::ENOMEM, -libc::ENOBUFS].contains(&error.raw_code()) =>
                {
                    return Err(DumpError::Kernel(failed(&error)));
                }
                NetlinkPayload::Error(error) if error.code.is_some() => return Ok(None),
                _ => {}
            }
        }
        Err(DumpError::Incomplete(failed(
            &"the kernel reply ended early",
        )))
    };
    match tokio::time::timeout(NETLINK_DUMP_REQUEST_TIMEOUT, answer).await {
        Ok(result) => result,
        Err(_) => Err(DumpError::Incomplete(failed(&"no answer in time"))),
    }
}

/// The names of the interfaces in each VRF with its device, by the VRF's table.
#[cfg(target_os = "linux")]
async fn vrf_interfaces(
    handle: &rtnetlink::Handle,
) -> Result<BTreeMap<u32, BTreeSet<String>>, DumpError> {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::link::{InfoData, InfoVrf, LinkAttribute, LinkInfo, LinkMessage};

    let mut links = Vec::new();
    let dump = crate::netlink_request::collect_dump_message(
        handle,
        "link",
        RouteNetlinkMessage::GetLink(LinkMessage::default()).into(),
        |message| matches!(message, RouteNetlinkMessage::NewLink(_)),
        None,
        &mut links,
        |message, links| {
            let RouteNetlinkMessage::NewLink(link) = message else {
                return;
            };
            let (mut name, mut controller, mut table) = (String::new(), None, None);
            for attribute in &link.attributes {
                match attribute {
                    LinkAttribute::IfName(own) => name.clone_from(own),
                    LinkAttribute::Controller(index) => controller = Some(*index),
                    LinkAttribute::LinkInfo(infos) => {
                        table = infos.iter().find_map(|info| match info {
                            LinkInfo::Data(InfoData::Vrf(items)) => {
                                items.iter().find_map(|item| match item {
                                    InfoVrf::TableId(id) => Some(*id),
                                    _ => None,
                                })
                            }
                            _ => None,
                        });
                    }
                    _ => {}
                }
            }
            links.push((link.header.index, name, controller, table));
        },
    );
    match tokio::time::timeout(NETLINK_DUMP_REQUEST_TIMEOUT, dump).await {
        Ok(result) => result?,
        Err(_) => {
            return Err(DumpError::Incomplete(format!(
                "kernel link dump did not finish within {NETLINK_DUMP_REQUEST_TIMEOUT:?}"
            )));
        }
    }
    let tables: BTreeMap<u32, u32> = (links.iter())
        .filter_map(|(index, _, _, table)| Some((*index, (*table)?)))
        .collect();
    let mut inside: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for (index, name, controller, _) in links {
        if let Some(table) =
            (tables.get(&index)).or_else(|| controller.and_then(|index| tables.get(&index)))
        {
            inside.entry(*table).or_default().insert(name);
        }
    }
    Ok(inside)
}

/// Whether an IPv6 preferred source of `table` is on an interface, for the table
/// of a VRF on one in that VRF.
#[cfg(target_os = "linux")]
fn ipv6_source_on_host(
    addr: std::net::Ipv6Addr,
    table: u32,
    vrfs: &BTreeMap<u32, BTreeSet<String>>,
) -> bool {
    let counts = |name: &str| (vrfs.get(&table)).is_none_or(|names| names.contains(name));
    std::fs::read_to_string("/proc/self/net/if_inet6")
        .is_ok_and(|rows| ipv6_address_ready(&rows, addr, counts))
}

/// Look up an address in `/proc/net/if_inet6`. Each row has the address, the
/// interface, the prefix length, the scope, the flags and the name.
/// Linux takes an optimistic address as a source during that check.
#[cfg(target_os = "linux")]
fn ipv6_address_ready(rows: &str, addr: std::net::Ipv6Addr, counts: impl Fn(&str) -> bool) -> bool {
    const OPTIMISTIC: u8 = 0x04;
    const TENTATIVE: u8 = 0x40;
    let addr = format!("{:032x}", u128::from(addr));
    rows.lines().any(|row| {
        let mut fields = row.split_whitespace();
        fields.next() == Some(&addr)
            && (fields.nth(3))
                .and_then(|flags| u8::from_str_radix(flags, 16).ok())
                .is_some_and(|flags| flags & TENTATIVE == 0 || flags & OPTIMISTIC != 0)
            && fields.next().is_some_and(&counts)
    })
}

#[cfg(target_os = "linux")]
async fn dump_configured_routes(
    handle: &rtnetlink::Handle,
    tables: &[FibTableConfig],
    capability: RouteDumpCapability,
    scope: DumpScope<'_>,
) -> Result<FibKernelSnapshot, DumpError> {
    use rtnetlink::RouteMessageBuilder;

    let mut snapshot = FibKernelSnapshot::default();
    let mut local = LocalSources::default();
    if matches!(scope, DumpScope::Compare(..)) {
        local = LocalSources::of(tables);
    }

    match route_dump_plan(tables, capability) {
        RouteDumpPlan::GlobalFamilies => {
            for (family, query) in [
                (
                    "IPv4 route",
                    RouteMessageBuilder::<std::net::Ipv4Addr>::new().build(),
                ),
                (
                    "IPv6 route",
                    RouteMessageBuilder::<std::net::Ipv6Addr>::new().build(),
                ),
            ] {
                dump_route_query(
                    handle,
                    family,
                    query,
                    tables,
                    &mut snapshot,
                    &mut local,
                    scope,
                )
                .await?;
            }
        }
        RouteDumpPlan::KernelTables(mut table_ids) => {
            if !local.0.is_empty() {
                table_ids.push(LOCAL_TABLE);
            }
            for table_id in table_ids {
                let query = kernel_table_filtered_route_query(table_id);
                dump_route_query(
                    handle,
                    &format!("table {table_id} route"),
                    query,
                    tables,
                    &mut snapshot,
                    &mut local,
                    scope,
                )
                .await?;
            }
        }
    }

    if matches!(scope, DumpScope::Compare(..)) {
        let can_be_in_a_vrf = |table: &FibTableConfig| {
            table.table_id != MAIN_TABLE && table.preferred_source(false).is_some()
        };
        let vrfs = if tables.iter().any(can_be_in_a_vrf) {
            vrf_interfaces(handle).await?
        } else {
            BTreeMap::new()
        };
        for table in tables {
            for &addr in &table.preferred_sources {
                let found = match addr {
                    IpAddr::V4(addr) => local.has(table.table_id, addr),
                    IpAddr::V6(addr) => ipv6_source_on_host(addr, table.table_id, &vrfs),
                };
                if !found {
                    let key = FibTableKey {
                        table_id: table.table_id,
                        metric: table.metric,
                    };
                    snapshot.missing_sources.insert((key, addr.is_ipv4()), addr);
                    // No small updates: they would try each route.
                    snapshot.untracked = true;
                }
            }
        }
    }
    Ok(snapshot)
}

/// Run one route-dump request until its explicit `NLMSG_DONE`. A stream that
/// ends without it is an incomplete snapshot, never an empty success.
#[cfg(target_os = "linux")]
async fn dump_route_query(
    handle: &rtnetlink::Handle,
    label: &str,
    query: netlink_packet_route::route::RouteMessage,
    tables: &[FibTableConfig],
    snapshot: &mut FibKernelSnapshot,
    local: &mut LocalSources,
    scope: DumpScope<'_>,
) -> Result<(), DumpError> {
    use futures::StreamExt;
    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::NetlinkPayload;

    let responses = crate::netlink_request::request_dump(handle, label, query)?;
    let mut responses = std::pin::pin!(responses);
    let dump = async {
        let mut previous = None;
        while let Some(response) = responses.next().await {
            if let Some(terminal) = crate::netlink_request::dump_terminal(&response, label) {
                return terminal;
            }
            if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(message)) =
                response.payload
            {
                local.observe(&message);
                ingest_route_with_previous(&message, tables, snapshot, &mut previous, scope);
            }
        }
        Err(crate::netlink_request::dump_ended(label))
    };
    match tokio::time::timeout(NETLINK_DUMP_REQUEST_TIMEOUT, dump).await {
        Ok(result) => result,
        Err(_) => Err(DumpError::Incomplete(format!(
            "kernel {label} dump did not finish within {NETLINK_DUMP_REQUEST_TIMEOUT:?}"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn kernel_table_filtered_route_query(table_id: u32) -> netlink_packet_route::route::RouteMessage {
    use netlink_packet_route::route::{RouteProtocol, RouteScope, RouteType};
    use rtnetlink::RouteMessageBuilder;

    RouteMessageBuilder::<IpAddr>::new()
        .table_id(table_id)
        .protocol(RouteProtocol::Unspec)
        .scope(RouteScope::Universe)
        .kind(RouteType::Unspec)
        .build()
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum RouteDumpPlan {
    GlobalFamilies,
    KernelTables(Vec<u32>),
}

#[cfg(target_os = "linux")]
fn route_dump_plan(tables: &[FibTableConfig], capability: RouteDumpCapability) -> RouteDumpPlan {
    match capability {
        RouteDumpCapability::GlobalOnly => RouteDumpPlan::GlobalFamilies,
        RouteDumpCapability::KernelTableFiltered => RouteDumpPlan::KernelTables(
            tables
                .iter()
                .map(|table| table.table_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        ),
    }
}

#[cfg(target_os = "linux")]
fn build_route_message(
    route: &FibRoute,
) -> Result<netlink_packet_route::route::RouteMessage, String> {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{
        RouteAttribute, RouteFlags, RouteHeader, RouteNextHop, RouteNextHopFlags, RouteProtocol,
        RouteScope, RouteType,
    };

    let family = match route.key.prefix {
        Prefix::V4(_) => AddressFamily::Inet,
        Prefix::V6(_) => AddressFamily::Inet6,
    };
    if let Some((next_hop, reason)) = route.target.next_hops.iter().find_map(|next_hop| {
        fib_next_hop_installable(route.key.prefix, next_hop)
            .err()
            .map(|reason| (next_hop, reason))
    }) {
        let detail = match reason {
            crate::fib::FibNextHopIneligible::FamilyUnsupported => {
                "prefix family does not match next-hop family"
            }
            crate::fib::FibNextHopIneligible::LinkLocalScopeMissing => {
                "IPv6 link-local next-hop is missing an output interface"
            }
            crate::fib::FibNextHopIneligible::Unspecified => "next-hop is unspecified",
        };
        return Err(format!(
            "{detail} for {} via {}",
            route.key.prefix, next_hop.addr
        ));
    }

    let mut msg = netlink_packet_route::route::RouteMessage::default();
    msg.header = RouteHeader {
        address_family: family,
        destination_prefix_length: route.key.prefix.prefix_len(),
        source_prefix_length: 0,
        tos: 0,
        table: u8::try_from(route.key.table_id).unwrap_or(0),
        protocol: RouteProtocol::from(route.protocol),
        scope: RouteScope::Universe,
        kind: RouteType::Unicast,
        flags: RouteFlags::empty(),
    };
    msg.attributes
        .push(RouteAttribute::Table(route.key.table_id));
    msg.attributes
        .push(RouteAttribute::Priority(route.key.metric));
    if route.key.prefix.prefix_len() != 0 {
        msg.attributes
            .push(RouteAttribute::Destination(prefix_to_route_address(
                route.key.prefix,
            )));
    }
    match route.target.next_hops.as_slice() {
        // A single next-hop stays a plain RTA_GATEWAY — byte-for-byte
        // today's shape, so default (`maximum_paths` unset/1) is unchanged.
        // A lone next-hop takes all traffic, so its weight is irrelevant and
        // never emitted.
        [next_hop] => {
            msg.attributes
                .push(route_next_hop_attribute(route.key.prefix, next_hop));
            if let Some(scope) = next_hop.scope {
                msg.attributes.push(RouteAttribute::Oif(scope.ifindex));
                // The lookup already names the link. The destination table
                // need not reach the gateway by itself.
                if !is_ipv6_link_local(next_hop.addr) {
                    msg.header.flags |= RouteFlags::Onlink;
                }
            }
        }
        // Two or more program a kernel RTA_MULTIPATH (ECMP). Each hop carries
        // a gateway and its weight as `rtnh_hops = weight - 1` (ADR-0068);
        // weight 1 ⇒ `hops = 0`, i.e. ADR-0066's equal-weight shape. Per hop
        // the gateway is RTA_GATEWAY for a same-family next-hop, or RTA_VIA
        // plus `rtnh_ifindex` for a cross-family IPv6 link-local next-hop
        // (ADR-0069). The two forms may coexist in one multipath set (e.g. an
        // IPv4 prefix reachable both same-family and over an unnumbered link);
        // the kernel resolves each output interface from the gateway's own
        // route (same-family) or from the per-hop ifindex (link-local).
        next_hops => {
            let hops = next_hops
                .iter()
                .map(|next_hop| {
                    let mut hop = RouteNextHop::default();
                    // `FibRouteTarget` guarantees weight ∈ 1..=256, so
                    // `weight - 1` always fits a u8; the saturating fallback
                    // is unreachable defense.
                    hop.hops = u8::try_from(next_hop.weight.saturating_sub(1)).unwrap_or(u8::MAX);
                    if let Some(scope) = next_hop.scope {
                        hop.interface_index = scope.ifindex;
                        if !is_ipv6_link_local(next_hop.addr) {
                            hop.flags |= RouteNextHopFlags::Onlink;
                        }
                    }
                    hop.attributes
                        .push(route_next_hop_attribute(route.key.prefix, next_hop));
                    hop
                })
                .collect();
            msg.attributes.push(RouteAttribute::MultiPath(hops));
        }
    }
    Ok(msg)
}

#[cfg(target_os = "linux")]
fn route_next_hop_attribute(
    prefix: Prefix,
    next_hop: &FibNextHop,
) -> netlink_packet_route::route::RouteAttribute {
    use netlink_packet_route::route::{RouteAttribute, RouteVia};

    if prefix_and_nexthop_same_family(prefix, next_hop.addr) {
        RouteAttribute::Gateway(ip_to_route_address(next_hop.addr))
    } else {
        RouteAttribute::Via(RouteVia::from(next_hop.addr))
    }
}

#[cfg(all(test, target_os = "linux"))]
fn ingest_route_message(
    msg: &netlink_packet_route::route::RouteMessage,
    tables: &[FibTableConfig],
    snapshot: &mut FibKernelSnapshot,
) {
    ingest_route_with_previous(msg, tables, snapshot, &mut None, DumpScope::Full);
}

#[cfg(target_os = "linux")]
fn ingest_route_with_previous(
    msg: &netlink_packet_route::route::RouteMessage,
    tables: &[FibTableConfig],
    snapshot: &mut FibKernelSnapshot,
    previous: &mut Option<FibRouteTarget>,
    scope: DumpScope<'_>,
) {
    // A TOS-specific IPv4 entry belongs to a different Linux alias chain.
    if msg.header.tos != 0 {
        return;
    }
    // An IPv6 source-specific entry is selected separately by Linux and is
    // never our source_prefix_length = 0 slot, so it cannot alias an owned
    // route.
    if msg.header.source_prefix_length != 0 {
        return;
    }
    let Some(prefix) = extract_prefix(msg) else {
        return;
    };
    let table_id = extract_table_id(msg);
    let metric = extract_metric(msg);
    let key = FibRouteKey {
        table_id,
        metric,
        prefix,
    };
    let configured = tables.iter().find(|table| {
        table.table_id == table_id && table.metric == metric && table_allows_prefix(table, prefix)
    });
    let in_main = match scope {
        DumpScope::Compare(owned, intent) if table_id == MAIN_TABLE => Some((owned, intent)),
        _ => None,
    };
    let recorded = match scope {
        DumpScope::Compare(owned, _) if configured.is_some() => owned.routes.get(&key),
        _ => None,
    };
    if let Some((owned, intent)) = in_main
        && recorded.is_none()
    {
        observe_main_row(msg, prefix, metric, tables, owned, intent, snapshot);
    }
    let Some(table) = configured else {
        return;
    };
    let expected = match scope {
        DumpScope::Full => None,
        DumpScope::Retry(keys) => {
            if keys.binary_search(&key).is_err() {
                return;
            }
            None
        }
        DumpScope::Compare(owned, intent) => match recorded {
            // Keep full evidence for alternate settlement, replace and delete.
            // Only a retained row can be suppressed by an exact match.
            Some(route)
                if route.wanted()
                    && !owned.in_flight.contains_key(&key)
                    && !intent.routes.contains_key(&key) =>
            {
                Some(route)
            }
            Some(_) => None,
            None if intent.routes.contains_key(&key) => None,
            None => {
                snapshot.untracked = true;
                return;
            }
        },
    };
    let protocol = u8::from(msg.header.protocol);
    let nexthop_object = msg
        .attributes
        .iter()
        .any(|attr| matches!(attr, netlink_packet_route::route::RouteAttribute::NhId(_)));
    let (target, reordered) = extract_gateway_and_order(msg).unwrap_or_else(|| {
        (
            FibRouteTarget::single(unspecified_for_prefix(prefix)),
            false,
        )
    });
    // Our own rows are the usual case in the main table: no second decoding.
    if let (Some((owned, intent)), Some(route)) = (in_main, recorded)
        && (nexthop_object || route.protocol != protocol || route.target != target)
    {
        observe_main_row(msg, prefix, metric, tables, owned, intent, snapshot);
    }
    // Dump targets always use their first canonical hop as representative.
    // Order and nexthop-object flags remain properties of each alias below.
    let target = match previous {
        Some(prior) if *prior == target => prior.clone(),
        _ => {
            *previous = Some(target.clone());
            target
        }
    };
    let row = FibKernelRoute { target, protocol };
    snapshot.observe(key, row, reordered, nexthop_object, expected);
    let source = (msg.attributes.iter()).find_map(|attr| match attr {
        netlink_packet_route::route::RouteAttribute::PrefSource(addr) => route_address_ip(addr),
        _ => None,
    });
    if source != table.preferred_source(matches!(prefix, Prefix::V4(_)))
        && !snapshot.aliases.contains_key(&key)
    {
        snapshot.wrong_source.insert(key);
    }
}

/// Compare a row of the main table with what we want there, unless it is ours.
#[cfg(target_os = "linux")]
fn observe_main_row(
    msg: &netlink_packet_route::route::RouteMessage,
    prefix: Prefix,
    metric: u32,
    tables: &[FibTableConfig],
    owned: &FibOwnedState,
    intent: &FibIntent,
    snapshot: &mut FibKernelSnapshot,
) {
    use netlink_packet_route::route::{RouteAttribute, RouteType};
    let protocol = u8::from(msg.header.protocol);
    let key = FibRouteKey {
        table_id: MAIN_TABLE,
        metric,
        prefix,
    };
    let recorded = owned.routes.get(&key).into_iter();
    let object = (msg.attributes.iter()).any(|attr| matches!(attr, RouteAttribute::NhId(_)));
    if !object
        && recorded.chain(owned.in_flight.get(&key)).any(|route| {
            route.protocol == protocol
                && extract_gateway_and_order(msg).is_some_and(|(target, _)| target == route.target)
        })
    {
        return;
    }
    let (mut next_hop, mut ifindex) = (None, None);
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Gateway(addr) => next_hop = route_address_ip(addr),
            RouteAttribute::Via(via) => next_hop = route_via_ip(via),
            RouteAttribute::Oif(index) => ifindex = Some(*index),
            RouteAttribute::MultiPath(hops) => {
                if let Some(hop) = hops.first() {
                    next_hop = next_hop_gateway(hop).map(|hop| hop.addr);
                    ifindex = Some(hop.interface_index);
                }
            }
            _ => {}
        }
    }
    let row = ForeignRow {
        next_hop,
        metric,
        protocol,
        ifindex,
        kind: match msg.header.kind {
            RouteType::BlackHole => "blackhole",
            RouteType::Unreachable => "unreachable",
            RouteType::Prohibit => "prohibit",
            RouteType::Throw => "throw",
            _ => "",
        },
    };
    let metrics = (tables.iter())
        .filter(|table| table.is_main() && table_allows_prefix(table, prefix))
        .map(|table| table.metric);
    snapshot.observe_foreign_main(prefix, &row, metrics, owned, intent);
}

#[cfg(target_os = "linux")]
fn extract_table_id(msg: &netlink_packet_route::route::RouteMessage) -> u32 {
    use netlink_packet_route::route::RouteAttribute;
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            RouteAttribute::Table(id) => Some(*id),
            _ => None,
        })
        .unwrap_or(u32::from(msg.header.table))
}

#[cfg(target_os = "linux")]
fn extract_metric(msg: &netlink_packet_route::route::RouteMessage) -> u32 {
    use netlink_packet_route::route::RouteAttribute;
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            RouteAttribute::Priority(metric) => Some(*metric),
            _ => None,
        })
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn extract_prefix(msg: &netlink_packet_route::route::RouteMessage) -> Option<Prefix> {
    use netlink_packet_route::AddressFamily;
    use netlink_packet_route::route::{RouteAddress, RouteAttribute};
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

    let destination = msg.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Destination(addr) => Some(addr),
        _ => None,
    });
    let len = msg.header.destination_prefix_length;
    match (msg.header.address_family, destination) {
        (AddressFamily::Inet, Some(RouteAddress::Inet(addr))) if len <= 32 => {
            Some(Prefix::V4(Ipv4Prefix::new(*addr, len)))
        }
        (AddressFamily::Inet6, Some(RouteAddress::Inet6(addr))) if len <= 128 => {
            Some(Prefix::V6(Ipv6Prefix::new(*addr, len)))
        }
        (AddressFamily::Inet, None) if len == 0 => Some(Prefix::V4(Ipv4Prefix::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            0,
        ))),
        (AddressFamily::Inet6, None) if len == 0 => Some(Prefix::V6(Ipv6Prefix::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            0,
        ))),
        _ => None,
    }
}

/// Read the kernel forwarding value of a route message as a canonical
/// next-hop set. Both a single `RTA_GATEWAY` and an `RTA_MULTIPATH` (ECMP)
/// reduce to a sorted/deduped set, so `Gateway(x)` and `MultiPath([x])` compare
/// equal and the diff never flaps when the kernel echoes a different-but-
/// equivalent representation than we emitted.
#[cfg(all(target_os = "linux", test))]
fn extract_gateway(msg: &netlink_packet_route::route::RouteMessage) -> Option<FibRouteTarget> {
    extract_gateway_and_order(msg).map(|(target, _)| target)
}

/// Reads the canonical next-hop set like `extract_gateway`, also reporting
/// whether a multipath row's dumped hop order differs from the canonical order
/// this daemon emits.
#[cfg(target_os = "linux")]
fn extract_gateway_and_order(
    msg: &netlink_packet_route::route::RouteMessage,
) -> Option<(FibRouteTarget, bool)> {
    use netlink_packet_route::route::{RouteAttribute, RouteFlags};
    let onlink = msg.header.flags.contains(RouteFlags::Onlink);
    let oif = msg.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Oif(ifindex) if *ifindex != 0 => Some(*ifindex),
        _ => None,
    });
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::MultiPath(next_hops) => {
                // A direct leg or duplicate gateway cannot be projected away:
                // the remaining hops could equal another alias's receipt.
                let gateways = next_hops
                    .iter()
                    .map(next_hop_gateway)
                    .collect::<Option<Vec<_>>>()?;
                if !gateways.is_empty() {
                    let raw_order = gateways.clone();
                    let target = FibRouteTarget::from_next_hops(gateways);
                    if target.next_hops.len() != next_hops.len() {
                        return None;
                    }
                    let reordered = raw_order != target.next_hops;
                    return Some((target, reordered));
                }
            }
            RouteAttribute::Gateway(addr) => {
                if let Some(next_hop) = route_address_ip(addr) {
                    return Some((
                        FibRouteTarget::from_next_hops([next_hop_from_dump(
                            next_hop, 1, oif, onlink,
                        )]),
                        false,
                    ));
                }
            }
            RouteAttribute::Via(via) => {
                if let Some(next_hop) = route_via_ip(via) {
                    return Some((
                        FibRouteTarget::from_next_hops([next_hop_from_dump(
                            next_hop, 1, oif, onlink,
                        )]),
                        false,
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

/// Pull the gateway IP and weight out of one multipath next-hop's attributes.
/// The kernel's `rtnh_hops` is the weight minus one (ADR-0068), so the weight is
/// `hops + 1` — the exact inverse of `build_route_message`'s encoding, keeping
/// the reconcile diff weight-stable.
#[cfg(target_os = "linux")]
fn next_hop_gateway(hop: &netlink_packet_route::route::RouteNextHop) -> Option<FibNextHop> {
    use netlink_packet_route::route::{RouteAttribute, RouteNextHopFlags};
    let addr = hop.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Gateway(addr) => route_address_ip(addr),
        RouteAttribute::Via(via) => route_via_ip(via),
        _ => None,
    })?;
    Some(next_hop_from_dump(
        addr,
        u16::from(hop.hops) + 1,
        (hop.interface_index != 0).then_some(hop.interface_index),
        hop.flags.contains(RouteNextHopFlags::Onlink),
    ))
}

#[cfg(target_os = "linux")]
fn next_hop_from_dump(addr: IpAddr, weight: u16, ifindex: Option<u32>, onlink: bool) -> FibNextHop {
    // Linux reports an interface for every gateway. It is part of the route
    // only where the request named it.
    FibNextHop {
        addr,
        scope: if onlink || is_ipv6_link_local(addr) {
            ifindex.map(|ifindex| FibNextHopScope { ifindex })
        } else {
            None
        },
        weight,
    }
}

#[cfg(target_os = "linux")]
fn route_address_ip(addr: &netlink_packet_route::route::RouteAddress) -> Option<IpAddr> {
    use netlink_packet_route::route::RouteAddress;
    match addr {
        RouteAddress::Inet(addr) => Some(IpAddr::V4(*addr)),
        RouteAddress::Inet6(addr) => Some(IpAddr::V6(*addr)),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn route_via_ip(via: &netlink_packet_route::route::RouteVia) -> Option<IpAddr> {
    use netlink_packet_route::route::RouteVia;
    match via {
        RouteVia::Inet(addr) => Some(IpAddr::V4(*addr)),
        RouteVia::Inet6(addr) => Some(IpAddr::V6(*addr)),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn prefix_to_route_address(prefix: Prefix) -> netlink_packet_route::route::RouteAddress {
    use netlink_packet_route::route::RouteAddress;
    match prefix {
        Prefix::V4(p) => RouteAddress::Inet(p.addr),
        Prefix::V6(p) => RouteAddress::Inet6(p.addr),
    }
}

#[cfg(target_os = "linux")]
fn ip_to_route_address(ip: IpAddr) -> netlink_packet_route::route::RouteAddress {
    use netlink_packet_route::route::RouteAddress;
    match ip {
        IpAddr::V4(a) => RouteAddress::Inet(a),
        IpAddr::V6(a) => RouteAddress::Inet6(a),
    }
}

fn prefix_addr(prefix: Prefix) -> IpAddr {
    match prefix {
        Prefix::V4(prefix) => IpAddr::V4(prefix.addr),
        Prefix::V6(prefix) => IpAddr::V6(prefix.addr),
    }
}

fn prefix_from_addr_len(addr: IpAddr, len: u8) -> Option<Prefix> {
    match addr {
        IpAddr::V4(addr) if len <= 32 => Some(Prefix::V4(Ipv4Prefix::new(addr, len))),
        IpAddr::V6(addr) if len <= 128 => Some(Prefix::V6(Ipv6Prefix::new(addr, len))),
        IpAddr::V4(_) | IpAddr::V6(_) => None,
    }
}

fn unspecified_for_prefix(prefix: Prefix) -> IpAddr {
    match prefix {
        Prefix::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        Prefix::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::expanded_diff as compute_fib_diff;
    use prometheus::Registry;
    use rustbgpd_rib::PeerId;
    use rustbgpd_rib::{FibInstallNextHop, Route, RouteOrigin};
    use rustbgpd_wire::{Afi, Ipv4Prefix, Ipv6Prefix, Safi};
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    #[cfg(target_os = "linux")]
    use std::num::NonZeroI32;
    #[cfg(target_os = "linux")]
    use std::process::Command;

    #[cfg(target_os = "linux")]
    mod main_protection;
    #[cfg(target_os = "linux")]
    mod recursive;

    type ApplyHook = Box<dyn FnMut(&FibOp) + Send>;
    type CapturedFiles = Arc<std::sync::Mutex<Vec<Option<Vec<u8>>>>>;

    #[derive(Default)]
    struct FakeFib {
        delta_current: bool,
        progress: WorkerProgress,
        kernel: FibKernelSnapshot,
        /// Live rows the next dump leaves out, as Linux can when other rows
        /// change while it lists them.
        omit_once: BTreeSet<FibRouteKey>,
        /// Once set, the kernel loses all rows before the next dump.
        lose_rows: Option<Arc<std::sync::atomic::AtomicBool>>,
        dump_calls: usize,
        hold_dump: Option<oneshot::Sender<()>>,
        dump_active: bool,
        fail_dump: Option<String>,
        /// Set when a dump starts.
        on_dump: Option<Arc<std::sync::atomic::AtomicBool>>,
        /// Once set, the next dump fails.
        fail_next_dump: Option<Arc<std::sync::atomic::AtomicBool>>,
        fail_retry: Option<&'static str>,
        fail_apply: Vec<FibApplyError>,
        fail_apply_signal: Option<Arc<std::sync::atomic::AtomicBool>>,
        applied: Vec<FibOp>,
        kernel_events: Option<mpsc::Receiver<KernelRouteEvent>>,
        /// Runs as each op reaches the fake kernel, before it takes effect.
        on_apply: Option<ApplyHook>,
        /// Per-operation handshake for progress tests; no wall-clock sleeps.
        apply_step: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
        /// The next Add takes effect in the kernel but never replies.
        hang_next_apply: bool,
    }

    impl FakeFib {
        fn remove_route(&mut self, route: &FibRoute) {
            let matches =
                |row: &FibKernelRoute| row.protocol == route.protocol && row.target == route.target;
            let siblings = self.kernel.aliases.get_mut(&route.key);
            if self.kernel.routes.get(&route.key).is_some_and(matches) {
                if let Some(rows) = siblings.filter(|rows| !rows.is_empty()) {
                    self.kernel.routes.insert(route.key, rows.remove(0));
                } else {
                    self.kernel.routes.remove(&route.key);
                }
            } else if let Some(rows) = siblings
                && let Some(index) = rows.iter().position(matches)
            {
                rows.remove(index);
            }
        }
    }

    impl UnicastFib for FakeFib {
        fn delta_current(&mut self) -> bool {
            self.delta_current
        }

        fn worker_progress(&self) -> &WorkerProgress {
            &self.progress
        }

        fn dump<'a>(
            &'a mut self,
            tables: &'a [FibTableConfig],
            scope: DumpScope<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<FibKernelSnapshot, String>> + Send + 'a>> {
            self.dump_calls += 1;
            if let Some(started) = &self.on_dump {
                started.store(true, Ordering::SeqCst);
            }
            Box::pin(async move {
                // Linux accepts one multipart dump per socket. Dropping the
                // reader alone does not release a dump still in progress.
                if self.dump_active {
                    return Err("EBUSY: a dump is already active".into());
                }
                if let Some(started) = self.hold_dump.take() {
                    self.dump_active = true;
                    started.send(()).unwrap();
                    std::future::pending::<()>().await;
                }
                if let Some(error) = self.fail_retry
                    && matches!(scope, DumpScope::Retry(_))
                {
                    return Err(error.into());
                }
                if let Some(error) = &self.fail_dump {
                    return Err(error.clone());
                }
                if let Some(fail) = &self.fail_next_dump
                    && fail.swap(false, Ordering::SeqCst)
                {
                    return Err("lost dump".into());
                }
                // Like the Linux dump (`ingest_route_message`), report only
                // routes matching a requested table's id, metric, and family.
                let omitted = std::mem::take(&mut self.omit_once);
                if let Some(lose) = &self.lose_rows
                    && lose.swap(false, Ordering::SeqCst)
                {
                    self.kernel.routes.clear();
                }
                let mut snapshot = self.kernel.clone();
                snapshot.routes.retain(|key, _| {
                    !omitted.contains(key)
                        && tables.iter().any(|table| {
                            table.table_id == key.table_id
                                && table.metric == key.metric
                                && table_allows_prefix(table, key.prefix)
                        })
                });
                Ok(snapshot)
            })
        }

        fn apply<'a>(
            &'a mut self,
            op: &'a FibOp,
        ) -> Pin<Box<dyn Future<Output = Result<(), FibApplyError>> + Send + 'a>> {
            self.applied.push(op.clone());
            if let Some(hook) = &mut self.on_apply {
                hook(op);
            }
            if self.hang_next_apply {
                // The request takes effect in the kernel; its reply never
                // arrives. Add and Replace install the target, Remove deletes
                // the row, so a timeout really leaves the kernel unconfirmed.
                match op {
                    FibOp::Add(route) | FibOp::Replace { desired: route, .. } => {
                        self.kernel.routes.insert(
                            route.key,
                            FibKernelRoute {
                                target: route.target.clone(),
                                protocol: route.protocol,
                            },
                        );
                    }
                    FibOp::Remove(route) => {
                        self.remove_route(route);
                    }
                    FibOp::Adopt(_) | FibOp::Forget(_) => return Box::pin(async { Ok(()) }),
                }
                self.hang_next_apply = false;
                return Box::pin(std::future::pending());
            }
            Box::pin(async move {
                if let Some(steps) = &self.apply_step {
                    let (ack, wait) = oneshot::channel();
                    steps.send(ack).unwrap();
                    wait.await.unwrap();
                }
                if self
                    .fail_apply_signal
                    .as_ref()
                    .is_some_and(|signal| signal.load(Ordering::SeqCst))
                {
                    return Err(FibApplyError::Other("signaled apply failure".to_string()));
                }
                if let Some(error) = self.fail_apply.pop() {
                    return Err(error);
                }
                match op {
                    FibOp::Add(route) | FibOp::Adopt(route) => {
                        self.kernel.routes.insert(
                            route.key,
                            FibKernelRoute {
                                target: route.target.clone(),
                                protocol: route.protocol,
                            },
                        );
                    }
                    FibOp::Replace { desired, .. } => {
                        self.kernel.routes.insert(
                            desired.key,
                            FibKernelRoute {
                                target: desired.target.clone(),
                                protocol: desired.protocol,
                            },
                        );
                    }
                    FibOp::Remove(route) => {
                        self.remove_route(route);
                    }
                    FibOp::Forget(_) => {}
                }
                Ok(())
            })
        }

        fn reset_after_timeout(&mut self) {
            self.dump_active = false;
        }

        fn take_kernel_route_events(&mut self) -> Option<mpsc::Receiver<KernelRouteEvent>> {
            self.kernel_events.take()
        }
    }

    use crate::test_support::{
        fib_route_key as key, fib_table as table, ip, route_from_peer, scoped_route,
    };

    #[cfg(target_os = "linux")]
    // Omit one row from a completed dump. All writes reach Linux.
    struct SkipFirst(LinuxUnicastFib, bool);
    #[cfg(target_os = "linux")]
    impl UnicastFib for SkipFirst {
        fn worker_progress(&self) -> &WorkerProgress {
            self.0.worker_progress()
        }
        fn dump<'a>(
            &'a mut self,
            tables: &'a [FibTableConfig],
            scope: DumpScope<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<FibKernelSnapshot, String>> + Send + 'a>> {
            Box::pin(async move {
                let read = self.0.dump(tables, scope).await?;
                if std::mem::take(&mut self.1) {
                    assert_eq!(read.nexthop_object_rows.len(), 1);
                    Ok(FibKernelSnapshot::default())
                } else {
                    Ok(read)
                }
            })
        }
        fn apply<'a>(
            &'a mut self,
            op: &'a FibOp,
        ) -> Pin<Box<dyn Future<Output = Result<(), FibApplyError>> + Send + 'a>> {
            self.0.apply(op)
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_skipped_nexthop_object() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("stack-object");
            setup_ipv6_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_skipped_nexthop_object");
            return;
        }
        let mut fib = SkipFirst(LinuxUnicastFib::connect(metrics()).unwrap(), false);
        let mut cfg = config();
        cfg.tables[0].protocol = 201;
        let mut owned = FibOwnedState::default();
        let status = watch::channel(Arc::default()).0;
        let token = CancellationToken::new();
        let via = rib_with_routes(vec![route(v6(64), ip("2001:db8::1"))]);
        reconcile_once(
            &cfg,
            &via,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        assert_eq!(owned.routes.len(), 1);
        run(
            "ip",
            &[
                "-6",
                "nexthop",
                "add",
                "id",
                "7",
                "via",
                "2001:db8::3",
                "dev",
                "fib0",
            ],
        );
        run(
            "ip",
            &[
                "-6",
                "route",
                "replace",
                "2001:db8:1::/64",
                "nhid",
                "7",
                "table",
                "1000",
                "metric",
                "200",
                "proto",
                "201",
            ],
        );
        let show = || {
            String::from_utf8(run("ip", &["-6", "-N", "route", "show", "table", "1000"]).stdout)
                .unwrap()
        };
        let before = show();
        assert!(
            before.contains("nhid 7") && !before.contains("via 2001:db8::1"),
            "{before}"
        );
        fib.1 = true;
        reconcile_once(
            &cfg,
            &rib_with_routes(vec![]),
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        assert_eq!(show(), before, "foreign nhid after a single omitted row");
    }
    #[tokio::test(start_paused = true)]
    async fn delta_updates_share_the_published_table_and_reason() {
        let config = config();
        let metrics = metrics();
        let token = CancellationToken::new();
        let prefixes: Vec<Prefix> = (0..8u8)
            .map(|octet| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24)))
            .collect();
        let old: Vec<Route> = prefixes
            .iter()
            .map(|&prefix| route(prefix, ip("192.0.2.1")))
            .collect();
        let mut fib = FakeFib {
            delta_current: true,
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let rib = rib_with_routes(old);
        reconcile_once(
            &config, &rib, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        {
            let rows = reader.borrow();
            let first = &rows[0];
            assert!(
                rows.iter()
                    .all(|row| row.table_name.same_allocation(&first.table_name))
            );
            assert!(
                rows.iter()
                    .all(|row| row.reason.same_allocation(&first.reason))
            );
        }

        let mut queue = delta::Queue::default();
        queue.after_pass(
            true,
            &mut fib,
            &config,
            &owned,
            &unresolved,
            &reader.borrow(),
        );
        let changed = prefixes[0];
        let new_routes: Vec<Route> = prefixes
            .iter()
            .map(|&prefix| {
                let last = if prefix == changed { 9 } else { 1 };
                route(prefix, IpAddr::from([192, 0, 2, last]))
            })
            .collect();
        let rib = rib_with_routes(new_routes.clone());
        queue.enqueue(Some(changed), &mut RouteEventWindow::new());
        assert!(
            queue
                .apply(
                    &config,
                    &rib,
                    &mut fib,
                    &metrics,
                    &status,
                    &broadcast::channel(16).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        {
            let rows = reader.borrow();
            let first = &rows[0];
            assert!(
                rows.iter()
                    .all(|row| row.table_name.same_allocation(&first.table_name)),
                "delta-patched row allocated its own table-name label"
            );
            assert!(
                rows.iter()
                    .all(|row| row.reason.same_allocation(&first.reason)),
                "delta-patched row allocated its own reason label"
            );
        }

        // The next full pass reuses the delta-built row, so the extra labels stay.
        let rib = rib_with_routes(new_routes);
        reconcile_once(
            &config, &rib, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        let rows = reader.borrow();
        let first = &rows[0];
        assert!(
            rows.iter()
                .all(|row| row.table_name.same_allocation(&first.table_name)),
            "full pass kept a private table label"
        );
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_reread_observes_only_ipv6_adds_in_its_table() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("reread");
            setup_ipv6_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_reread_observes_only_ipv6_adds_in_its_table",
            );
            return;
        }
        let change = |action: &str, table: &str| {
            run(
                "ip",
                &[
                    "-6",
                    "route",
                    action,
                    "blackhole",
                    "2001:db8:55::/64",
                    "table",
                    table,
                ],
            );
        };
        let mut retry = crate::kernel_route_notify::absence::Retry::default();
        let watched = |table| table == 1000;
        retry
            .read(watched, async {
                change("add", "1001");
                Ok(())
            })
            .await
            .unwrap();
        change("add", "1000");
        retry
            .read(watched, async {
                change("del", "1000");
                Ok(())
            })
            .await
            .unwrap();
        let error = retry
            .read(watched, async {
                change("add", "1000");
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(error.contains("table 1000"), "{error}");
        let mut retry = crate::kernel_route_notify::absence::Retry::default();
        let error = retry
            .read(watched, async {
                change("replace", "1000");
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(error.contains("table 1000"), "{error}");
    }
    pub(super) fn config() -> FibRuntimeConfig {
        FibRuntimeConfig {
            tables: vec![table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"])],
            owned_state_path: None,
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        }
    }

    #[test]
    fn owned_state_stays_in_the_pinned_directory_after_a_chained_symlink_swap() {
        let state = crate::test_support::RuntimeStateRedirect::new();
        let pinned =
            std::sync::Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&state.path).unwrap());
        let mut config = config();
        config.owned_state_path = Some(state.path.join("fib-owned.json"));
        config.owned_state_directory = Some(pinned);
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        persist_owned_state(&config, &owned, &BgpMetrics::new()).unwrap();
        state.redirect();

        assert_eq!(load_owned_state(&config), owned);
        persist_owned_state(&config, &owned, &BgpMetrics::new()).unwrap();
        preserve_stale_owned_state_copy(
            &config,
            &mut std::io::Cursor::new(&b"retained evidence"[..]),
            "test",
        );
        assert_eq!(
            std::fs::read(state.original.join("fib-owned.json.stale")).unwrap(),
            b"retained evidence"
        );
        quarantine_owned_state_file(&config, "test");
        assert!(!state.original.join("fib-owned.json").exists());
        assert!(state.original.join("fib-owned.json.stale").exists());
        assert_eq!(std::fs::read_dir(&state.replacement).unwrap().count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn install_plan_releases_completed_pages() {
        for count in [20_000, 0, 4096, 4097] {
            check_install_pages(count, None, None).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn install_plan_cancellation_after_two_pages_settles_only_sent_rows() {
        check_install_pages(20_000, Some(8192), None).await;
    }

    #[tokio::test(start_paused = true)]
    async fn install_plan_refusal_on_page_three_keeps_writing_in_order() {
        check_install_pages(20_000, None, Some(8193)).await;
    }

    async fn check_install_pages(count: usize, cancel_after: Option<usize>, refuse: Option<usize>) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let prefix = |i: usize| {
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(0x0a00_0000 + u32::try_from(i).unwrap()),
                32,
            ))
        };
        let routes = (1..=count)
            .map(|i| route(prefix(i), ip("192.0.2.1")))
            .collect();
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut sent = 0;
        let mut fib = FakeFib {
            fail_apply_signal: Some(Arc::clone(&fail)),
            on_apply: Some(Box::new(move |op| {
                sent += 1;
                assert_eq!(op_route(op).key.prefix, prefix(sent));
                if (sent - 1) / 4096 == (count - 1) / 4096 {
                    let held = crate::fib::test_probes::HELD_OPS.get();
                    assert!((1..=4096).contains(&held), "op {sent}/{count}: {held} held");
                }
                fail.store(Some(sent) == refuse, Ordering::SeqCst);
                if Some(sent) == cancel_after {
                    cancel.cancel();
                }
            })),
            ..FakeFib::default()
        };
        let (status, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let mut owned = FibOwnedState::default();
        reconcile_once(
            &config,
            &rib_with_routes(routes),
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &shutdown,
        )
        .await;
        let attempted = cancel_after.unwrap_or(count);
        assert_eq!(fib.applied.len(), attempted);
        assert_eq!(
            owned.routes.len(),
            attempted - usize::from(refuse.is_some())
        );
        assert!(owned.routes.keys().eq(fib.kernel.routes.keys()));
        assert_eq!(load_owned_state(&config), owned);
        if let Some(i) = refuse {
            assert!(!owned.routes.contains_key(&key(prefix(i))));
            assert!(
                status
                    .borrow()
                    .iter()
                    .any(|row| { row.prefix == prefix(i) && row.state == FibRuntimeState::Failed })
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn install_plan_counts_deferred_repairs_and_withdraws_first() {
        let mut config = config();
        config.tables[0].max_routes = Some(20_000);
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib::default();
        let hop = ip("192.0.2.1");
        let prefix = |i| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000u32 + i), 32));
        let routes = (1..20_000)
            .map(|i| {
                let row = fib_route(prefix(i), hop);
                owned.routes.insert(row.key, row);
                route(prefix(i), hop)
            })
            .collect();
        // All earlier keys need repair. Only the final key is still in Linux.
        let old = fib_route(prefix(20_000), hop);
        fib.kernel.routes.insert(
            old.key,
            FibKernelRoute {
                target: old.target.clone(),
                protocol: old.protocol,
            },
        );
        owned.routes.insert(old.key, old);
        let mut sent = 0u32;
        fib.on_apply = Some(Box::new(move |op| {
            let held = crate::fib::test_probes::HELD_OPS.get();
            if sent == 0 {
                assert!(matches!(op, FibOp::Remove(_)));
                assert_eq!(held, 20_000);
            } else {
                assert!(matches!(op, FibOp::Add(_)));
                assert_eq!(op_route(op).key.prefix, prefix(sent));
                if sent > 4 * 4096 {
                    assert!((1..=4096).contains(&held), "repair {sent}: {held} held");
                }
            }
            sent += 1;
        }));
        reconcile_config_for_test(config, rib_with_routes(routes), &mut fib, &mut owned).await;
        assert_eq!(fib.applied.len(), 20_000);
        assert_eq!(owned.routes.len(), 19_999);
        assert!(owned.routes.keys().eq(fib.kernel.routes.keys()));
    }

    #[tokio::test(start_paused = true)]
    async fn dataplane_readiness_stays_fresh_during_a_long_fib_apply_pass() {
        use crate::metrics_server::DataplaneWorkerProbe;
        let (steps_tx, mut steps_rx) = mpsc::unbounded_channel();
        let mut fib = FakeFib {
            apply_step: Some(steps_tx),
            ..FakeFib::default()
        };
        // An earlier pass completed. This regression exercises the next pass's
        // real apply loop for longer than the whole observation window.
        fib.progress.complete_pass();
        let probe = DataplaneWorkerProbe {
            name: "fib",
            progress: Some(fib.progress.subscribe()),
            freshness: READINESS_FRESHNESS,
        };
        // One second per handshake stays under the per-request deadline while
        // the pass still outlives the 60 s readiness freshness window.
        let routes = (1..=61)
            .map(|n| {
                route(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32)),
                    ip("192.0.2.1"),
                )
            })
            .collect();
        let rib_tx = rib_with_routes(routes);
        let (status_tx, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let pass = tokio::spawn(async move {
            reconcile_once(
                &config(),
                &rib_tx,
                &mut fib,
                &metrics(),
                &status_tx,
                &mut FibOwnedState::default(),
                &CancellationToken::new(),
            )
            .await;
            fib.progress.complete_pass();
            fib
        });
        for _ in 0..61 {
            let ack = steps_rx.recv().await.expect("next kernel operation");
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(
                probe.failure(),
                None,
                "operations progress even without pass completion"
            );
            ack.send(()).unwrap();
        }
        let fib = pass.await.unwrap();
        assert_eq!(fib.applied.len(), 61);
        assert_eq!(probe.failure(), None);
        drop(fib);
        assert_eq!(probe.failure(), Some("closed"));
    }

    #[tokio::test(start_paused = true)]
    async fn dataplane_readiness_tracks_idle_and_retrying_fib_worker_lifetime() {
        use crate::metrics_server::DataplaneWorkerProbe;
        for routes in [Vec::new(), vec![route(v4(24), ip("192.0.2.1"))]] {
            let fib = FakeFib {
                fail_apply_signal: Some(Arc::new(std::sync::atomic::AtomicBool::new(true))),
                ..FakeFib::default()
            };
            let mut progress = fib.progress.subscribe();
            let probe = DataplaneWorkerProbe {
                name: "fib",
                progress: Some(progress.clone()),
                freshness: READINESS_FRESHNESS,
            };
            assert_eq!(probe.failure(), Some("starting"));
            let rib_tx = rib_with_routes(routes);
            let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
            let (events_tx, _) = broadcast::channel(1);
            let handle = spawn_with_fib(
                config(),
                rib_tx.clone(),
                rib_tx,
                fib,
                metrics(),
                status_tx,
                events_tx,
                CancellationToken::new(),
                None,
            );
            progress.wait_for(|state| state.initialized).await.unwrap();
            for _ in 0..3 {
                let previous = progress.borrow().observed_at;
                tokio::time::advance(RECONCILE_INTERVAL).await;
                assert_eq!(probe.failure(), None, "idle interval must not flap");
                progress
                    .wait_for(|state| state.observed_at > previous)
                    .await
                    .unwrap();
                assert_eq!(probe.failure(), None, "a retry is real worker progress");
            }
            handle.shutdown().await;
            assert_eq!(probe.failure(), Some("closed"));
        }
    }

    fn v4(len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), len))
    }

    fn v6(len: u8) -> Prefix {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            len,
        ))
    }

    fn route(prefix: Prefix, next_hop: IpAddr) -> Route {
        route_from_peer(prefix, next_hop, RouteOrigin::Ebgp, 0, ip("198.51.100.1"))
    }

    fn fib_route(prefix: Prefix, next_hop: IpAddr) -> FibRoute {
        FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(next_hop),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        )
    }

    /// `fib_route` with an explicit table identity, for the per-table
    /// signature tests that need routes in more than one table.
    fn fib_route_in(
        table_name: &str,
        table_id: u32,
        metric: u32,
        prefix: Prefix,
        next_hop: IpAddr,
    ) -> FibRoute {
        FibRoute::new(
            FibRouteKey {
                table_id,
                metric,
                prefix,
            },
            table_name.to_string(),
            FibRouteTarget::single(next_hop),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        )
    }

    /// Stand-in for the RIB's install-candidate handler: group best routes by
    /// prefix (first-seen is the best, index 0), append same-prefix routes as
    /// equal-cost siblings deduped by next-hop, capped at `max_paths`.
    fn routes_to_candidates(routes: &[Route], max_paths: u32) -> Vec<FibInstallCandidate> {
        let cap = max_paths.max(1) as usize;
        let mut candidates: Vec<FibInstallCandidate> = Vec::new();
        for route in routes {
            let next_hop = FibInstallNextHop {
                next_hop: route.next_hop,
                link_local_next_hop: route.link_local_next_hop,
                next_hop_scope: route.next_hop_scope.as_deref().cloned(),
                peer: route.peer,
                path_id: route.path_id,
                weight: 1,
            };
            if let Some(existing) = candidates
                .iter_mut()
                .find(|candidate| candidate.best.prefix == route.prefix)
            {
                if existing.next_hops.len() < cap
                    && existing
                        .next_hops
                        .iter()
                        .all(|hop| hop.next_hop != route.next_hop)
                {
                    existing.next_hops.push(next_hop);
                }
            } else {
                candidates.push(FibInstallCandidate {
                    best: route.clone(),
                    next_hops: vec![next_hop],
                });
            }
        }
        candidates
    }

    #[tokio::test(start_paused = true)]
    async fn install_candidate_query_times_out_while_rib_send_is_blocked() {
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (filler_reply, _filler_response) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryPeerGroups {
                reply: filler_reply,
            })
            .await
            .unwrap();

        let started = tokio::time::Instant::now();
        assert!(matches!(
            query_fib_install_candidates(&rib_tx, 1, false, false).await,
            Err("timeout")
        ));
        assert_eq!(
            tokio::time::Instant::now() - started,
            RIB_QUERY_TIMEOUT,
            "blocked send consumes the same two-second query budget"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn install_candidate_query_uses_one_deadline_for_send_and_reply() {
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (filler_reply, _filler_response) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryPeerGroups {
                reply: filler_reply,
            })
            .await
            .unwrap();

        let started = tokio::time::Instant::now();
        let query =
            tokio::spawn(
                async move { query_fib_install_candidates(&rib_tx, 1, false, false).await },
            );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        let _filler = rib_rx.recv().await.unwrap();
        tokio::task::yield_now().await;
        let RibUpdate::QueryFibInstallCandidates {
            deadline, reply, ..
        } = rib_rx.recv().await.unwrap()
        else {
            panic!("expected install-candidate query after freeing channel capacity");
        };
        assert_eq!(deadline, started + RIB_QUERY_TIMEOUT);

        tokio::time::advance(Duration::from_millis(999)).await;
        tokio::task::yield_now().await;
        assert!(!query.is_finished());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(query.await.unwrap(), Err("timeout")));
        assert_eq!(tokio::time::Instant::now() - started, RIB_QUERY_TIMEOUT);
        drop(reply);
    }

    fn rib_with_routes(routes: Vec<Route>) -> mpsc::Sender<RibUpdate> {
        rib_with_routes_and_peer_groups(routes, BTreeMap::new())
    }

    /// A fake RIB that replies to install-candidate queries with a fixed,
    /// pre-built candidate set — used to drive weighted multipath into a live
    /// kernel without re-deriving weights in the test stand-in.
    #[cfg(target_os = "linux")]
    fn rib_with_candidates(candidates: Vec<FibInstallCandidate>) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: candidates.clone(),
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes, reply, ..
                    } => {
                        let aligned = prefixes
                            .iter()
                            .map(|prefix| {
                                candidates
                                    .iter()
                                    .find(|c| c.best.prefix == *prefix)
                                    .cloned()
                            })
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates: aligned,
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

    fn rib_with_routes_and_peer_groups(
        routes: Vec<Route>,
        peer_groups: BTreeMap<IpAddr, String>,
    ) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(&routes, max_paths),
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let all = routes_to_candidates(&routes, max_paths);
                        let candidates = prefixes
                            .iter()
                            .map(|prefix| all.iter().find(|c| c.best.prefix == *prefix).cloned())
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryPeerGroupsVersioned { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::VersionedPeerGroups {
                            groups: peer_groups
                                .clone()
                                .into_iter()
                                .map(|(peer, group)| (PeerId::from_addr(peer), group))
                                .collect(),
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

    fn rib_with_events(
        routes: Vec<Route>,
    ) -> (
        mpsc::Sender<RibUpdate>,
        Arc<AtomicUsize>,
        broadcast::Sender<Option<Prefix>>,
    ) {
        let (tx, mut rx) = mpsc::channel(8);
        let query_count = Arc::new(AtomicUsize::new(0));
        let query_count_task = Arc::clone(&query_count);
        let (candidates_tx, _) = broadcast::channel(64);
        let candidates_task = candidates_tx.clone();
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        query_count_task.fetch_add(1, Ordering::SeqCst);
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(&routes, max_paths),
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let all = routes_to_candidates(&routes, max_paths);
                        let aligned = prefixes
                            .iter()
                            .map(|prefix| all.iter().find(|c| c.best.prefix == *prefix).cloned())
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [
                                all.iter()
                                    .filter(|c| matches!(c.best.prefix, Prefix::V4(_)))
                                    .count(),
                                0,
                            ],
                            candidates: aligned,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: rustbgpd_rib::RoutePageVersion::default(),
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::SubscribeFibCandidateChanges { reply } => {
                        let _ = reply.send(candidates_task.subscribe());
                    }
                    _ => {}
                }
            }
        });
        (tx, query_count, candidates_tx)
    }

    fn metrics() -> BgpMetrics {
        BgpMetrics::with_registry(Registry::new())
    }

    #[cfg(target_os = "linux")]
    fn netns_gate() -> bool {
        std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
    }

    #[cfg(target_os = "linux")]
    fn run(cmd: &str, args: &[&str]) -> std::process::Output {
        let out = Command::new(cmd).args(args).output().expect("spawn");
        assert!(
            out.status.success(),
            "{cmd} {args:?} failed: status={} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        out
    }

    #[cfg(target_os = "linux")]
    fn try_run(cmd: &str, args: &[&str]) {
        let _ = Command::new(cmd).args(args).output();
    }

    #[cfg(target_os = "linux")]
    struct NetnsFixture {
        name: String,
    }

    #[cfg(target_os = "linux")]
    impl NetnsFixture {
        fn create(test_name: &str) -> Self {
            let name = format!("rustbgpd-fib-{test_name}-{}", std::process::id());
            try_run("ip", &["netns", "delete", &name]);
            run("ip", &["netns", "add", &name]);
            run("ip", &["-n", &name, "link", "set", "lo", "up"]);
            Self { name }
        }

        fn exec(&self, cmd: &str, args: &[&str]) -> String {
            let mut full = vec!["netns", "exec", self.name.as_str(), cmd];
            full.extend(args);
            let out = run("ip", &full);
            String::from_utf8_lossy(&out.stdout).into_owned()
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for NetnsFixture {
        fn drop(&mut self) {
            try_run("ip", &["netns", "delete", &self.name]);
        }
    }

    #[cfg(target_os = "linux")]
    fn run_inner_netns(ns: &NetnsFixture, test_name: &str) {
        let exe = std::env::current_exe().expect("self-exe");
        let full_name = format!("fib_runtime::tests::{test_name}");
        let status = Command::new("ip")
            .args(["netns", "exec", &ns.name])
            .arg(&exe)
            .args(["--exact", "--nocapture", &full_name])
            .env("RUSTBGPD_FIB_NETNS_INNER", "1")
            .env("EVPN_LINUX_NETNS", "1")
            .status()
            .expect("spawn inner");
        assert!(status.success(), "inner test invocation failed");
    }

    #[cfg(target_os = "linux")]
    fn is_inner_netns() -> bool {
        std::env::var("RUSTBGPD_FIB_NETNS_INNER").is_ok()
    }

    #[cfg(target_os = "linux")]
    fn setup_unicast_netns(ns: &NetnsFixture) {
        ns.exec(
            "ip",
            &[
                "link", "add", "fib0", "type", "veth", "peer", "name", "fib-peer",
            ],
        );
        ns.exec("ip", &["addr", "add", "192.0.2.2/24", "dev", "fib0"]);
        ns.exec("ip", &["link", "set", "fib0", "up"]);
        ns.exec("ip", &["link", "set", "fib-peer", "up"]);
    }

    #[cfg(target_os = "linux")]
    fn setup_ipv6_unicast_netns(ns: &NetnsFixture) {
        setup_unicast_netns(ns);
        ns.exec(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "2001:db8::2/64",
                "dev",
                "fib0",
                "nodad",
            ],
        );
    }

    #[cfg(target_os = "linux")]
    fn setup_link_local_unicast_netns(ns: &NetnsFixture) {
        ns.exec(
            "ip",
            &[
                "link", "add", "fib0", "type", "veth", "peer", "name", "fib-peer",
            ],
        );
        ns.exec("ip", &["link", "set", "fib0", "up"]);
        ns.exec("ip", &["link", "set", "fib-peer", "up"]);
        ns.exec(
            "ip",
            &[
                "-6",
                "addr",
                "replace",
                "fe80::1/64",
                "dev",
                "fib0",
                "nodad",
            ],
        );
        ns.exec(
            "ip",
            &[
                "-6",
                "addr",
                "replace",
                "fe80::2/64",
                "dev",
                "fib-peer",
                "nodad",
            ],
        );
    }

    #[cfg(target_os = "linux")]
    fn ifindex(name: &str) -> u32 {
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .expect("read ifindex")
            .trim()
            .parse()
            .expect("parse ifindex")
    }

    #[cfg(target_os = "linux")]
    fn route_show(table_id: u32, prefix: &str) -> String {
        let table = table_id.to_string();
        let args = ["route", "show", "table", &table, "exact", prefix];
        let out = Command::new("ip").args(args).output().expect("spawn");
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("FIB table does not exist") {
                return String::new();
            }
            panic!(
                "ip {args:?} failed: status={} stdout={} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                stderr,
            );
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[cfg(target_os = "linux")]
    fn route_show_v6(table_id: u32, prefix: &str) -> String {
        let table = table_id.to_string();
        let args = ["-6", "route", "show", "table", &table, "exact", prefix];
        let out = Command::new("ip").args(args).output().expect("spawn");
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("FIB table does not exist") {
                return String::new();
            }
            panic!(
                "ip {args:?} failed: status={} stdout={} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                stderr,
            );
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[cfg(target_os = "linux")]
    async fn assert_raw_unresolved_errno(fib: &LinuxUnicastFib, route: FibRoute, expected: i32) {
        let op = FibOp::Add(route);
        let FibOp::Add(route) = &op else {
            unreachable!()
        };
        let message = build_route_message(route).unwrap();
        let error = fib
            .test_request_handle()
            .route()
            .add(message)
            .execute()
            .await
            .expect_err("unreachable gateway must fail");
        let rtnetlink::Error::NetlinkError(message) = &error else {
            panic!("expected structured netlink error, got {error:?}");
        };
        assert_eq!(message.raw_code(), expected);
        assert!(is_next_hop_unresolved(&op, &error));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn linux_apply_queued_request_dropped_without_reply_is_unknown() {
        // A real NETLINK_ROUTE request socket whose driver task is never
        // polled: the Add is queued on the connection but never reaches the
        // kernel. Dropping the connection closes the reply stream without an
        // ACK. That must not be reported as an installed route.
        let (mut connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        connection.set_forward_ack(true);
        connection.set_forward_done(true);
        let op = FibOp::Add(fib_route(v4(24), ip("192.0.2.1")));
        let mut apply = Box::pin(apply_linux_op(&handle, &op));
        std::future::poll_fn(|cx| match apply.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(result) => {
                panic!("route request settled before the connection was dropped: {result:?}")
            }
        })
        .await;
        drop(connection);
        let result = tokio::time::timeout(Duration::from_secs(1), apply)
            .await
            .expect("an apply must settle after its connection drops");
        assert!(
            result.is_err(),
            "a request with no kernel confirmation must not report success: {result:?}"
        );
    }

    #[cfg(target_os = "linux")]
    async fn poll_once<F>(mut future: std::pin::Pin<&mut F>)
    where
        F: std::future::Future + ?Sized,
    {
        std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(_) => {
                panic!("future completed before it was expected to pend")
            }
        })
        .await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn linux_apply_closed_stream_is_unknown_and_retires_socket() {
        let (mut connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        connection.set_forward_ack(true);
        connection.set_forward_done(true);
        // The placeholder driver never polls the connection the test owns.
        let driver = tokio::spawn(std::future::pending::<()>());
        let mut fib = LinuxUnicastFib::for_test(
            Some(crate::netlink_request::RequestSocket::from_parts(
                handle, driver,
            )),
            RouteDumpCapability::GlobalOnly,
        );
        let op = FibOp::Add(fib_route(v4(24), ip("192.0.2.1")));
        let mut apply = fib.apply(&op);
        poll_once(apply.as_mut()).await;
        drop(connection);
        let result = apply.await;
        assert!(
            matches!(result, Err(FibApplyError::Unknown(_))),
            "{result:?}"
        );
        assert!(
            fib.requests.is_none(),
            "a lost reply must retire the request socket"
        );

        // In a VRF the gateway lookup comes first. Nothing was changed yet.
        let (connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        let driver = tokio::spawn(std::future::pending::<()>());
        let requests = crate::netlink_request::RequestSocket::from_parts(handle, driver);
        fib.requests = Some(requests);
        // Any device will do: the request ends before Linux sees it.
        fib.vrf_device = Some("lo".to_string());
        let mut apply = fib.apply(&op);
        poll_once(apply.as_mut()).await;
        drop(connection);
        let result = apply.await;
        assert!(matches!(result, Err(FibApplyError::Other(_))), "{result:?}");
        assert!(fib.requests.is_none(), "the lookup lost its reply");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn linux_reset_after_timeout_drops_request_socket() {
        let (connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        drop(connection);
        let driver = tokio::spawn(std::future::pending::<()>());
        let mut fib = LinuxUnicastFib::for_test(
            Some(crate::netlink_request::RequestSocket::from_parts(
                handle, driver,
            )),
            RouteDumpCapability::GlobalOnly,
        );
        fib.reset_after_timeout();
        assert!(fib.requests.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn linux_dump_rejects_stream_end_without_done() {
        let (mut connection, handle, _messages) =
            rtnetlink::new_connection().expect("open NETLINK_ROUTE");
        connection.set_forward_done(true);
        let driver = tokio::spawn(std::future::pending::<()>());
        let mut fib = LinuxUnicastFib::for_test(
            Some(crate::netlink_request::RequestSocket::from_parts(
                handle, driver,
            )),
            RouteDumpCapability::GlobalOnly,
        );
        let tables: [FibTableConfig; 0] = [];
        let mut dump = fib.dump(&tables, DumpScope::Full);
        poll_once(dump.as_mut()).await;
        drop(connection);
        let error = dump.await.expect_err("a dump without NLMSG_DONE must fail");
        assert!(error.contains("NLMSG_DONE"), "{error}");
        assert!(
            fib.requests.is_none(),
            "an incomplete dump must retire the request socket"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_dump_reopens_retired_socket_with_explicit_done() {
        let mut fib = LinuxUnicastFib::for_test(None, RouteDumpCapability::GlobalOnly);
        // The local table is small and stable, so its read-only dump
        // terminates with NLMSG_DONE on both the strict and legacy paths.
        let tables = [table("edge", 255, 0, &["ipv4_unicast"])];
        fib.dump(&tables, DumpScope::Full)
            .await
            .expect("read-only dump after reopening the request socket");
        assert!(fib.requests.is_some(), "the retired socket was reopened");
    }

    #[cfg(target_os = "linux")]
    fn add_static_route(table_id: u32, prefix: &str) {
        let table = table_id.to_string();
        run(
            "ip",
            &[
                "route",
                "add",
                "table",
                &table,
                prefix,
                "via",
                "192.0.2.1",
                "metric",
                "200",
                "proto",
                "static",
            ],
        );
    }

    #[cfg(target_os = "linux")]
    fn replace_static_route(table_id: u32, prefix: &str, next_hop: &str) {
        let table = table_id.to_string();
        run(
            "ip",
            &[
                "route", "replace", "table", &table, prefix, "via", next_hop, "metric", "200",
                "proto", "static",
            ],
        );
    }

    #[cfg(target_os = "linux")]
    fn delete_route_any(table_id: u32, prefix: &str) {
        let table = table_id.to_string();
        try_run(
            "ip",
            &["route", "del", "table", &table, prefix, "metric", "200"],
        );
    }

    #[cfg(target_os = "linux")]
    fn delete_route(table_id: u32, prefix: &str) {
        let table = table_id.to_string();
        try_run(
            "ip",
            &[
                "route",
                "del",
                "table",
                &table,
                prefix,
                "via",
                "192.0.2.1",
                "metric",
                "200",
            ],
        );
    }

    async fn reconcile_for_test(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        owned: &mut FibOwnedState,
    ) -> Vec<FibRuntimeStatus> {
        let rib_tx = rib_with_routes(routes);
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        reconcile_once(
            &config(),
            &rib_tx,
            fib,
            &metrics(),
            &status_tx,
            owned,
            &CancellationToken::new(),
        )
        .await;
        status_rx.borrow().iter().cloned().collect()
    }

    async fn reconcile_for_test_with_events(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        owned: &mut FibOwnedState,
    ) -> (Vec<FibRuntimeStatus>, Vec<FibRuntimeEvent>) {
        let rib_tx = rib_with_routes(routes);
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, mut event_rx) = broadcast::channel(16);
        let mut unresolved = UnresolvedHolds::default();
        reconcile_once_with_events(
            &config(),
            &rib_tx,
            fib,
            &metrics(),
            &status_tx,
            &event_tx,
            owned,
            &mut unresolved,
            HeldRetry::All,
            &CancellationToken::new(),
        )
        .await;
        let mut events = Vec::new();
        while let Ok(event) = event_rx.try_recv() {
            events.push(event);
        }
        (status_rx.borrow().iter().cloned().collect(), events)
    }

    async fn reconcile_for_test_with_holds(
        routes: Vec<Route>,
        fib: &mut FakeFib,
        owned: &mut FibOwnedState,
        unresolved: &mut UnresolvedHolds,
        retry_held: HeldRetry,
        metrics: &BgpMetrics,
    ) -> (Vec<FibRuntimeStatus>, Vec<FibRuntimeEvent>) {
        let rib_tx = rib_with_routes(routes);
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, mut event_rx) = broadcast::channel(16);
        reconcile_once_with_events(
            &config(),
            &rib_tx,
            fib,
            metrics,
            &status_tx,
            &event_tx,
            owned,
            unresolved,
            retry_held,
            &CancellationToken::new(),
        )
        .await;
        let mut events = Vec::new();
        while let Ok(event) = event_rx.try_recv() {
            events.push(event);
        }
        let statuses: Vec<FibRuntimeStatus> = status_rx.borrow().iter().cloned().collect();
        (statuses, events)
    }

    fn metric_value_bits(registry: &Registry, name: &str) -> u64 {
        registry
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .and_then(|family| family.get_metric().first().cloned())
            .map_or(0.0_f64.to_bits(), |metric| {
                metric.get_gauge().get_value().to_bits()
            })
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
                        let labels: BTreeMap<_, _> = metric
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

    #[cfg(target_os = "linux")]
    fn netlink_error(raw_errno: i32) -> rtnetlink::Error {
        let mut message = rtnetlink::packet_core::ErrorMessage::default();
        message.code = NonZeroI32::new(raw_errno);
        rtnetlink::Error::NetlinkError(message)
    }

    async fn reconcile_config_for_test(
        config: FibRuntimeConfig,
        rib_tx: mpsc::Sender<RibUpdate>,
        fib: &mut FakeFib,
        owned: &mut FibOwnedState,
    ) -> Vec<FibRuntimeStatus> {
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        reconcile_once(
            &config,
            &rib_tx,
            fib,
            &metrics(),
            &status_tx,
            owned,
            &CancellationToken::new(),
        )
        .await;
        status_rx.borrow().iter().cloned().collect()
    }

    fn config_with(tables: Vec<FibTableConfig>) -> FibRuntimeConfig {
        FibRuntimeConfig {
            tables,
            owned_state_path: None,
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        }
    }

    // The next three tests model the typed runtime table-replacement path (SIGHUP /
    // gRPC hot-swap): the actor swaps its desired table set and reconciles
    // against persistent owned + kernel state. Two successive
    // `reconcile_config_for_test` calls sharing `fib` + `owned` reproduce
    // exactly what the run_loop command arm does after `config.tables = …`.

    #[tokio::test]
    async fn replace_tables_add_back_fills_new_table_routes() {
        let routes = vec![route(v4(24), ip("198.51.100.1"))];
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let one = config_with(vec![table("edge", 1000, 200, &["ipv4_unicast"])]);
        reconcile_config_for_test(one, rib_with_routes(routes.clone()), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes.len(), 1, "edge installed at startup");

        let two = config_with(vec![
            table("edge", 1000, 200, &["ipv4_unicast"]),
            table("edge2", 1001, 200, &["ipv4_unicast"]),
        ]);
        reconcile_config_for_test(two, rib_with_routes(routes), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes.len(), 2, "added table back-filled");
    }

    #[tokio::test]
    async fn replace_tables_remove_withdraws_removed_table_routes() {
        let routes = vec![route(v4(24), ip("198.51.100.1"))];
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let two = config_with(vec![
            table("edge", 1000, 200, &["ipv4_unicast"]),
            table("edge2", 1001, 200, &["ipv4_unicast"]),
        ]);
        reconcile_config_for_test(two, rib_with_routes(routes.clone()), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes.len(), 2);

        let one = config_with(vec![table("edge", 1000, 200, &["ipv4_unicast"])]);
        reconcile_config_for_test(one, rib_with_routes(routes), &mut fib, &mut owned).await;
        assert_eq!(
            fib.kernel.routes.len(),
            1,
            "removed table's routes withdrawn"
        );
        assert!(
            fib.applied.iter().any(|op| matches!(op, FibOp::Remove(_))),
            "a Remove op flushed the removed table"
        );
    }

    #[tokio::test]
    async fn replace_tables_to_empty_withdraws_all_routes() {
        // N->0: the actor stays alive but must flush every owned route — no
        // orphaned kernel rows (the no-orphan guarantee the immediate
        // reconcile provides before the command ack returns).
        let routes = vec![route(v4(24), ip("198.51.100.1"))];
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let one = config_with(vec![table("edge", 1000, 200, &["ipv4_unicast"])]);
        reconcile_config_for_test(one, rib_with_routes(routes.clone()), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes.len(), 1);

        reconcile_config_for_test(
            config_with(vec![]),
            rib_with_routes(routes),
            &mut fib,
            &mut owned,
        )
        .await;
        assert_eq!(fib.kernel.routes.len(), 0, "N->0 withdraws all routes");
        assert!(owned.routes.is_empty(), "owned state cleared — no orphans");
    }

    #[tokio::test]
    async fn exact_lookup_does_not_replace_route_in_frozen_table_or_duplicate_drops() {
        let peer1 = ip("198.51.100.1");
        let peer2 = ip("198.51.100.2");
        let p1 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let p2 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let nh1 = ip("192.0.2.1");
        let nh2 = ip("192.0.2.2");

        let mut capped = table("a", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(1);
        let mut peer_filtered = table("b", 1001, 200, &["ipv4_unicast"]);
        peer_filtered.allowed_neighbors = vec![peer1.to_string()];
        let cfg = config_with(vec![capped, peer_filtered]);

        let capped_key = FibRouteKey {
            table_id: 1000,
            metric: 200,
            prefix: p1,
        };
        let filtered_key = FibRouteKey {
            table_id: 1001,
            metric: 200,
            prefix: p1,
        };

        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        // Pass 1 (stable): P1 from peer1 installs into both table A and table B.
        reconcile_config_for_test(
            cfg.clone(),
            rib_with_routes(vec![route_from_peer(p1, nh1, RouteOrigin::Ebgp, 0, peer1)]),
            &mut fib,
            &mut owned,
        )
        .await;
        assert_eq!(
            fib.kernel.routes.get(&capped_key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1))
        );
        assert_eq!(
            fib.kernel.routes.get(&filtered_key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1))
        );
        fib.applied.clear();

        // Pass 2 (stable): P1 moves to peer2 with a new next hop, and P2 arrives
        // from peer2. Table A freezes at max_routes = 1; table B rejects P1 and
        // P2 (triggering an exact lookup for P1 because (B, P1) is absent).
        let statuses = reconcile_config_for_test(
            cfg,
            rib_with_routes(vec![
                route_from_peer(p1, nh2, RouteOrigin::Ebgp, 0, peer2),
                route_from_peer(p2, nh2, RouteOrigin::Ebgp, 0, peer2),
            ]),
            &mut fib,
            &mut owned,
        )
        .await;

        assert!(
            matches!(
                fib.applied.as_slice(),
                [FibOp::Remove(route)] if route.key == filtered_key
            ),
            "expected only Remove(B, P1); frozen table A must not be replaced: {:?}",
            fib.applied
        );
        assert_eq!(
            fib.kernel.routes.get(&capped_key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1)),
            "frozen table A must keep its existing forwarding next hop"
        );
        assert_eq!(
            owned.routes.get(&capped_key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1)),
            "frozen table A owned state must remain unchanged"
        );
        assert!(!fib.kernel.routes.contains_key(&filtered_key));
        assert_eq!(
            statuses
                .iter()
                .filter(|status| {
                    status.table_name == "b"
                        && status.prefix == p1
                        && status.reason == "peer_not_allowed"
                })
                .count(),
            1,
            "rejection for (B, P1) must be reported once, not duplicated by exact lookup"
        );
    }

    #[tokio::test]
    async fn exact_lookup_preserves_missed_owned_route_in_frozen_table_without_replacing() {
        let p1 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let p2 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let p3 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
        let nh1 = ip("192.0.2.1");
        let nh2 = ip("192.0.2.2");

        let mut capped = table("a", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(1);
        let cfg = config_with(vec![capped]);

        let owned_p1 = fib_route_in("a", 1000, 200, p1, nh1);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(owned_p1.key, owned_p1.clone())]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            owned_p1.key,
            FibKernelRoute {
                target: owned_p1.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );

        let page_routes = vec![route(p2, nh2), route(p3, nh2)];
        let exact_p1 = route(p1, nh2);
        let version_one = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 1,
        };
        let version_two = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 2,
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(&page_routes, max_paths),
                            next_cursor: None,
                            observed_version: version_one,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let candidate =
                            routes_to_candidates(std::slice::from_ref(&exact_p1), max_paths)
                                .pop()
                                .unwrap();
                        let candidates = prefixes
                            .iter()
                            .map(|prefix| (*prefix == p1).then(|| candidate.clone()))
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
                            observed_version: version_two,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version_two,
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });

        reconcile_config_for_test(cfg, rib_tx, &mut fib, &mut owned).await;

        assert!(
            fib.applied.is_empty(),
            "missed owned route in frozen table must neither withdraw nor replace: {:?}",
            fib.applied
        );
        assert_eq!(
            fib.kernel.routes.get(&owned_p1.key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1))
        );
        assert_eq!(
            owned.routes.get(&owned_p1.key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1))
        );
    }

    fn rib_with_page_and_exact_routes(
        page_routes: Vec<Route>,
        exact_routes: Vec<Route>,
        page_version: rustbgpd_rib::RoutePageVersion,
        exact_version: rustbgpd_rib::RoutePageVersion,
    ) -> mpsc::Sender<RibUpdate> {
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(&page_routes, max_paths),
                            next_cursor: None,
                            observed_version: page_version,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let exact_candidates = routes_to_candidates(&exact_routes, max_paths);
                        let candidates = prefixes
                            .iter()
                            .map(|queried| {
                                exact_candidates
                                    .iter()
                                    .find(|candidate| candidate.best.prefix == *queried)
                                    .cloned()
                            })
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
                            observed_version: exact_version,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: exact_version,
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        rib_tx
    }

    #[tokio::test]
    async fn non_frozen_table_uses_fresher_exact_next_hop_when_other_table_triggers_exact() {
        let peer1 = ip("198.51.100.1");
        let peer2 = ip("198.51.100.2");
        let prefix = v4(24);
        let nh1 = ip("192.0.2.1");
        let nh2 = ip("192.0.2.2");

        let uncapped = table("a", 1000, 200, &["ipv4_unicast"]);
        let mut peer_filtered = table("b", 1001, 200, &["ipv4_unicast"]);
        peer_filtered.allowed_neighbors = vec![peer1.to_string()];
        let cfg = config_with(vec![uncapped, peer_filtered]);

        let uncapped_owned = fib_route_in("a", 1000, 200, prefix, nh1);
        let filtered_owned = fib_route_in("b", 1001, 200, prefix, nh1);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([
                (uncapped_owned.key, uncapped_owned.clone()),
                (filtered_owned.key, filtered_owned.clone()),
            ]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        for existing in [&uncapped_owned, &filtered_owned] {
            fib.kernel.routes.insert(
                existing.key,
                FibKernelRoute {
                    target: existing.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            );
        }

        // Page walk sees P from peer2 via nh1 (admitted by uncapped A, rejected by B).
        // Exact lookup (triggered by B's absence) sees the fresher next hop nh2.
        let rib_tx = rib_with_page_and_exact_routes(
            vec![route_from_peer(prefix, nh1, RouteOrigin::Ebgp, 0, peer2)],
            vec![route_from_peer(prefix, nh2, RouteOrigin::Ebgp, 0, peer2)],
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 1,
            },
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 2,
            },
        );

        reconcile_config_for_test(cfg, rib_tx, &mut fib, &mut owned).await;

        assert_eq!(
            fib.kernel
                .routes
                .get(&uncapped_owned.key)
                .map(|r| &r.target),
            Some(&FibRouteTarget::single(nh2)),
            "uncapped non-frozen table A must converge to the fresher exact next hop nh2"
        );
        assert!(
            fib.applied.iter().any(|op| {
                matches!(
                    op,
                    FibOp::Replace { desired, .. }
                        if desired.key == uncapped_owned.key
                            && desired.target == FibRouteTarget::single(nh2)
                )
            }),
            "expected Replace to nh2 for table A, got {:?}",
            fib.applied
        );
    }

    #[tokio::test]
    async fn exact_confirmation_repairs_missing_owned_row_under_version_churn() {
        let peer1 = ip("198.51.100.1");
        let peer2 = ip("198.51.100.2");
        let prefix = v4(24);
        let nh1 = ip("192.0.2.1");

        let mut capped = table("a", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(10);
        let mut peer_filtered = table("b", 1001, 200, &["ipv4_unicast"]);
        peer_filtered.allowed_neighbors = vec![peer1.to_string()];
        let cfg = config_with(vec![capped, peer_filtered]);

        // Both tables own P -> nh1, but table A's kernel row went missing.
        let capped_owned = fib_route_in("a", 1000, 200, prefix, nh1);
        let filtered_owned = fib_route_in("b", 1001, 200, prefix, nh1);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([
                (capped_owned.key, capped_owned.clone()),
                (filtered_owned.key, filtered_owned.clone()),
            ]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            filtered_owned.key,
            FibKernelRoute {
                target: filtered_owned.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );

        // Both page walk and exact lookup agree on P -> nh1 (from peer2, so B
        // rejects P and triggers exact), while an unrelated RIB update bumps
        // the version so route_churn is true.
        let active_route = route_from_peer(prefix, nh1, RouteOrigin::Ebgp, 0, peer2);
        let rib_tx = rib_with_page_and_exact_routes(
            vec![active_route.clone()],
            vec![active_route],
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 1,
            },
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 2,
            },
        );

        reconcile_config_for_test(cfg, rib_tx, &mut fib, &mut owned).await;

        assert!(
            fib.applied.iter().any(|op| {
                matches!(
                    op,
                    FibOp::Add(route)
                        if route.key == capped_owned.key
                            && route.target == FibRouteTarget::single(nh1)
                )
            }),
            "exact-confirmed owned key with missing kernel row must be repaired under churn: {:?}",
            fib.applied
        );
        assert_eq!(
            fib.kernel.routes.get(&capped_owned.key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1))
        );
    }

    #[tokio::test]
    async fn exact_confirmation_repairs_missing_owned_row_in_frozen_table_under_churn() {
        let p1 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let p2 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let p3 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
        let nh1 = ip("192.0.2.1");
        let nh2 = ip("192.0.2.2");

        let mut capped = table("a", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(1);
        let cfg = config_with(vec![capped]);

        // Table A owns P1 -> nh1, and its kernel row is missing.
        let frozen_owned = fib_route_in("a", 1000, 200, p1, nh1);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(frozen_owned.key, frozen_owned.clone())]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();

        // Page walk misses P1 while seeing P2 and P3, freezing table A at
        // max_routes = 1. Exact lookup restores P1 with a different next hop
        // nh2 under version churn. On origin/main, exact inserts P1 into
        // intent.routes, loop 1 skips removal, and loop 2 suppresses Add
        // because the table is frozen, leaving the missing row unrepaired.
        let rib_tx = rib_with_page_and_exact_routes(
            vec![route(p2, nh2), route(p3, nh2)],
            vec![route(p1, nh2)],
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 1,
            },
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 2,
            },
        );

        reconcile_config_for_test(cfg, rib_tx, &mut fib, &mut owned).await;

        assert!(
            matches!(
                fib.applied.as_slice(),
                [FibOp::Add(route)]
                    if route.key == frozen_owned.key
                        && route.target == FibRouteTarget::single(nh1)
            ),
            "exact-restored missing row in frozen table must repair with previously owned nh1: {:?}",
            fib.applied
        );
        assert_eq!(
            fib.kernel.routes.get(&frozen_owned.key).map(|r| &r.target),
            Some(&FibRouteTarget::single(nh1))
        );
    }

    #[tokio::test]
    async fn failed_withdraw_on_table_removal_keeps_route_owned_outside_set() {
        // Regression for the orphan bug: removing a table whose kernel Remove
        // fails leaves the route owned but outside the (now-empty) configured
        // set. The typed command guard detects exactly this — an owned
        // route not covered by the new table set — and reverts rather than
        // persisting a signature that would quarantine the still-present kernel
        // row on the next restart.
        let routes = vec![route(v4(24), ip("198.51.100.1"))];
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let one = config_with(vec![table("edge", 1000, 200, &["ipv4_unicast"])]);
        reconcile_config_for_test(one, rib_with_routes(routes.clone()), &mut fib, &mut owned).await;
        assert_eq!(owned.routes.len(), 1);

        // Remove the table, but force the kernel Remove to fail.
        fib.fail_apply.push(FibApplyError::Other(
            "simulated kernel remove failure".to_string(),
        ));
        reconcile_config_for_test(
            config_with(vec![]),
            rib_with_routes(routes),
            &mut fib,
            &mut owned,
        )
        .await;

        // The failed withdraw leaves the route owned with an empty configured
        // set — the orphan-risk condition the command guard reverts on.
        assert_eq!(
            owned.routes.len(),
            1,
            "failed withdraw keeps the route owned"
        );
    }

    #[test]
    fn default_off_config_is_disabled() {
        assert!(
            !FibRuntimeConfig {
                tables: vec![],
                owned_state_path: None,
                policies: Policies::default(),
                accepted: None,
                owned_state_directory: None,
                multipath_relax: false,
                link_bandwidth_weighted: false,
            }
            .enabled()
        );
    }

    #[test]
    fn spawn_returns_none_when_fib_tables_empty() {
        let (rib_tx, _rx) = mpsc::channel(1);
        let (rib_query_tx, _query_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn(
            prepare(config_with(Vec::new()), None, None),
            rib_tx,
            rib_query_tx,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
        );
        assert!(handle.is_none());
    }

    #[tokio::test]
    async fn initial_reconcile_installs_desired_route_and_publishes_status() {
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 1);
        assert!(matches!(fib.applied[0], FibOp::Add(_)));
        assert_eq!(owned.routes.len(), 1);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(statuses[0].reason, "owned");
    }

    /// The compact row budget is a byte-level regression: the pre-fix row
    /// kept two strings and a next-hop vector per installed route, and the
    /// compact row kept every non-prefix field inline.
    #[tokio::test]
    async fn installed_status_rows_fit_the_compact_row_budget() {
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(statuses[0].reason, "owned");
        assert_eq!(statuses[0].table_name, "edge");
        let row_bytes = std::mem::size_of::<FibRuntimeStatus>();
        assert!(
            row_bytes <= 40,
            "FIB status row grew to {row_bytes} bytes; expected at most 40"
        );
    }

    #[tokio::test]
    async fn installed_status_rows_share_labels_without_per_row_heap() {
        let routes: Vec<_> = (0..64u8)
            .map(|octet| {
                route(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24)),
                    ip("192.0.2.1"),
                )
            })
            .collect();
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let statuses = reconcile_for_test(routes, &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 64);
        let first = &statuses[0];
        assert!(
            statuses
                .iter()
                .all(|row| row.table_name.same_allocation(&first.table_name)),
            "installed rows allocated a table name each"
        );
        assert!(
            statuses
                .iter()
                .all(|row| row.reason.same_allocation(&first.reason)),
            "installed rows allocated a reason each"
        );
        assert!(
            statuses
                .iter()
                .all(|row| matches!(&row.next_hops, FibNextHops::Single(_))),
            "single-path rows allocated a next-hop vector"
        );
        assert!(
            statuses.iter().all(|row| first.shares_value(row)),
            "adjacent equal installed rows allocated separate values"
        );
        assert!(statuses.iter().all(|row| row.sampling.is_none()));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "two table sizes share one reuse and order assertion"
    )]
    fn status_build_reuses_previous_rows_across_table_sizes() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        for count in [10_000usize, 40_000] {
            let mut owned = FibOwnedState::default();
            for index in 0..count {
                let prefix = Prefix::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::from(base + u32::try_from(index).unwrap()),
                    32,
                ));
                let next_hop = IpAddr::V4(std::net::Ipv4Addr::new(
                    192,
                    0,
                    u8::try_from(index >> 8).unwrap(),
                    u8::try_from(index & 0xff).unwrap(),
                ));
                let route = fib_route_in("edge", 1000, 200, prefix, next_hop);
                owned.routes.insert(route.key, route);
            }
            let config = config();
            let tables_by_key = indexed_tables(&config);
            let mut intent = FibIntent {
                routes: owned.routes.clone(),
                ..FibIntent::default()
            };
            let unresolved = UnresolvedHolds::default();
            let plan = FibPlan {
                ops: crate::fib::PendingOps::default(),
                drops: Vec::new(),
            };
            let failed_keys = BTreeSet::new();
            let empty = FibStatusRows::default();
            let previous = FibStatusRows::reconcile(
                &empty,
                build_statuses(
                    &tables_by_key,
                    &intent,
                    &owned,
                    &unresolved,
                    &plan,
                    &failed_keys,
                    &empty,
                ),
            );
            assert_eq!(previous.len(), count);
            let pinned = previous.clone();
            let old_values: BTreeMap<FibRouteKey, Arc<FibStatusValue>> = pinned
                .iter()
                .map(|row| (status_route_key(row), Arc::clone(row.shared_value())))
                .collect();

            let first_key = *owned.routes.keys().next().expect("seeded routes");
            owned.routes.remove(&first_key);
            let front = fib_route_in(
                "edge",
                1000,
                200,
                Prefix::V4(Ipv4Prefix::new(std::net::Ipv4Addr::from(base - 1), 32)),
                ip("192.0.2.254"),
            );
            owned.routes.insert(front.key, front);
            let changed_key = *owned
                .routes
                .keys()
                .nth(count / 2)
                .expect("middle route remains");
            owned.routes.get_mut(&changed_key).expect("found").target =
                FibRouteTarget::single(ip("192.0.2.253"));
            let end = fib_route_in(
                "edge",
                1000,
                200,
                Prefix::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::from(base + u32::try_from(count).unwrap()),
                    32,
                )),
                ip("192.0.2.252"),
            );
            owned.routes.insert(end.key, end);
            intent.routes = owned.routes.clone();

            let updated = FibStatusRows::reconcile(
                &previous,
                build_statuses(
                    &tables_by_key,
                    &intent,
                    &owned,
                    &unresolved,
                    &plan,
                    &failed_keys,
                    &previous,
                ),
            );
            assert_eq!(updated.len(), count + 1);
            assert!(
                updated
                    .iter()
                    .map(status_route_key)
                    .eq(owned.routes.keys().copied()),
                "status order changed for {count} routes"
            );
            let changed_rows = updated
                .iter()
                .filter(|row| {
                    old_values
                        .get(&status_route_key(row))
                        .is_none_or(|old| !Arc::ptr_eq(old, row.shared_value()))
                })
                .count();
            assert_eq!(
                changed_rows, 3,
                "{count} routes rebuilt {changed_rows} status rows"
            );
            assert_eq!(pinned.len(), count);
            assert_eq!(pinned.iter().count(), count);
            assert!(
                pinned
                    .iter()
                    .all(|row| row.state == FibRuntimeState::Installed)
            );
        }
    }

    #[tokio::test]
    async fn adjacent_distinct_installed_values_do_not_share() {
        let routes = vec![
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                ip("192.0.2.1"),
            ),
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24)),
                ip("192.0.2.2"),
            ),
        ];
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let statuses = reconcile_for_test(routes, &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 2);
        assert!(!statuses[0].shares_value(&statuses[1]));
        assert_eq!(statuses[0].next_hop, Some(ip("192.0.2.1")));
        assert_eq!(statuses[1].next_hop, Some(ip("192.0.2.2")));
    }

    #[tokio::test]
    async fn steady_pass_checks_kernel_without_republishing_status() {
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let (tx, mut rx) = watch::channel(Arc::default());
        for pass in 0..3 {
            if pass == 2 {
                fib.kernel.routes.clear();
            }
            reconcile_once(
                &config(),
                &rib,
                &mut fib,
                &metrics(),
                &tx,
                &mut owned,
                &CancellationToken::new(),
            )
            .await;
            assert_eq!(fib.dump_calls, pass + 1);
            if pass == 1 {
                assert!(!rx.has_changed().unwrap(), "republished unchanged status");
            }
            assert_eq!(rx.borrow_and_update()[0].state, FibRuntimeState::Installed);
        }
        assert_eq!(fib.applied.len(), 2, "missing row was not repaired");
    }

    #[tokio::test]
    async fn pass_start_clears_stale_want_marks_before_withdrawal() {
        let mut fib = FakeFib::default();
        let mut owned = one_owned_route();
        owned.routes[&key(v4(24))].mark_wanted();
        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert!(
            owned.routes.is_empty(),
            "stale want mark kept a withdrawn route"
        );
        assert_eq!(statuses, []);
    }

    #[tokio::test]
    async fn failed_dump_want_marks_do_not_leak_into_the_next_pass() {
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib = || vec![route(v4(24), ip("192.0.2.1"))];
        let _ = reconcile_for_test(rib(), &mut fib, &mut owned).await;
        fib.fail_dump = Some("simulated dump failure".to_string());
        let statuses = reconcile_for_test(rib(), &mut fib, &mut owned).await;
        assert_eq!(statuses.len(), 1);
        assert!(
            statuses[0].reason.as_str().starts_with("dump_failed:"),
            "dump failure must publish failed rows: {statuses:?}"
        );
        fib.fail_dump = None;
        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert!(
            owned.routes.is_empty(),
            "failed-pass want mark kept a withdrawn route"
        );
        assert_eq!(statuses, []);
    }

    #[tokio::test]
    async fn successful_install_publishes_dataplane_route_event() {
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let (_statuses, events) = reconcile_for_test_with_events(
            vec![route(v4(24), ip("192.0.2.1"))],
            &mut fib,
            &mut owned,
        )
        .await;

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FibRuntimeEventKind::Installed);
        assert_eq!(events[0].table_name, "edge");
        assert_eq!(events[0].table_id, 1000);
        assert_eq!(events[0].metric, 200);
        assert_eq!(events[0].prefix, v4(24));
        assert_eq!(events[0].next_hop, Some(ip("192.0.2.1")));
        assert_eq!(events[0].peer, Some(ip("198.51.100.1")));
        assert_eq!(events[0].reason, "installed");
    }

    /// Owner-only, as the daemon writes it; a plain write under a 002 umask
    /// leaves the receipt group-writable, which the loader refuses.
    fn write_private_fixture(path: &Path, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
            .write_all(bytes.as_ref())
    }

    #[tokio::test(start_paused = true)]
    async fn restart_staged_target_waits_for_a_real_slot() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config();
        cfg.tables[0].max_routes = Some(1);
        let path = dir.path().join("fib-owned.json");
        let saved = dir.path().join("crash");
        cfg.owned_state_path = Some(path.clone());
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let rib = rib_with_routes(vec![route(v4(25), ip("192.0.2.2"))]);
        let crash = saved.clone();
        let live = path.clone();
        fib.on_apply = Some(Box::new(move |op| {
            assert!(matches!(op, FibOp::Remove(_)));
            std::fs::copy(&live, &crash).unwrap();
        }));
        fib.fail_apply.push(FibApplyError::Other("refused".into()));
        reconcile_config_for_test(cfg.clone(), rib.clone(), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes.len(), 1);
        assert_eq!(load_owned_state(&cfg).routes.len(), 1);
        // Restore disk at entry to the first request. No kernel change since.
        std::fs::rename(saved, path).unwrap();
        let mut restarted = load_owned_state(&cfg);
        assert_eq!(restarted.routes.len(), 2);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut restarted, &cfg, &metrics());
        fib.on_apply = None;
        fib.applied.clear();
        fib.fail_apply.push(FibApplyError::Other("refused".into()));
        let rows =
            reconcile_config_for_test(cfg.clone(), rib.clone(), &mut fib, &mut restarted).await;
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(24))],
            "cap 1: {:?}",
            fib.applied
        );
        assert!(
            rows.iter()
                .any(|row| row.prefix == v4(25) && row.reason.as_str() == "route_limit_exceeded")
        );
        assert!(
            !rows
                .iter()
                .any(|row| row.prefix == v4(25) && row.state == FibRuntimeState::Installed)
        );
        reconcile_config_for_test(cfg, rib, &mut fib, &mut restarted).await;
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(25))]
        );
    }
    fn restart_watch(
        waiting: [bool; 2],
    ) -> (watch::Sender<rustbgpd_rib::FibRestartStatus>, RestartWindow) {
        let (tx, rx) = watch::channel(rustbgpd_rib::FibRestartStatus {
            waiting,
            selecting: [false; 2],
        });
        (
            tx,
            RestartWindow::new(rx, tokio::time::Instant::now() + Duration::from_secs(120)),
        )
    }

    fn installed_fib(owned: &FibOwnedState) -> FakeFib {
        let mut fib = FakeFib::default();
        for row in owned.routes.values() {
            fib.kernel.routes.insert(
                row.key,
                FibKernelRoute {
                    target: row.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            );
        }
        fib
    }

    #[tokio::test(start_paused = true)]
    async fn restart_writes_best_immediately_and_never_repairs_a_lost_link_from_disk() {
        let mut owned = one_owned_route();
        for len in [25, 26] {
            let row = fib_route(v4(len), ip("192.0.2.1"));
            owned.routes.insert(row.key, row);
        }
        let mut fib = installed_fib(&owned);
        fib.kernel.routes.remove(&key(v4(26)));
        let (_sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config(), &metrics());
        let routes = vec![
            route(v4(25), ip("192.0.2.2")),
            route(v4(27), ip("192.0.2.3")),
        ];
        let status = watch::channel(Arc::default()).0;
        reconcile_once(
            &config(),
            &rib_with_routes(routes),
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(fib.kernel.routes.len(), 3);
        assert!(fib.kernel.routes.contains_key(&key(v4(24))));
        assert_eq!(
            fib.kernel.routes[&key(v4(25))].target,
            FibRouteTarget::single(ip("192.0.2.2"))
        );
        assert_eq!(
            fib.kernel.routes[&key(v4(27))].target,
            FibRouteTarget::single(ip("192.0.2.3"))
        );
        assert!(!owned.routes.contains_key(&key(v4(26))));
        assert_eq!(fib.dump_calls, MAX_MISSED_READS);
        assert_eq!(fib.applied.len(), 2);
        assert!(
            status
                .borrow()
                .iter()
                .any(|row| row.prefix == v4(24) && row.state == FibRuntimeState::Installed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn restart_releases_independently_and_waits_for_final_selection_after_timeout() {
        let mut owned = one_owned_route();
        let row = fib_route(v6(64), ip("2001:db8::1"));
        owned.routes.insert(row.key, row);
        let (sender, window) = restart_watch([true, true]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config(), &metrics());
        sender.send_modify(|s| {
            s.waiting[0] = false;
            s.selecting[1] = true;
        });
        let released = restart::released(&mut window, owned.recovery).await;
        assert_eq!(released.waiting, [false, true]);
        owned.recovery = Some(released);
        let mut fib = installed_fib(&owned);
        let rib = rib_with_routes(Vec::new());
        let status = watch::channel(Arc::default()).0;
        reconcile_once(
            &config(),
            &rib,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v6(64))]
        );
        assert!(
            tokio::time::timeout(
                Duration::from_secs(121),
                restart::released(&mut window, owned.recovery)
            )
            .await
            .is_err()
        );
        sender.send_modify(|s| s.selecting[1] = false);
        owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
        reconcile_once(
            &config(),
            &rib,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(fib.kernel.routes.is_empty());
        assert!(owned.recovery.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_preserves_prepared_routes_but_an_ordinary_drain_cannot_start_another_hold() {
        for prepared in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.owned_state_path = Some(dir.path().join("fib-owned.json"));
            let owned = one_owned_route();
            persist_owned_state(&config, &owned, &metrics()).unwrap();
            let (_sender, window) = restart_watch([true, false]);
            let (rib, _, _) = rib_with_events(vec![]);
            let (events, mut seen) = broadcast::channel(8);
            let mut fib = installed_fib(&owned);
            let (hook, copies) = capture_file_at_apply(config.owned_state_path.clone().unwrap());
            fib.on_apply = Some(hook);
            let mut handle = spawn_with_fib_state(
                config.clone(),
                rib.clone(),
                rib,
                fib,
                metrics(),
                watch::channel(Arc::default()).0,
                events,
                CancellationToken::new(),
                None,
                None,
                false,
                Some(window),
            );
            handle.progress.wait_for(|s| s.initialized).await.unwrap();
            let pending = load_owned_state(&config).recovery.unwrap();
            assert_eq!(pending.waiting, [true, false]);
            if prepared {
                handle.keep_routes();
            }
            handle.shutdown().await;
            let receipt = load_owned_state(&config);
            if prepared {
                assert!(seen.try_recv().is_err());
                assert_eq!(receipt.routes, owned.routes);
                assert_eq!(receipt.recovery, Some(pending));
                assert!(copies.lock().unwrap().is_empty());
            } else {
                assert_eq!(
                    seen.try_recv().unwrap().kind,
                    FibRuntimeEventKind::Withdrawn
                );
                assert!(receipt.routes.is_empty());
                let bytes = copies.lock().unwrap()[0].clone().unwrap();
                let before: PersistedFibOwnedState = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(before.recovery, Some(FibRecovery::default()));
            }
        }
    }

    #[test]
    fn reboot_voids_a_matching_fib_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        let path = dir.path().join("fib-owned.json");
        config.owned_state_path = Some(path.clone());
        persist_owned_state(&config, &one_owned_route(), &metrics()).unwrap();
        let mut saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        saved["boot_id"] = serde_json::json!("00000000-0000-4000-8000-000000000001");
        std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
        assert!(load_owned_state(&config).routes.is_empty());
        assert!(stale_owned_state_path(&path).exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_replay_never_reinstalls_from_receipt_after_link_loss() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("replay");
            setup_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_replay_never_reinstalls_from_receipt_after_link_loss",
            );
            return;
        }
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut owned = FibOwnedState::default();
        let token = CancellationToken::new();
        let status = watch::channel(Arc::default()).0;
        let cfg = config();
        let via = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        reconcile_once(
            &cfg,
            &via,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        let prefix = "203.0.113.0/24";
        assert!(route_show(1000, prefix).contains("via 192.0.2.1"));
        let (_sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &cfg, &metrics());
        let empty = rib_with_routes(Vec::new());
        reconcile_once(
            &cfg,
            &empty,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        assert!(route_show(1000, prefix).contains("via 192.0.2.1"));
        run("ip", &["link", "set", "fib0", "down"]);
        run("ip", &["link", "set", "fib0", "up"]);
        assert_eq!(route_show(1000, prefix).trim(), "");
        reconcile_once(
            &cfg,
            &empty,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        assert_eq!(route_show(1000, prefix).trim(), "");
        assert!(owned.routes.is_empty());
        reconcile_once(
            &cfg,
            &via,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        assert!(route_show(1000, prefix).contains("via 192.0.2.1"));
    }

    #[tokio::test(start_paused = true)]
    async fn restart_rechecks_a_new_best_absent_from_the_page() {
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let (_sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config(), &metrics());
        let rib = rib_with_page_and_exact_routes(
            vec![],
            vec![route(v4(24), ip("192.0.2.3"))],
            rustbgpd_rib::RoutePageVersion::default(),
            rustbgpd_rib::RoutePageVersion::default(),
        );
        reconcile_once(
            &config(),
            &rib,
            &mut fib,
            &metrics(),
            &watch::channel(Arc::default()).0,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            fib.kernel.routes[&key(v4(24))].target,
            FibRouteTarget::single(ip("192.0.2.3"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn restart_unchanged_replay_ends_hold_before_withdrawal() {
        for delta in [false, true] {
            let config = config();
            let mut owned = one_owned_route();
            let mut fib = installed_fib(&owned);
            let (_sender, window) = restart_watch([true, false]);
            restart::begin(&mut Some(window), &mut owned, &config, &metrics());
            let prefix = v4(24);
            let replay = rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]);
            let empty = rib_with_routes(vec![]);
            let (status, reader) = watch::channel(Arc::default());
            let token = CancellationToken::new();
            let metrics = metrics();
            if delta {
                // First pass saw no answer and left the kernel row in place.
                reconcile_once(
                    &config, &empty, &mut fib, &metrics, &status, &mut owned, &token,
                )
                .await;
                fib.delta_current = true;
                let mut queue = delta::Queue::default();
                let mut unresolved = UnresolvedHolds::default();
                queue.after_pass(
                    true,
                    &mut fib,
                    &config,
                    &owned,
                    &unresolved,
                    &reader.borrow(),
                );
                for rib in [&replay, &empty] {
                    queue.enqueue(Some(prefix), &mut RouteEventWindow::new());
                    assert!(
                        queue
                            .apply(
                                &config,
                                rib,
                                &mut fib,
                                &metrics,
                                &status,
                                &broadcast::channel(1).0,
                                &mut owned,
                                &mut unresolved,
                                &token,
                                None,
                            )
                            .await
                    );
                }
            } else {
                for rib in [&replay, &empty] {
                    reconcile_once(
                        &config, rib, &mut fib, &metrics, &status, &mut owned, &token,
                    )
                    .await;
                }
            }
            assert!(owned.recovery.unwrap().waiting[0]);
            assert!(
                matches!(fib.applied.as_slice(), [FibOp::Remove(row)] if row.key == key(prefix)),
                "delta={delta}: {:?}",
                fib.applied
            );
            assert!(fib.kernel.routes.is_empty());
        }
    }

    // An answer that the table rejects, here from a neighbor outside it, can
    // arrive before the allowed neighbor is back. The route must not leave
    // and return. After the wait, the table's rules decide.
    #[tokio::test(start_paused = true)]
    async fn restart_rejected_best_is_no_answer_until_the_hold_ends() {
        for (denied, answered) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut config = config();
            config.tables[0].allowed_neighbors = vec!["198.51.100.2".to_string()];
            let best = |hop, peer| {
                rib_with_routes(vec![route_from_peer(
                    v4(24),
                    ip(hop),
                    RouteOrigin::Ebgp,
                    0,
                    ip(peer),
                )])
            };
            let (rejected, reason) = if denied {
                (best("192.0.2.77", "198.51.100.9"), "peer_not_allowed")
            } else {
                (
                    best("2001:db8::1", "198.51.100.2"),
                    "next_hop_family_unsupported",
                )
            };
            let mut owned = one_owned_route();
            let mut fib = installed_fib(&owned);
            let (sender, window) = restart_watch([true, false]);
            let mut window = Some(window);
            restart::begin(&mut window, &mut owned, &config, &metrics());
            let rows =
                reconcile_config_for_test(config.clone(), rejected.clone(), &mut fib, &mut owned)
                    .await;
            assert_eq!(
                rows.iter()
                    .map(|row| row.reason.as_str())
                    .collect::<Vec<_>>(),
                [reason, "restart_hold"]
            );
            assert_eq!(rows[1].state, FibRuntimeState::Installed);
            assert_eq!(fib.applied, [] as [FibOp; 0]);

            if answered {
                let allowed = best("192.0.2.1", "198.51.100.2");
                let rows =
                    reconcile_config_for_test(config.clone(), allowed, &mut fib, &mut owned).await;
                assert_eq!(rows[0].reason.as_str(), "owned");
                assert_eq!(fib.applied, [] as [FibOp; 0], "route left and came back");
            } else {
                sender.send_modify(|status| status.waiting[0] = false);
                owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
            }
            fib.applied.clear();
            reconcile_config_for_test(config, rejected, &mut fib, &mut owned).await;
            assert!(
                matches!(fib.applied.as_slice(), [FibOp::Remove(row)] if row.key == key(v4(24)))
            );
            assert!(fib.kernel.routes.is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restart_best_over_the_route_limit_is_no_answer_until_the_hold_ends() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        config.tables[0].max_routes = Some(1);
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let (sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config, &metrics());
        let old = key(v4(24));
        let full = rib_with_routes(vec![
            route(v4(25), ip("192.0.2.1")),
            route(v4(24), ip("192.0.2.1")),
        ]);
        let empty = rib_with_routes(vec![]);
        for rib in [&full, &empty] {
            let rows =
                reconcile_config_for_test(config.clone(), rib.clone(), &mut fib, &mut owned).await;
            assert!(
                rows.iter()
                    .any(|row| row.prefix == v4(24) && row.reason.as_str() == "restart_hold")
            );
            assert_eq!(fib.applied, [] as [FibOp; 0]);
        }
        sender.send_modify(|status| status.waiting[0] = false);
        owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
        // The full table keeps the row by its normal rule, and the row may
        // wait again after the next crash.
        reconcile_config_for_test(config.clone(), full, &mut fib, &mut owned).await;
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        let mut next = load_owned_state(&config);
        assert_eq!(next.recovery, None);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut next, &config, &metrics());
        assert!(next.awaits_best(&next.routes[&old]));
    }

    /// The limit decision comes after the route was projected: from a later
    /// prefix of the same walk, or from the pages and the exact answers
    /// together. The new target then never reaches the kernel.
    #[tokio::test(start_paused = true)]
    async fn restart_best_that_a_later_limit_suppresses_is_no_answer() {
        let replaced = || route(v4(24), ip("192.0.2.2"));
        let other = || route(v4(25), ip("192.0.2.1"));
        for rib in [
            rib_with_routes(vec![replaced(), other()]),
            rib_with_page_and_exact_routes(
                vec![other()],
                vec![replaced()],
                rustbgpd_rib::RoutePageVersion::default(),
                rustbgpd_rib::RoutePageVersion::default(),
            ),
        ] {
            let mut config = config();
            config.tables[0].max_routes = Some(1);
            let mut owned = one_owned_route();
            let mut fib = installed_fib(&owned);
            let (_sender, window) = restart_watch([true, false]);
            restart::begin(&mut Some(window), &mut owned, &config, &metrics());
            let mut rows = Vec::new();
            for rib in [rib, rib_with_routes(Vec::new())] {
                rows = reconcile_config_for_test(config.clone(), rib, &mut fib, &mut owned).await;
                assert_eq!(fib.applied, [] as [FibOp; 0]);
            }
            assert_eq!(rows[0].reason.as_str(), "restart_hold");
        }
    }

    /// Routes change while the pass reads them, so the replacement is put off.
    /// By the next pass another prefix fills the table.
    #[tokio::test(start_paused = true)]
    async fn restart_best_deferred_by_churn_then_suppressed_is_no_answer() {
        let replaced = || route(v4(24), ip("192.0.2.2"));
        let churned = rib_with_page_and_exact_routes(
            vec![replaced()],
            Vec::new(),
            rustbgpd_rib::RoutePageVersion::default(),
            rustbgpd_rib::RoutePageVersion {
                epoch: 1,
                generation: 2,
            },
        );
        let mut config = config();
        config.tables[0].max_routes = Some(1);
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut owned, &config, &metrics());
        for rib in [
            churned,
            rib_with_routes(vec![replaced(), route(v4(25), ip("192.0.2.1"))]),
            rib_with_routes(Vec::new()),
        ] {
            reconcile_config_for_test(config.clone(), rib, &mut fib, &mut owned).await;
            assert_eq!(fib.applied, [] as [FibOp; 0]);
        }
        assert!(owned.awaits_best(&owned.routes[&key(v4(24))]));
    }

    /// There are more recovered routes than slots. The withdrawal of one
    /// fails, so the new target of the other, which the read left out, is
    /// refused when it is applied.
    #[tokio::test(start_paused = true)]
    async fn restart_best_refused_when_applied_is_no_answer() {
        let mut config = config();
        config.tables[0].max_routes = Some(1);
        let mut owned = one_owned_route();
        let other = fib_route(v4(25), ip("192.0.2.1"));
        owned.routes.insert(other.key, other);
        let mut fib = installed_fib(&owned);
        fib.omit_once.insert(key(v4(24)));
        fib.fail_apply
            .push(FibApplyError::Other("remove refused".into()));
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut owned, &config, &metrics());
        let changed = vec![route(v4(24), ip("192.0.2.2"))];
        for routes in [changed, Vec::new()] {
            let rib = rib_with_routes(routes);
            reconcile_config_for_test(config.clone(), rib, &mut fib, &mut owned).await;
            assert!(
                matches!(fib.applied.last(), Some(FibOp::Remove(row)) if row.key == key(v4(25))),
                "{:?}",
                fib.applied
            );
        }
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(24))]
        );
    }

    /// After a crash during a replacement, Linux has the old or the new row.
    /// The same best path needs no write then, and still answers the hold.
    #[tokio::test(start_paused = true)]
    async fn restart_best_that_linux_already_has_is_an_answer() {
        for (max_routes, hop) in [
            (None, "192.0.2.1"),
            (None, "192.0.2.2"),
            (Some(1), "192.0.2.1"),
            (Some(1), "192.0.2.2"),
        ] {
            let mut config = config();
            config.tables[0].max_routes = max_routes;
            let mut owned = one_owned_route();
            let new = fib_route(v4(24), ip("192.0.2.2"));
            owned.in_flight.insert(new.key, new);
            let mut live = one_owned_route();
            let row = fib_route(v4(24), ip(hop));
            live.routes.insert(row.key, row);
            let mut fib = installed_fib(&live);
            let (_sender, window) = restart_watch([true, false]);
            restart::begin(&mut Some(window), &mut owned, &config, &metrics());
            assert!(owned.awaits_best(&owned.routes[&key(v4(24))]));
            let rib = rib_with_routes(vec![route(v4(24), ip(hop))]);
            reconcile_config_for_test(config.clone(), rib, &mut fib, &mut owned).await;
            assert_eq!(fib.applied, [] as [FibOp; 0]);
            assert!(
                !owned.awaits_best(&owned.routes[&key(v4(24))]),
                "{max_routes:?} {hop}"
            );
            let rib = rib_with_routes(Vec::new());
            reconcile_config_for_test(config, rib, &mut fib, &mut owned).await;
            assert!(fib.kernel.routes.is_empty(), "{max_routes:?} {hop}");
        }
    }

    // One route that Linux always refuses must not take the hold away from
    // every other route at the next crash.
    #[tokio::test(start_paused = true)]
    async fn restart_one_refused_install_keeps_the_next_hold() {
        for refused in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.owned_state_path = Some(dir.path().join("fib-owned.json"));
            // An ordinary stop that finished: no rows, drain intent on disk.
            let stopped = FibOwnedState {
                recovery: Some(FibRecovery::default()),
                ..Default::default()
            };
            persist_owned_state(&config, &stopped, &metrics()).unwrap();
            let mut owned = load_owned_state(&config);
            let (_sender, window) = restart_watch([true, false]);
            restart::begin(&mut Some(window), &mut owned, &config, &metrics());
            let mut fib = FakeFib::default();
            let routes = vec![
                route(v4(24), ip("192.0.2.1")),
                route(v4(25), ip("192.0.2.1")),
            ];
            for _ in 0..3 {
                if refused {
                    fib.fail_apply = vec![FibApplyError::Other("EINVAL".into())];
                }
                reconcile_config_for_test(
                    config.clone(),
                    rib_with_routes(routes.clone()),
                    &mut fib,
                    &mut owned,
                )
                .await;
            }
            assert!(!fib.kernel.routes.is_empty());
            fib.fail_apply.clear();
            fib.applied.clear();
            // A crash and an immediate start.
            let mut next = load_owned_state(&config);
            let (_sender, window) = restart_watch([true, false]);
            restart::begin(&mut Some(window), &mut next, &config, &metrics());
            reconcile_config_for_test(config, rib_with_routes(vec![]), &mut fib, &mut next).await;
            assert_eq!(fib.applied, [] as [FibOp; 0], "refused={refused}");
        }
    }

    // The operator edits the file before a prepared restart: one table has
    // other settings and a new name, one is gone.
    #[tokio::test(start_paused = true)]
    async fn restart_prepared_with_edited_tables_leaves_no_orphan() {
        for prepared in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.owned_state_path = Some(dir.path().join("fib-owned.json"));
            let mut gone_table = config.tables[0].clone();
            gone_table.name = "gone".to_string();
            gone_table.table_id = 2000;
            config.tables.push(gone_table);
            let mut owned = one_owned_route();
            let mut gone = fib_route(v4(24), ip("192.0.2.1"));
            gone.key.table_id = 2000;
            owned.routes.insert(gone.key, gone.clone());
            persist_owned_state(&config, &owned, &metrics()).unwrap();
            let mut fib = installed_fib(&owned);
            let (rib, _, _) = rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
            let (events, mut seen) = broadcast::channel(8);
            let mut handle = spawn_with_fib_state(
                config.clone(),
                rib.clone(),
                rib,
                installed_fib(&owned),
                metrics(),
                watch::channel(Arc::default()).0,
                events,
                CancellationToken::new(),
                None,
                None,
                false,
                None,
            );
            handle.progress.wait_for(|s| s.initialized).await.unwrap();
            while seen.try_recv().is_ok() {}
            if prepared {
                handle.keep_routes();
                handle.shutdown().await;
            } else {
                handle.task.abort();
                let _ = handle.task.await;
            }
            assert!(seen.try_recv().is_err());

            config.tables.pop();
            config.tables[0].max_routes = Some(1000);
            config.tables[0].name = "renamed".to_string();
            let mut next = load_owned_state(&config);
            let (sender, window) = restart_watch([true, false]);
            let mut window = Some(window);
            restart::begin(&mut window, &mut next, &config, &metrics());
            let empty = rib_with_routes(vec![]);
            let rows =
                reconcile_config_for_test(config.clone(), empty.clone(), &mut fib, &mut next).await;
            if !prepared {
                // An offline edit after a crash: nothing proves who owns the
                // rows, so they stay untouched.
                assert!(next.routes.is_empty());
                assert_eq!(fib.applied, [] as [FibOp; 0]);
                continue;
            }
            assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(row)] if row.key == gone.key));
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].table_name.as_str(), "renamed");
            assert_eq!(rows[0].reason.as_str(), "restart_hold");
            // The mark is used up: a later crash is an ordinary one.
            let saved = std::fs::read_to_string(config.owned_state_path.as_ref().unwrap()).unwrap();
            assert!(!saved.contains("kept_on_purpose"));

            sender.send_modify(|status| status.waiting[0] = false);
            next.recovery = Some(restart::released(&mut window, next.recovery).await);
            reconcile_config_for_test(config, empty, &mut fib, &mut next).await;
            assert!(fib.kernel.routes.is_empty());
        }
    }

    // No writer runs for a VRF that is gone after a prepared stop, so the start
    // itself takes its routes over. A VRF that is still there keeps its own.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn restart_prepared_without_a_vrf_takes_over_its_routes() {
        let dir = tempfile::tempdir().unwrap();
        let config: crate::config::Config = toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             runtime_state_dir = {:?}\n[global.telemetry]\nlog_format = \"json\"\n\
             [[vrfs]]\nname = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = 1000",
            dir.path()
        ))
        .unwrap();
        let receipt = |vrf| dir.path().join(crate::vrf_runtime::route_receipt(vrf));
        for vrf in ["blue", "red"] {
            let mut writer = self::config();
            writer.owned_state_path = Some(receipt(vrf));
            keep_for_next_start(&writer, &mut one_owned_route(), &metrics());
        }
        let (rib, _, _) = rib_with_events(Vec::new());
        {
            use std::os::unix::fs::PermissionsExt as _;
            let owner = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(dir.path(), owner).unwrap();
        }
        let pinned = crate::PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap();
        let store = crate::GrRestartMarkerStore::new(Arc::new(pinned));
        let losses = |vrf: &str| {
            let until = std::time::Instant::now() + Duration::from_mins(2);
            store.for_vrf(vrf).restart_loss(until)
        };
        // A loss of an earlier stop that has run out.
        let expired = dir.path().join("gr-loss-ipv6-vrf-red.toml");
        (store.for_vrf("red").loss_file(crate::LOSS_FILES[1]))
            .write_inner(Duration::ZERO, None, crate::MarkerFaultPoint::None)
            .unwrap();
        assert!(expired.exists());
        crate::vrf_runtime::withdraw_removed(&config, None, (&rib, &rib), losses).await;
        assert!(!expired.exists());
        assert!(
            losses("red").inherited.get().unwrap()[0].is_some(),
            "its IPv4 routes are lost"
        );
        assert_eq!(losses("blue").inherited.get(), Some(&[None; 4]));
        let waits = |vrf| {
            let saved = std::fs::read_to_string(receipt(vrf)).unwrap();
            saved.contains("kept_on_purpose")
        };
        assert!(waits("blue"));
        assert!(!waits("red"));
    }

    // Without a window, for example with no neighbors, nothing else would
    // rewrite the receipt of a prepared stop.
    #[tokio::test(start_paused = true)]
    async fn restart_kept_receipt_is_good_for_one_start() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let best = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib::default();
        reconcile_config_for_test(config.clone(), best.clone(), &mut fib, &mut owned).await;
        fib.applied.clear();
        keep_for_next_start(&config, &mut owned, &metrics());
        let mut next = load_owned_state(&config);
        reconcile_config_for_test(config.clone(), best, &mut fib, &mut next).await;
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        config.tables[0].max_routes = Some(1000);
        assert!(load_owned_state(&config).routes.is_empty());
    }

    // A full disk must not leave every route behind after an ordinary stop.
    #[tokio::test(start_paused = true)]
    async fn ordinary_stop_with_an_unwritable_receipt_still_drains() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        let path = dir.path().join("fib-owned.json");
        config.owned_state_path = Some(path.clone());
        let owned = one_owned_route();
        persist_owned_state(&config, &owned, &metrics()).unwrap();
        let (rib, _, _) = rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
        let (events, mut seen) = broadcast::channel(8);
        let mut handle = spawn_with_fib_state(
            config,
            rib.clone(),
            rib,
            installed_fib(&owned),
            metrics(),
            watch::channel(Arc::default()).0,
            events,
            CancellationToken::new(),
            None,
            Some(owned),
            false,
            None,
        );
        handle.progress.wait_for(|s| s.initialized).await.unwrap();
        while seen.try_recv().is_ok() {}
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        handle.shutdown().await;
        assert_eq!(
            seen.try_recv().map(|event| event.kind),
            Ok(FibRuntimeEventKind::Withdrawn)
        );
    }

    // A neighbor that sends the same route again changes nothing in the
    // kernel. The status still has to say that the route is confirmed.
    #[tokio::test(start_paused = true)]
    async fn restart_unchanged_delta_ends_the_hold_in_the_status() {
        let config = config();
        let token = CancellationToken::new();
        let both = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(v4(25), ip("192.0.2.1")),
        ]);
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib {
            delta_current: true,
            ..FakeFib::default()
        };
        reconcile_config_for_test(config.clone(), both, &mut fib, &mut owned).await;
        fib.applied.clear();
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut owned, &config, &metrics());
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        reconcile_once(
            &config,
            &rib_with_routes(vec![]),
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        let reasons = || {
            reader
                .borrow()
                .iter()
                .map(|row| row.reason.as_str().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(reasons(), ["restart_hold", "restart_hold"]);
        let mut queue = delta::Queue::default();
        let mut unresolved = UnresolvedHolds::default();
        queue.after_pass(
            true,
            &mut fib,
            &config,
            &owned,
            &unresolved,
            &reader.borrow(),
        );
        let mut window = RouteEventWindow::new();
        for (prefix, hop, expected, writes) in [
            (v4(24), "192.0.2.1", ["owned", "restart_hold"], 0),
            (v4(25), "192.0.2.9", ["owned", "owned"], 1),
        ] {
            queue.enqueue(Some(prefix), &mut window);
            assert!(
                queue
                    .apply(
                        &config,
                        &rib_with_routes(vec![route(prefix, ip(hop))]),
                        &mut fib,
                        &metrics(),
                        &status,
                        &broadcast::channel(8).0,
                        &mut owned,
                        &mut unresolved,
                        &token,
                        None,
                    )
                    .await
            );
            assert_eq!(reasons(), expected);
            assert_eq!(fib.applied.len(), writes);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restart_partial_release_retries_after_receipt_failure_without_route_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        let path = dir.path().join("fib-owned.json");
        config.owned_state_path = Some(path.clone());
        let mut owned = one_owned_route();
        let row = fib_route(v6(64), ip("2001:db8::1"));
        owned.routes.insert(row.key, row);
        let (sender, window) = restart_watch([true, true]);
        let (rib, queries, _changes) = rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
        let (events, mut seen) = broadcast::channel(8);
        let mut handle = spawn_with_fib_state(
            config.clone(),
            rib.clone(),
            rib,
            installed_fib(&owned),
            metrics(),
            watch::channel(Arc::default()).0,
            events,
            CancellationToken::new(),
            None,
            Some(owned),
            false,
            Some(window),
        );
        handle.progress.wait_for(|s| s.initialized).await.unwrap();
        let first = load_owned_state(&config).recovery.unwrap();
        assert_eq!(first.waiting, [true, true]);
        let saved = dir.path().join("saved");
        std::fs::rename(&path, &saved).unwrap();
        std::fs::create_dir(&path).unwrap();
        sender.send_modify(|s| s.waiting[0] = false);
        for pass in [2, 3] {
            // Wait for the page request and then a command serviced only
            // between passes, not a progress checkpoint inside the pass.
            handle
                .progress
                .wait_for(|_| queries.load(Ordering::SeqCst) >= pass)
                .await
                .unwrap();
            let (reply, rx) = oneshot::channel();
            handle
                .command_sender()
                .send(FibRuntimeCommand::GetTables { reply })
                .await
                .unwrap();
            rx.await.unwrap();
            if pass == 2 {
                std::fs::remove_dir(&path).unwrap();
                std::fs::rename(&saved, &path).unwrap();
                tokio::time::advance(RECONCILE_INTERVAL).await;
            }
        }
        let saved = load_owned_state(&config).recovery.unwrap();
        assert_eq!(saved.waiting, [false, true]);
        assert_eq!(saved.until_boot_ms, first.until_boot_ms);
        assert!(seen.try_recv().is_err());
        handle.keep_routes();
        handle.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn restart_failed_dump_cannot_carry_a_held_alternate_past_release() {
        let mut owned = one_owned_route();
        let alternate = fib_route(v4(24), ip("192.0.2.9"));
        let mut fib = installed_fib(&owned);
        fib.kernel.routes.get_mut(&alternate.key).unwrap().target = alternate.target.clone();
        owned.in_flight.insert(alternate.key, alternate);
        let (sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config(), &metrics());
        let rib = rib_with_routes(Vec::new());
        fib.fail_dump = Some("lost dump".into());
        reconcile_config_for_test(config(), rib.clone(), &mut fib, &mut owned).await;
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        sender.send_modify(|s| s.waiting[0] = false);
        owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
        fib.fail_dump = None;
        reconcile_config_for_test(config(), rib, &mut fib, &mut owned).await;
        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(row)] if row.target.primary() == ip("192.0.2.9"))
        );
        assert!(fib.kernel.routes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_blocked_withdrawal_waits_only_once_and_alone() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let old = key(v4(24));
        let healthy = v4(25);
        fib.kernel
            .aliases
            .insert(old, vec![fib.kernel.routes[&old].clone()]);
        let (sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config, &metrics());
        sender.send_modify(|status| status.waiting[0] = false);
        owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
        owned.receipt_pending = true;
        let best = rib_with_routes(vec![route(healthy, ip("192.0.2.1"))]);
        let rows = reconcile_config_for_test(config.clone(), best, &mut fib, &mut owned).await;
        assert!(
            rows.iter()
                .any(|row| row.prefix == v4(24) && row.reason.as_str() == "foreign_route_exists")
        );
        assert!(matches!(fib.applied.as_slice(), [FibOp::Add(row)] if row.key == key(healthy)));
        fib.applied.clear();

        // Another crash: the healthy route waits, the blocked one does not.
        let mut next = load_owned_state(&config);
        assert_eq!(next.recovery, None);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut next, &config, &metrics());
        assert!(next.awaits_best(&next.routes[&key(healthy)]));
        assert!(!next.awaits_best(&next.routes[&old]));

        // An accepted best path clears the mark in the saved row too.
        let mut answered = next.clone();
        let both = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(healthy, ip("192.0.2.1")),
        ]);
        let mut same = installed_fib(&next);
        reconcile_config_for_test(config.clone(), both, &mut same, &mut answered).await;
        assert_eq!(
            load_owned_state(&config).routes[&old].replay,
            Replay::Answered
        );

        fib.kernel.aliases.clear();
        let empty = rib_with_routes(vec![]);
        reconcile_config_for_test(config, empty, &mut fib, &mut next).await;
        assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(row)] if row.key == old));
        assert!(fib.kernel.routes.contains_key(&key(healthy)));
    }

    // The delta file could carry the answer too, but an unchanged route writes
    // no line. The full record has to take the mark away.
    #[tokio::test(start_paused = true)]
    async fn restart_mark_is_cleared_on_disk_by_a_small_change() {
        for hop in ["192.0.2.1", "192.0.2.9"] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.owned_state_path = Some(dir.path().join("fib-owned.json"));
            let token = CancellationToken::new();
            let mut owned = one_owned_route();
            let old = key(v4(24));
            let mut fib = installed_fib(&owned);
            fib.delta_current = true;
            let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
            let installed = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
            reconcile_once(
                &config,
                &installed,
                &mut fib,
                &metrics(),
                &status,
                &mut owned,
                &token,
            )
            .await;
            owned.routes.get_mut(&old).unwrap().replay = Replay::Ended;
            persist_owned_state(&config, &owned, &metrics()).unwrap();
            assert_eq!(load_owned_state(&config).routes[&old].replay, Replay::Ended);

            let mut queue = delta::Queue::default();
            let mut unresolved = UnresolvedHolds::default();
            queue.after_pass(
                true,
                &mut fib,
                &config,
                &owned,
                &unresolved,
                &reader.borrow(),
            );
            queue.enqueue(Some(v4(24)), &mut RouteEventWindow::new());
            let rib = rib_with_routes(vec![route(v4(24), ip(hop))]);
            let done = queue
                .apply(
                    &config,
                    &rib,
                    &mut fib,
                    &metrics(),
                    &status,
                    &broadcast::channel(8).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await;
            if !done {
                // The actor answers a refused small change with a full pass.
                reconcile_once(
                    &config,
                    &rib,
                    &mut fib,
                    &metrics(),
                    &status,
                    &mut owned,
                    &token,
                )
                .await;
            }
            let saved = load_owned_state(&config);
            assert_eq!(saved.routes[&old].replay, Replay::Answered, "{hop}");
            assert_eq!(saved.routes[&old].target, fib.kernel.routes[&old].target);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restart_cap_replaces_an_unreplayed_prefix_before_admitting_a_new_best() {
        let mut config = config();
        config.tables[0].max_routes = Some(1);
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let (_sender, window) = restart_watch([true, true]);
        restart::begin(&mut Some(window), &mut owned, &config, &metrics());
        let new = v6(64);
        let rib = rib_with_routes(vec![route(new, ip("2001:db8::1"))]);
        let rows = reconcile_config_for_test(config, rib, &mut fib, &mut owned).await;
        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(old), FibOp::Add(best)]
            if old.key == key(v4(24)) && best.key == key(new))
        );
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(new)]
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].prefix, new);
        assert_eq!(rows[0].state, FibRuntimeState::Installed);
    }

    #[tokio::test(start_paused = true)]
    async fn restart_cap_reserves_replayed_and_new_routes_then_keeps_lowest_missing_keys() {
        let mut config = config();
        config.tables[0].max_routes = Some(3);
        let mut owned = one_owned_route();
        for len in [25, 26] {
            let row = fib_route(v4(len), ip("192.0.2.1"));
            owned.routes.insert(row.key, row);
        }
        let mut fib = installed_fib(&owned);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut owned, &config, &metrics());
        let rib = rib_with_routes(vec![
            route(v4(26), ip("192.0.2.1")),
            route(v4(27), ip("192.0.2.2")),
        ]);
        reconcile_config_for_test(config, rib, &mut fib, &mut owned).await;
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(24)), key(v4(26)), key(v4(27))]
        );
        assert!(owned.routes[&key(v4(24))].held());
        assert_eq!(owned.routes[&key(v4(26))].replay, Replay::Answered);
    }

    #[tokio::test(start_paused = true)]
    async fn restart_cap_counts_alias_blocked_and_refused_withdrawals_until_retry() {
        for blocked in [true, false] {
            let mut config = config();
            config.tables[0].max_routes = Some(1);
            let mut owned = one_owned_route();
            let mut fib = installed_fib(&owned);
            let old = key(v4(24));
            if blocked {
                fib.kernel
                    .aliases
                    .insert(old, vec![fib.kernel.routes[&old].clone()]);
            } else {
                fib.fail_apply
                    .push(FibApplyError::Other("remove refused".into()));
            }
            let (_sender, window) = restart_watch([true, false]);
            restart::begin(&mut Some(window), &mut owned, &config, &metrics());
            let new = v4(25);
            let rib = rib_with_routes(vec![route(new, ip("192.0.2.2"))]);
            let rows =
                reconcile_config_for_test(config.clone(), rib.clone(), &mut fib, &mut owned).await;
            assert_eq!(fib.kernel.routes.keys().copied().collect::<Vec<_>>(), [old]);
            let rejected = rows.iter().find(|row| row.prefix == new).unwrap();
            assert_eq!(rejected.reason.as_str(), "route_limit_exceeded");
            assert_eq!(rejected.sampling.as_ref().unwrap().total_rows, 1);
            fib.kernel.aliases.clear();
            reconcile_config_for_test(config, rib, &mut fib, &mut owned).await;
            assert_eq!(
                fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
                [key(new)]
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restart_dynamic_only_keeps_routes_through_empty_rib_until_deadline_and_selection() {
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        let (sender, window) = restart_watch([false; 2]);
        let mut window = Some(window.with_dynamic([true, false]));
        restart::begin(&mut window, &mut owned, &config(), &metrics());
        let empty = rib_with_routes(vec![]);
        reconcile_config_for_test(config(), empty.clone(), &mut fib, &mut owned).await;
        assert!(fib.kernel.routes.contains_key(&key(v4(24))));
        assert!(
            tokio::time::timeout(
                Duration::from_secs(119),
                restart::released(&mut window, owned.recovery)
            )
            .await
            .is_err()
        );
        sender.send_modify(|s| s.selecting[0] = true);
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                restart::released(&mut window, owned.recovery)
            )
            .await
            .is_err()
        );
        sender.send_modify(|s| s.selecting[0] = false);
        owned.recovery = Some(
            tokio::time::timeout(
                Duration::from_secs(1),
                restart::released(&mut window, owned.recovery),
            )
            .await
            .expect("release after deadline and completed selection"),
        );
        reconcile_config_for_test(config(), empty, &mut fib, &mut owned).await;
        assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(row)] if row.key == key(v4(24))));
        assert!(fib.kernel.routes.is_empty());
    }

    fn policy_snapshot(dir: &Path, prefixes: &str) -> Arc<crate::config::AcceptedConfigSnapshot> {
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
listen_port = 179
router_id = "192.0.2.1"
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["edge.rpol"]
[policy.datasets.selected]
path = "selected.list"
[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
policy = "install"
"#,
            ),
        )
        .unwrap();
        std::fs::write(dir.join("edge.rpol"), "dataset prefix-set selected\npolicy install { default-action reject term chosen { if route.prefix in selected { accept } } }\n").unwrap();
        std::fs::write(dir.join("selected.list"), prefixes).unwrap();
        Arc::new(crate::config::AcceptedConfigSnapshot::load(&path, None).unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn fib_policy_dataset_publication_and_undo_only_write_changed_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let both = policy_snapshot(dir.path(), "203.0.113.0/24\n203.0.113.0/25\n");
        let one = policy_snapshot(dir.path(), "203.0.113.0/25\n");
        let (publish, accepted) = watch::channel(Arc::clone(&both));
        let mut cfg = config_with(both.config_ref().fib_tables.clone());
        cfg.policies = Policies::resolve(&cfg.tables, Some(&both)).unwrap();
        cfg.accepted = Some(accepted);
        let rib = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(v4(25), ip("192.0.2.1")),
        ]);
        let (status, mut rows) = watch::channel(Arc::default());
        let (events, mut changes) = broadcast::channel(16);
        let registry = Registry::new();
        let handle = spawn_with_fib(
            cfg,
            rib.clone(),
            rib,
            FakeFib::default(),
            BgpMetrics::with_registry(registry.clone()),
            status,
            events,
            CancellationToken::new(),
            None,
        );
        rows.changed().await.unwrap();
        assert_eq!(rows.borrow().len(), 2);
        for _ in 0..2 {
            assert_eq!(
                changes.recv().await.unwrap().kind,
                FibRuntimeEventKind::Installed
            );
        }
        for (snapshot, expected) in [
            (one, FibRuntimeEventKind::Withdrawn),
            (both, FibRuntimeEventKind::Installed),
        ] {
            publish.send_replace(snapshot);
            tokio::time::timeout(Duration::from_secs(2), rows.changed())
                .await
                .unwrap()
                .unwrap();
            let event = changes.recv().await.unwrap();
            assert_eq!(event.kind, expected);
            assert_eq!(event.prefix, v4(24));
            assert!(changes.is_empty());
            let rows = rows.borrow();
            assert_eq!(rows.len(), 2);
            assert!(
                rows.iter()
                    .any(|row| row.prefix == v4(25) && row.state == FibRuntimeState::Installed)
            );
            assert_eq!(
                rows.iter().any(|row| row.reason == "policy_denied"),
                expected == FibRuntimeEventKind::Withdrawn
            );
        }
        assert!((rejected_metric_value(&registry, "policy_denied") - 1.0).abs() < f64::EPSILON);
        handle.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn fib_policy_offline_edit_keeps_receipt_until_hold_release_and_respects_drift() {
        for prepared in [false, true] {
            for drift in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let mut cfg = config();
                cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
                let mut owned = one_owned_route();
                let mut fib = installed_fib(&owned);
                if prepared {
                    keep_for_next_start(&cfg, &mut owned, &metrics());
                } else {
                    persist_owned_state(&cfg, &owned, &metrics()).unwrap();
                }
                let snapshot = policy_snapshot(dir.path(), "203.0.113.0/25\n");
                cfg.tables[0].policy = Some("install".into());
                cfg.policies = Policies::resolve(&cfg.tables, Some(&snapshot)).unwrap();
                let mut recovered = load_owned_state(&cfg);
                assert_eq!(recovered.routes.len(), 1);
                let (sender, window) = restart_watch([true, false]);
                let mut window = Some(window);
                restart::begin(&mut window, &mut recovered, &cfg, &metrics());
                let rib = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
                let rows =
                    reconcile_config_for_test(cfg.clone(), rib.clone(), &mut fib, &mut recovered)
                        .await;
                assert!(rows.iter().any(|row| row.reason == "restart_hold"));
                assert_eq!(fib.applied, [] as [FibOp; 0]);
                if drift {
                    fib.kernel.routes.get_mut(&key(v4(24))).unwrap().target =
                        FibRouteTarget::single(ip("192.0.2.99"));
                }
                sender.send_modify(|status| status.waiting[0] = false);
                recovered.recovery = Some(restart::released(&mut window, recovered.recovery).await);
                let rows = reconcile_config_for_test(cfg, rib, &mut fib, &mut recovered).await;
                assert!(rows.iter().any(|row| row.reason == "policy_denied"));
                assert!(recovered.routes.is_empty());
                assert_eq!(fib.kernel.routes.is_empty(), !drift);
                assert_eq!(fib.applied.len(), usize::from(!drift));
            }
        }
    }

    /// During the hold a rejected best path is no answer: a single update
    /// must not withdraw the row before the release, or count rejections.
    #[tokio::test(start_paused = true)]
    async fn fib_policy_denial_in_a_single_update_keeps_a_held_row() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config();
        cfg.tables[0].policy = Some("install".into());
        let snapshot = policy_snapshot(dir.path(), "203.0.113.0/25\n");
        cfg.policies = Policies::resolve(&cfg.tables, Some(&snapshot)).unwrap();
        let token = CancellationToken::new();
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        fib.delta_current = true;
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut owned, &cfg, &metrics());
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let none = rib_with_routes(vec![]);
        reconcile_once(
            &cfg,
            &none,
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &token,
        )
        .await;
        let mut queue = delta::Queue::default();
        let mut unresolved = UnresolvedHolds::default();
        queue.after_pass(true, &mut fib, &cfg, &owned, &unresolved, &reader.borrow());
        // The /26 was never installed: only a full pass can count it now.
        for (prefix, permitted) in [(v4(25), true), (v4(26), false), (v4(24), false)] {
            queue.enqueue(Some(prefix), &mut RouteEventWindow::new());
            let done = queue
                .apply(
                    &cfg,
                    &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
                    &mut fib,
                    &metrics(),
                    &status,
                    &broadcast::channel(8).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await;
            assert_eq!(done, permitted, "{prefix}: a full pass decides a denial");
            assert!(owned.routes.contains_key(&key(v4(24))), "{prefix}: held");
            assert_eq!(fib.applied.len(), 1, "only the /25 is new");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fib_policy_randomized_history_matches_fresh_kernel_with_same_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let catalogs = [
            policy_snapshot(dir.path(), "203.0.113.0/24\n203.0.113.0/26\n"),
            policy_snapshot(dir.path(), "203.0.113.0/25\n203.0.113.0/27\n"),
        ];
        let mut cfg = config();
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let mut present = 15u32;
        let mut catalog = 0;
        let mut seed = 0xa7c9_35d1u32;
        for step in 0..120 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            match seed % 6 {
                0 | 1 => present ^= 1 << ((seed >> 8) % 4),
                2 => {
                    cfg.tables[0].policy = cfg.tables[0].policy.is_none().then(|| "install".into());
                }
                3 => catalog ^= 1,
                4 => {
                    cfg.tables[0].max_routes =
                        [None, Some(1), Some(2), Some(4)][(seed >> 8) as usize % 4];
                }
                _ => {
                    persist_owned_state(&cfg, &owned, &metrics()).unwrap();
                    owned = load_owned_state(&cfg);
                }
            }
            cfg.policies = Policies::resolve(&cfg.tables, Some(&catalogs[catalog])).unwrap();
            let routes = (0..4u8)
                .filter(|i| present & (1 << i) != 0)
                .map(|i| route(v4(24 + i), ip("192.0.2.1")))
                .collect();
            let rib = rib_with_routes(routes);
            let mut fresh = FakeFib::default();
            let mut receipts = FibOwnedState::default();
            // A frozen table retains eligible owned rows, unlike a cold empty
            // table. Seed only those receipts when comparing the two starts.
            let eligible = present
                & if cfg.tables[0].policy.is_some() {
                    [5, 10][catalog]
                } else {
                    15
                };
            if cfg.tables[0]
                .max_routes
                .is_some_and(|cap| eligible.count_ones() > cap)
            {
                receipts.routes.clone_from(&owned.routes);
                fresh = installed_fib(&receipts);
            }
            let mut cold = cfg.clone();
            cold.owned_state_path = None;
            reconcile_config_for_test(cold, rib.clone(), &mut fresh, &mut receipts).await;
            reconcile_config_for_test(cfg.clone(), rib, &mut fib, &mut owned).await;
            assert_eq!(fib.kernel.routes, fresh.kernel.routes, "step {step}");
            assert_eq!(owned.routes, receipts.routes, "step {step}");
        }
    }

    // ---- random histories of table policies through the live actor ----

    const HIST_RPOL: [&str; 2] = [
        r#"
dataset prefix-set chosen
policy by-set { default-action reject term t { if route.prefix in chosen { accept } } }
policy by-community { default-action reject term t { if route.communities has 65000:1 { accept } } }
policy by-rpki { default-action reject term t { if route.rpki == valid { accept } } }
policy by-aspa { default-action accept term t { if route.aspa == invalid { reject } } }
policy by-med { default-action reject term t { if route.med <= 50 { accept } } }
policy by-path { default-action reject term t { if route.as-path contains 65011 { accept } } }
policy by-asn { default-action reject term t { if peer.asn == 65011 { accept } } }
policy by-group { default-action reject term t { if peer.group == "core" { accept } } }
policy by-next-hop { default-action reject term t { if route.next-hop == 192.0.2.1 { accept } } }
"#,
        r#"
dataset prefix-set chosen
policy by-set { default-action accept term t { if route.prefix in chosen { reject } } }
policy by-community { default-action accept term t { if route.communities has 65000:1 { reject } } }
policy by-rpki { default-action accept term t { if route.rpki == valid { reject } } }
policy by-aspa { default-action reject term t { if route.aspa == invalid { accept } } }
policy by-med { default-action accept term t { if route.med <= 50 { reject } } }
policy by-path { default-action accept term t { if route.as-path contains 65011 { reject } } }
policy by-asn { default-action accept term t { if peer.asn == 65011 { reject } } }
policy by-group { default-action accept term t { if peer.group == "core" { reject } } }
policy by-next-hop { default-action accept term t { if route.next-hop == 192.0.2.1 { reject } } }
"#,
    ];
    const HIST_NAMES: [&str; 9] = [
        "by-set",
        "by-community",
        "by-rpki",
        "by-aspa",
        "by-med",
        "by-path",
        "by-asn",
        "by-group",
        "by-next-hop",
    ];
    const HIST_SETS: [[usize; 4]; 2] = [[0, 2, 5, 7], [1, 2, 4, 6]];

    /// The prefixes that the histories name, then `extra` host routes.
    fn hist_prefixes(extra: u32) -> Vec<Prefix> {
        let p4 = |third, len| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, third, 0), len));
        let p6 = |seg, len| {
            Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, seg, 0, 0, 0, 0, 0),
                len,
            ))
        };
        let named = [
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
            p4(0, 24),
            p4(0, 25),
            p4(2, 24),
            p4(3, 24),
            Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
            p6(1, 48),
            p6(1, 64),
            // A foreign program owns this one in the first table.
            p4(9, 24),
        ];
        let hosts = (0..extra).map(|index| wide_prefix(0x0a02_0000 + index));
        named.into_iter().chain(hosts).collect()
    }

    #[derive(Clone, Copy)]
    struct HistPath {
        peer: usize,
        hop: usize,
        community: bool,
        rpki: usize,
        aspa: usize,
        med: u32,
    }

    fn hist_route(prefix: Prefix, path: HistPath) -> Route {
        use rustbgpd_wire::{AsPath, AsPathSegment, AspaValidation, Origin, PathAttribute};
        let v4 = matches!(prefix, Prefix::V4(_));
        let hop = match (v4, path.hop) {
            (true, 0) => "192.0.2.1",
            (true, _) => "192.0.2.2",
            (false, 0) => "2001:db8:f::1",
            (false, _) => "2001:db8:f::2",
        };
        let asn = [65_011, 65_012][path.peer];
        let mut route = route_from_peer(
            prefix,
            ip(hop),
            RouteOrigin::Ebgp,
            0,
            ip(["198.51.100.1", "198.51.100.2"][path.peer]),
        );
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![asn, 65_100])],
            }),
            PathAttribute::Med(path.med),
        ];
        if path.community {
            attributes.push(PathAttribute::Communities(vec![(65_000 << 16) | 1]));
        }
        route.attributes = rustbgpd_rib::AttrSet::new(attributes);
        route.validation_state = [
            rustbgpd_wire::RpkiValidation::Valid,
            rustbgpd_wire::RpkiValidation::Invalid,
            rustbgpd_wire::RpkiValidation::NotFound,
        ][path.rpki];
        route.aspa_state = [
            AspaValidation::Valid,
            AspaValidation::Invalid,
            AspaValidation::Unknown,
        ][path.aspa];
        route.aspa_context = AspaContextId::intern_scoped(
            rustbgpd_rpki::aspa_verify::validation_context(asn, None),
            None,
        );
        route
    }

    /// What the policy text says, without the policy engine.
    fn hist_admits(
        name: &str,
        flipped: bool,
        set: usize,
        index: usize,
        path: HistPath,
        groups: [bool; 2],
    ) -> bool {
        let v4 = !(5..8).contains(&index);
        let first = match name {
            "by-set" => HIST_SETS[set].contains(&index),
            "by-community" => path.community,
            "by-rpki" => path.rpki == 0,
            "by-aspa" => path.aspa != 1,
            "by-med" => path.med <= 50,
            "by-path" | "by-asn" => path.peer == 0,
            "by-group" => groups[path.peer],
            "by-next-hop" => v4 && path.hop == 0,
            _ => unreachable!(),
        };
        first != flipped
    }

    fn hist_snapshot(flipped: usize, set: usize) -> Arc<crate::config::AcceptedConfigSnapshot> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nlisten_port = 179\nrouter_id = \"192.0.2.1\"\n\
                 [global.telemetry]\nlog_format = \"json\"\n[policy]\nrpol_files = [\"e.rpol\"]\n\
                 [policy.datasets.chosen]\npath = \"chosen.list\"\n",
            ),
        )
        .unwrap();
        std::fs::write(dir.path().join("e.rpol"), HIST_RPOL[flipped]).unwrap();
        let prefixes = hist_prefixes(0);
        let list: Vec<_> = HIST_SETS[set]
            .iter()
            .map(|&i| prefixes[i].to_string())
            .collect();
        std::fs::write(dir.path().join("chosen.list"), list.join("\n") + "\n").unwrap();
        Arc::new(crate::config::AcceptedConfigSnapshot::load(&path, None).unwrap())
    }

    #[derive(Default)]
    struct HistRib {
        paths: BTreeMap<usize, Vec<HistPath>>,
        groups: [bool; 2],
    }

    fn hist_rib(
        named: &[Prefix],
        state: &Arc<std::sync::Mutex<HistRib>>,
        events: &broadcast::Sender<Option<Prefix>>,
    ) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        let (state, events) = (Arc::clone(state), events.clone());
        let named = named.to_vec();
        tokio::spawn(async move {
            let version = rustbgpd_rib::RoutePageVersion::default();
            while let Some(update) = rx.recv().await {
                let all = |max_paths| {
                    let routes: Vec<_> = state
                        .lock()
                        .unwrap()
                        .paths
                        .iter()
                        .flat_map(|(&i, paths)| {
                            let prefix = named[i];
                            paths.iter().map(move |&path| hist_route(prefix, path))
                        })
                        .collect();
                    routes_to_candidates(&routes, max_paths)
                };
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: all(max_paths),
                            next_cursor: None,
                            observed_version: version,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let all = all(max_paths);
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: {
                                let v6 = all
                                    .iter()
                                    .filter(|c| matches!(c.best.prefix, Prefix::V6(_)))
                                    .count();
                                [all.len() - v6, v6]
                            },
                            candidates: prefixes
                                .iter()
                                .map(|p| all.iter().find(|c| c.best.prefix == *p).cloned())
                                .collect(),
                            observed_version: version,
                        }));
                    }
                    RibUpdate::QueryPeerGroupsVersioned { reply, .. } => {
                        let groups = state.lock().unwrap().groups;
                        let _ = reply.send(Ok(rustbgpd_rib::VersionedPeerGroups {
                            groups: ["198.51.100.1", "198.51.100.2"]
                                .iter()
                                .zip(groups)
                                .map(|(peer, core)| {
                                    let name = if core { "core" } else { "edge" };
                                    (PeerId::from_addr(ip(peer)), name.to_string())
                                })
                                .collect(),
                            observed_version: version,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version,
                            peer_groups: version,
                        }));
                    }
                    RibUpdate::SubscribeFibCandidateChanges { reply } => {
                        let _ = reply.send(events.subscribe());
                    }
                    _ => {}
                }
            }
        });
        tx
    }

    struct HistRng(u64);
    impl HistRng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from((self.0 >> 11) % n as u64).unwrap()
        }
        fn path(&mut self) -> HistPath {
            HistPath {
                peer: self.below(2),
                hop: self.below(2),
                community: self.below(2) == 0,
                rpki: self.below(3),
                aspa: self.below(3),
                med: [10, 50, 51, 900][self.below(4)],
            }
        }
        fn tables(&mut self) -> Vec<FibTableConfig> {
            let mut tables = Vec::new();
            for (name, id, metric) in [("a", 1000, 200), ("b", 1001, 200), ("c", 1000, 300)] {
                if name != "a" && self.below(3) == 0 {
                    continue;
                }
                let families: &[&str] = [
                    &["ipv4_unicast", "ipv6_unicast"][..],
                    &["ipv4_unicast"][..],
                    &["ipv6_unicast"][..],
                ][self.below(4).saturating_sub(1)];
                let mut table = table(name, id, metric, families);
                if self.below(5) != 0 {
                    table.policy = Some(HIST_NAMES[self.below(HIST_NAMES.len())].to_string());
                }
                if self.below(4) == 0 {
                    table.allowed_neighbors = vec!["198.51.100.2".to_string()];
                }
                table.max_routes = [None, None, None, Some(2), Some(4)][self.below(5)];
                table.maximum_paths = [None, Some(2)][self.below(2)];
                tables.push(table);
            }
            tables
        }
    }

    #[derive(Default)]
    struct WideRib {
        /// One path for each route.
        paths: BTreeMap<u32, HistPath>,
        /// Arrives while the next exact read runs.
        late: Option<(u32, HistPath)>,
        rows_read: usize,
    }

    /// Answers from a large table and counts the rows that it hands out.
    fn counting_rib(
        state: &Arc<std::sync::Mutex<WideRib>>,
        events: &broadcast::Sender<Option<Prefix>>,
    ) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        let (state, events) = (Arc::clone(state), events.clone());
        tokio::spawn(async move {
            let version = rustbgpd_rib::RoutePageVersion::default();
            let index = |prefix: Prefix| match prefix {
                Prefix::V4(prefix) => u32::from(prefix.addr),
                Prefix::V6(_) => unreachable!(),
            };
            let candidate = |index: u32, path: HistPath| {
                let route = hist_route(wide_prefix(index), path);
                routes_to_candidates(&[route], 1).remove(0)
            };
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage { after, reply, .. } => {
                        let mut state = state.lock().unwrap();
                        let mut next = state
                            .paths
                            .range(after.map_or(0, |prefix| index(prefix) + 1)..)
                            .take(1_001)
                            .map(|(&index, &path)| candidate(index, path));
                        let candidates: Vec<_> = next.by_ref().take(1_000).collect();
                        let more = next.next().is_some();
                        state.rows_read += candidates.len();
                        let last = candidates.last().map(|c| c.best.prefix);
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            next_cursor: last.filter(|_| more),
                            candidates,
                            observed_version: version,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes, reply, ..
                    } => {
                        let mut state = state.lock().unwrap();
                        state.rows_read += prefixes.len();
                        if let Some((index, path)) = state.late.take() {
                            state.paths.insert(index, path);
                            let _ = events.send(Some(wide_prefix(index)));
                        }
                        let read = |&prefix: &Prefix| {
                            let index = index(prefix);
                            state.paths.get(&index).map(|&path| candidate(index, path))
                        };
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            // The IPv6 routes are for other tables.
                            best_routes: [state.paths.len(), 7],
                            candidates: prefixes.iter().map(read).collect(),
                            observed_version: version,
                        }));
                    }
                    RibUpdate::QueryPeerGroupsVersioned { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::VersionedPeerGroups {
                            groups: std::collections::HashMap::new(),
                            observed_version: version,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version,
                            peer_groups: version,
                        }));
                    }
                    RibUpdate::SubscribeFibCandidateChanges { reply } => {
                        let _ = reply.send(events.subscribe());
                    }
                    _ => {}
                }
            }
        });
        tx
    }

    fn wide_prefix(index: u32) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32))
    }

    #[tokio::test(start_paused = true)]
    async fn next_hop_reads_and_candidate_changes_make_progress_together() {
        // Sample the backlog when the worker replies, not when the executor
        // happens to poll the client again (the queue may be empty by then).
        struct AtReply {
            events: broadcast::Sender<Option<Prefix>>,
            remaining: mpsc::UnboundedSender<usize>,
        }
        impl std::task::Wake for AtReply {
            fn wake(self: Arc<Self>) {
                self.remaining.send(self.events.len()).unwrap();
            }
        }

        let (events, _) = broadcast::channel(64);
        let state = Arc::new(std::sync::Mutex::new(WideRib::default()));
        let (mut handle, _status, _guards) =
            spawn_wide(&state, &events, Vec::new(), "by-community");
        handle.progress.wait_for(|s| s.initialized).await.unwrap();
        for i in 0..64 {
            events.send(Some(wide_prefix(i))).unwrap();
        }
        let (remaining, mut counts) = mpsc::unbounded_channel();
        let waker = std::task::Waker::from(Arc::new(AtReply {
            events: events.clone(),
            remaining,
        }));
        let mut replies = Vec::new();
        for _ in 0..4 {
            let (reply, mut rx) = oneshot::channel();
            handle
                .next_hops
                .try_send(rustbgpd_api::rib_service::NextHopQuery {
                    address: None,
                    after: None,
                    reply,
                })
                .unwrap();
            assert!(
                Pin::new(&mut rx)
                    .poll(&mut std::task::Context::from_waker(&waker))
                    .is_pending()
            );
            replies.push(rx);
        }
        let first = tokio::time::timeout(Duration::from_secs(1), counts.recv())
            .await
            .unwrap()
            .unwrap();
        let mut last = first;
        for _ in 1..replies.len() {
            last = tokio::time::timeout(Duration::from_secs(1), counts.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert!(
            last > 0 && last < first,
            "backlog at replies: {first} → {last}"
        );
        handle.shutdown().await;
    }

    /// One table with one of the history policies.
    fn spawn_wide(
        state: &Arc<std::sync::Mutex<WideRib>>,
        events: &broadcast::Sender<Option<Prefix>>,
        allowed_neighbors: Vec<String>,
        policy: &str,
    ) -> (
        FibRuntimeHandle,
        watch::Receiver<Arc<FibStatusRows>>,
        impl Sized,
    ) {
        let rib = counting_rib(state, events);
        let mut edge = table("edge", 1000, 200, &["ipv4_unicast"]);
        edge.policy = Some(policy.to_string());
        edge.allowed_neighbors = allowed_neighbors;
        let snapshot = hist_snapshot(0, 0);
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config_with(vec![edge]);
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
        cfg.policies = Policies::resolve(&cfg.tables, Some(&snapshot)).unwrap();
        let (publish, accepted) = watch::channel(snapshot);
        cfg.accepted = Some(accepted);
        let (status_tx, status) = watch::channel(Arc::new(FibStatusRows::default()));
        let fib = FakeFib {
            delta_current: true,
            ..FakeFib::default()
        };
        let handle = spawn_with_fib(
            cfg,
            rib.clone(),
            rib,
            fib,
            metrics(),
            status_tx,
            broadcast::channel(256).0,
            CancellationToken::new(),
            None,
        );
        (handle, status, (publish, dir))
    }

    /// A new route can reach the best-route count before its own event is
    /// handled. That is no reason to read the whole table.
    #[tokio::test(start_paused = true)]
    async fn fib_policy_change_during_a_read_does_not_read_the_table() {
        let mut path = HistRng(7).path();
        let paths = (0..1_000)
            .map(|index| {
                path.community = index >= 10;
                // The neighbor filter rejects the first one.
                path.peer = usize::from(index > 0);
                (index, path)
            })
            .collect();
        path.med = 900;
        let state = Arc::new(std::sync::Mutex::new(WideRib {
            paths,
            ..WideRib::default()
        }));
        let (events, _) = broadcast::channel(64);
        let (handle, status, _guards) = spawn_wide(
            &state,
            &events,
            vec!["198.51.100.2".to_string()],
            "by-community",
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(status.borrow().len(), 1_000);
        {
            let mut state = state.lock().unwrap();
            state.rows_read = 0;
            state.late = Some((2_000, path));
            state.paths.insert(1_000, path);
        }
        events.send(Some(wide_prefix(1_000))).unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let check = |denied, all, rows_read| {
            let rows = status.borrow();
            let shown: Vec<_> = (rows.iter())
                .filter(|row| row.reason == "policy_denied")
                .collect();
            assert_eq!((shown.len(), rows.len()), (denied, all));
            assert!(shown.iter().all(|row| row.sampling.is_none()), "{shown:?}");
            assert_eq!(state.lock().unwrap().rows_read, rows_read);
        };
        check(9, 1_002, 2);
        path.community = false;
        state.lock().unwrap().paths.insert(3_000, path);
        events.send(Some(wide_prefix(3_000))).unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        check(10, 1_003, 3);
        handle.task.abort();
    }

    /// The neighbor of a route is known from the route. Only its group can
    /// change alone, so only a policy that reads the group needs full passes.
    #[tokio::test(start_paused = true)]
    async fn fib_policy_on_the_neighbor_asn_reads_one_row_for_a_change() {
        for (policy, one_row) in [("by-asn", true), ("by-group", false)] {
            let path = HistRng(7).path();
            let paths = (0..1_000)
                .map(|index| {
                    let peer = usize::from(index >= 10);
                    (index, HistPath { peer, ..path })
                })
                .collect();
            let state = Arc::new(std::sync::Mutex::new(WideRib {
                paths,
                ..WideRib::default()
            }));
            let (events, _) = broadcast::channel(64);
            let (handle, status, _guards) = spawn_wide(&state, &events, Vec::new(), policy);
            tokio::time::sleep(Duration::from_secs(1)).await;
            {
                let mut state = state.lock().unwrap();
                state.rows_read = 0;
                state.paths.insert(5_000, HistPath { peer: 0, ..path });
            }
            events.send(Some(wide_prefix(5_000))).unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            if one_row {
                let shown = status.borrow();
                let installed = |row: &&FibRuntimeStatus| row.state == FibRuntimeState::Installed;
                assert_eq!(shown.iter().filter(installed).count(), 11);
                assert_eq!(shown[0].sampling.as_ref().unwrap().total_rows, 990);
            }
            let read = state.lock().unwrap().rows_read;
            assert_eq!(read == 1, one_row, "{policy}: {read} rows read");
            handle.task.abort();
        }
    }

    /// A route that the policy rejects is settled. However many there are,
    /// one change reads one row, and the shown total stays exact.
    #[tokio::test(start_paused = true)]
    async fn fib_policy_change_reads_one_row_however_many_routes_are_rejected() {
        const FIRST: u32 = 0x0a00_0000;
        let mut work = Vec::new();
        for rejected in [1_000_u32, 100_000] {
            let mut rng = HistRng(7);
            let mut table_rows = BTreeMap::new();
            for offset in 0..rejected + 100 {
                let mut path = rng.path();
                path.community = offset % (rejected / 100 + 1) == 0;
                table_rows.insert(FIRST + offset, path);
            }
            let state = Arc::new(std::sync::Mutex::new(WideRib {
                paths: table_rows,
                ..WideRib::default()
            }));
            let (events, _) = broadcast::channel(1_024);
            let (handle, status, _guards) = spawn_wide(&state, &events, Vec::new(), "by-community");
            let check = |at: &str| {
                let state = &state.lock().unwrap().paths;
                let shown = status.borrow();
                let (denied, installed): (Vec<_>, Vec<_>) =
                    shown.iter().partition(|row| row.reason == "policy_denied");
                let want: Vec<_> = state
                    .iter()
                    .filter(|(_, path)| path.community)
                    .map(|(&index, &path)| {
                        let route = hist_route(wide_prefix(index), path);
                        (route.prefix, Some(route.next_hop))
                    })
                    .collect();
                let got: Vec<_> = installed.iter().map(|r| (r.prefix, r.next_hop)).collect();
                let differ = got.iter().zip(&want).find(|(got, want)| got != want);
                assert_eq!((got.len(), differ), (want.len(), None), "{at}: installed");
                let refused: BTreeMap<_, _> = state
                    .iter()
                    .filter(|(_, path)| !path.community)
                    .map(|(&index, &path)| {
                        let route = hist_route(wide_prefix(index), path);
                        (route.prefix.to_string(), route.peer.addr())
                    })
                    .collect();
                for row in &denied {
                    let peer = refused.get(&row.prefix.to_string()).copied();
                    assert_eq!(row.peer, peer, "{at}: {} is no example", row.prefix);
                    let sampling = row.sampling.as_ref().unwrap();
                    assert_eq!(sampling.total_rows, refused.len() as u64, "{at}: total");
                    assert_eq!(sampling.sampled_rows, denied.len() as u64, "{at}: examples");
                }
                denied.len()
            };
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(check("start"), 128);

            let mut most = 0;
            for step in 0..60 {
                // Half of the changes hit the routes shown as examples.
                let size = [200, rejected + 100][rng.below(2)];
                let index = FIRST + u32::try_from(rng.below(size as usize)).unwrap();
                let op = rng.below(5);
                let changed = {
                    let state = &mut state.lock().unwrap().paths;
                    match (op, state.get_mut(&index)) {
                        (0, Some(_)) => {
                            state.remove(&index);
                            index
                        }
                        (1 | 2, Some(path)) => {
                            path.community ^= true;
                            index
                        }
                        (3, Some(path)) => {
                            path.peer ^= 1;
                            path.hop ^= 1;
                            index
                        }
                        _ => {
                            let new = FIRST + rejected + 1_000 + step;
                            state.insert(new, rng.path());
                            new
                        }
                    }
                };
                let before = state.lock().unwrap().rows_read;
                events.send(Some(wide_prefix(changed))).unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                most = most.max(state.lock().unwrap().rows_read - before);
                check(&format!("{rejected} rejected, step {step}, op {op}"));
            }
            work.push(most);

            // The examples leave together: one pass over the table finds new ones.
            let gone: Vec<_> = (FIRST..FIRST + 200).collect();
            for index in gone {
                if state.lock().unwrap().paths.remove(&index).is_some() {
                    events.send(Some(wide_prefix(index))).unwrap();
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(check("refilled"), 128);
            handle.task.abort();
        }
        assert_eq!(work, [1, 1], "rows read for one change");
    }

    type HistKernel = BTreeMap<FibRouteKey, FibKernelRoute>;

    async fn hist_replace(
        handle: &FibRuntimeHandle,
        tables: Vec<FibTableConfig>,
    ) -> OwnedFibReplaceOutcome {
        let (reply, answer) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables { tables, reply })
            .await
            .unwrap();
        answer.await.unwrap()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one history: its events, the expected rows and the comparison"
    )]
    async fn hist_run(seed: u64, steps: usize, delta: bool) -> [usize; 5] {
        let mut rng = HistRng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        // With many, a table rejects more routes than the status shows.
        let extra = if seed % 3 == 0 { 300 } else { 0 };
        let prefixes = hist_prefixes(extra);
        let catalogs: Vec<_> = (0..4).map(|i| hist_snapshot(i / 2, i % 2)).collect();
        let dir = tempfile::tempdir().unwrap();
        let foreign_key = FibRouteKey {
            table_id: 1000,
            metric: 200,
            prefix: prefixes[8],
        };
        let foreign = FibKernelRoute {
            target: FibRouteTarget::single(ip("192.0.2.99")),
            protocol: 4,
        };
        // Linux never offers fast updates while the table holds such a row.
        let foreign = (!delta).then_some(foreign);
        let mut rows = HistKernel::new();
        rows.extend(foreign.clone().map(|row| (foreign_key, row)));
        let kernel = Arc::new(std::sync::Mutex::new(rows));
        let state = Arc::new(std::sync::Mutex::new(HistRib {
            paths: (0..prefixes.len()).map(|i| (i, vec![rng.path()])).collect(),
            groups: [true, false],
        }));
        let (events, _) = broadcast::channel(64);
        let rib = hist_rib(&prefixes, &state, &events);
        let mut catalog = rng.below(4);
        let mut tables = rng.tables();
        let (mut publish, accepted) = watch::channel(Arc::clone(&catalogs[catalog]));
        let start =
            |tables: &Vec<FibTableConfig>,
             accepted: watch::Receiver<Arc<crate::config::AcceptedConfigSnapshot>>| {
                let mut cfg = config_with(tables.clone());
                cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
                cfg.policies = Policies::resolve(tables, Some(&accepted.borrow())).unwrap();
                cfg.accepted = Some(accepted);
                let mirror = Arc::clone(&kernel);
                let mut fib = FakeFib {
                    delta_current: delta,
                    on_apply: Some(Box::new(move |op| {
                        let mut rows = mirror.lock().unwrap();
                        match op {
                            FibOp::Add(r) | FibOp::Adopt(r) | FibOp::Replace { desired: r, .. } => {
                                rows.insert(
                                    r.key,
                                    FibKernelRoute {
                                        target: r.target.clone(),
                                        protocol: r.protocol,
                                    },
                                );
                            }
                            FibOp::Remove(r) => {
                                rows.remove(&r.key);
                            }
                            FibOp::Forget(_) => {}
                        }
                    })),
                    ..FakeFib::default()
                };
                fib.kernel.routes.clone_from(&kernel.lock().unwrap());
                let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
                let (event_tx, _) = broadcast::channel(256);
                let handle = spawn_with_fib(
                    cfg,
                    rib.clone(),
                    rib.clone(),
                    fib,
                    metrics(),
                    status_tx,
                    event_tx,
                    CancellationToken::new(),
                    None,
                );
                (handle, status_rx)
            };
        let (mut handle, mut status) = start(&tables, accepted);
        let mut counts = [0; 5];
        let mut before = BTreeSet::new();
        let limit = |table: &FibTableConfig| table.max_routes.map_or(usize::MAX, |n| n as usize);
        for step in 0..steps {
            // The highest limit each table had during this step.
            let mut highest: BTreeMap<_, _> =
                tables.iter().map(|t| (t.table_id, limit(t))).collect();
            let mut trace = String::new();
            for _ in 0..=rng.below(3) {
                let op = rng.below(12);
                trace.extend([" ", &op.to_string()]);
                match op {
                    0..=4 => {
                        let index = [9, prefixes.len()][rng.below(2)];
                        let index = rng.below(index);
                        {
                            let mut rib = state.lock().unwrap();
                            match rng.below(5) {
                                0 => {
                                    rib.paths.remove(&index);
                                }
                                1 => {
                                    let other = rng.path();
                                    rib.paths.insert(index, vec![rng.path(), other]);
                                }
                                // The next hop stays: only what a policy reads changes.
                                2 | 3 if rib.paths.contains_key(&index) => {
                                    let fresh = rng.path();
                                    let best = &mut rib.paths.get_mut(&index).unwrap()[0];
                                    match rng.below(4) {
                                        0 => best.community ^= true,
                                        1 => best.rpki = fresh.rpki,
                                        2 => best.aspa = fresh.aspa,
                                        _ => best.med = fresh.med,
                                    }
                                }
                                _ => {
                                    rib.paths.insert(index, vec![rng.path()]);
                                }
                            }
                        }
                        let _ = events.send(Some(prefixes[index]));
                    }
                    5..=7 => {
                        catalog = rng.below(4);
                        publish.send_replace(Arc::clone(&catalogs[catalog]));
                    }
                    8 => {
                        let next = rng.tables();
                        assert_eq!(
                            hist_replace(&handle, next.clone()).await,
                            OwnedFibReplaceOutcome::Applied
                        );
                        tables = next;
                        for table in &tables {
                            let highest = highest.entry(table.table_id).or_insert(0);
                            *highest = limit(table).max(*highest);
                        }
                    }
                    9 => {
                        // A name that the accepted catalog doesn't have.
                        let mut next = rng.tables();
                        next[0].policy = Some("absent".to_string());
                        let answer = hist_replace(&handle, next).await;
                        assert!(
                            matches!(answer, OwnedFibReplaceOutcome::RejectedNoEffect(_)),
                            "seed {seed} step {step}: {answer:?}"
                        );
                    }
                    10 => {
                        let member = rng.below(2);
                        state.lock().unwrap().groups[member] ^= true;
                        let _ = events.send(None);
                    }
                    _ => {
                        // A stop that keeps the rows, or a crash; then an offline edit.
                        tokio::time::sleep(Duration::from_millis(rng.below(400) as u64)).await;
                        if rng.below(2) == 0 {
                            handle.keep_routes();
                            (&mut handle.task).await.unwrap();
                        } else {
                            handle.task.abort();
                            let _ = (&mut handle.task).await;
                        }
                        if rng.below(2) == 0 {
                            catalog = rng.below(4);
                        }
                        if rng.below(2) == 0 {
                            for (table, fresh) in tables.iter_mut().zip(rng.tables()) {
                                table.policy = fresh.policy;
                            }
                        }
                        let (tx, rx) = watch::channel(Arc::clone(&catalogs[catalog]));
                        publish = tx;
                        (handle, status) = start(&tables, rx);
                    }
                }
                tokio::time::sleep(Duration::from_millis([0, 10, 150, 300][rng.below(4)])).await;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;

            let at = format!("seed {seed} step {step}:{trace}");
            let ours: BTreeMap<_, _> = {
                let mut rows = kernel.lock().unwrap().clone();
                if foreign.is_some() {
                    assert_eq!(rows.remove(&foreign_key), foreign, "{at}: foreign row");
                }
                rows
            };
            let now: BTreeSet<FibRouteKey> = ours.keys().copied().collect();
            let mut expected = BTreeMap::new();
            let mut frozen = BTreeSet::new();
            {
                let rib = state.lock().unwrap();
                for table in &tables {
                    let mut denied = BTreeSet::new();
                    let mut admitted = BTreeMap::new();
                    let allowed =
                        |path: &HistPath| table.allowed_neighbors.is_empty() || path.peer == 1;
                    for (&index, paths) in &rib.paths {
                        let best = paths[0];
                        if !table_allows_prefix(table, prefixes[index]) || !allowed(&best) {
                            continue;
                        }
                        if let Some(name) = &table.policy
                            && !hist_admits(
                                name,
                                catalog / 2 == 1,
                                catalog % 2,
                                index,
                                best,
                                rib.groups,
                            )
                        {
                            denied.insert(prefixes[index].to_string());
                            continue;
                        }
                        let hop = |path| hist_route(prefixes[index], path).next_hop;
                        let hops: BTreeSet<_> = if table.maximum_paths.is_some() {
                            paths
                                .iter()
                                .filter(|p| allowed(p))
                                .map(|&p| hop(p))
                                .collect()
                        } else {
                            BTreeSet::from([hop(best)])
                        };
                        let key = FibRouteKey {
                            table_id: table.table_id,
                            metric: table.metric,
                            prefix: prefixes[index],
                        };
                        admitted.insert(key, hops);
                    }
                    let rows = status.borrow();
                    let shown: Vec<_> = rows
                        .iter()
                        .filter(|row| {
                            row.table_name.as_str() == table.name && row.reason == "policy_denied"
                        })
                        .collect();
                    let names: BTreeSet<_> = shown.iter().map(|r| r.prefix.to_string()).collect();
                    assert_eq!(names.len(), shown.len(), "{at}: {} repeats", table.name);
                    assert!(names.is_subset(&denied), "{at}: denied by {}", table.name);
                    assert!(names.len() >= denied.len().min(64), "{at}: few examples");
                    for row in &shown {
                        let total = (row.sampling.as_ref()).map(|s| (s.sampled_rows, s.total_rows));
                        let all = (names.len() as u64, denied.len() as u64);
                        assert_eq!(total.unwrap_or((all.0, all.0)), all, "{at}: {}", table.name);
                    }
                    drop(rows);
                    counts[4] += usize::from(names.len() < denied.len());
                    counts[0] += denied.len();
                    counts[1] += admitted.len();
                    if admitted.len() > limit(table) {
                        counts[2] += 1;
                        let scope: Vec<_> = ours
                            .keys()
                            .filter(|k| k.table_id == table.table_id && k.metric == table.metric)
                            .collect();
                        // A lower limit keeps old rows but never lets a new one in.
                        assert!(
                            scope.len() <= highest[&table.table_id]
                                || scope.iter().all(|key| before.contains(*key)),
                            "{at}: a full table grew"
                        );
                        for key in scope {
                            assert!(admitted.contains_key(key), "{at}: {key:?} not admitted");
                        }
                        frozen.insert((table.table_id, table.metric));
                    } else {
                        if foreign.is_some() {
                            admitted.remove(&foreign_key);
                        }
                        expected.append(&mut admitted);
                    }
                }
            }
            let got: BTreeMap<_, _> = ours
                .iter()
                .filter(|(key, _)| !frozen.contains(&(key.table_id, key.metric)))
                .map(|(key, row)| (*key, row.target.next_hops.iter().map(|h| h.addr).collect()))
                .collect();
            assert_eq!(got, expected, "{at} catalog {catalog} tables {tables:?}");
            // The same input on an empty kernel.
            if frozen.is_empty() {
                let mut cold = config_with(tables.clone());
                cold.policies = Policies::resolve(&tables, Some(&catalogs[catalog])).unwrap();
                let mut fib = FakeFib::default();
                fib.kernel
                    .routes
                    .extend(foreign.clone().map(|row| (foreign_key, row)));
                let mut owned = FibOwnedState::default();
                reconcile_config_for_test(cold, rib.clone(), &mut fib, &mut owned).await;
                if foreign.is_some() {
                    fib.kernel.routes.remove(&foreign_key);
                }
                assert_eq!(ours, fib.kernel.routes, "{at}: fresh start");
                counts[3] += 1;
            }
            before = now;
        }
        handle.task.abort();
        counts
    }

    #[tokio::test(start_paused = true)]
    async fn fib_policy_live_histories_match_the_policy_text_and_a_fresh_start() {
        let env = |name: &str, default: u64| {
            std::env::var(name).map_or(default, |value| value.parse().unwrap())
        };
        let first = env("FIB_POLICY_SEED", 1);
        let steps = usize::try_from(env("FIB_POLICY_STEPS", 40)).unwrap();
        let mut seen = [0; 5];
        for seed in first..first + env("FIB_POLICY_COUNT", 6) {
            let run = hist_run(seed, steps, seed % 2 == 0).await;
            for (total, n) in seen.iter_mut().zip(run) {
                *total += n;
            }
        }
        eprintln!("denied, admitted, frozen tables, fresh starts, sampled tables: {seen:?}");
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
    }

    fn one_owned_route() -> FibOwnedState {
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        owned
    }

    #[test]
    fn owned_state_persistence_streams_json_without_a_full_memory_copy() {
        // A full-buffer encoder would visit all rows before discovering a
        // failed stage. A streaming encoder stops after the first buffer.
        struct FullDisk;
        impl io::Write for FullDisk {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                assert!(bytes.len() <= 64 * 1024);
                Err(io::Error::from(io::ErrorKind::StorageFull))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut owned = FibOwnedState::default();
        for index in 0..2048 {
            let addr = Ipv4Addr::from(0x0a00_0000u32 | (index << 8));
            let route = fib_route(Prefix::V4(Ipv4Prefix::new(addr, 24)), ip("192.0.2.1"));
            owned.routes.insert(route.key, route);
        }
        super::ENCODED_ROWS.set(0);
        let error =
            super::write_buffered_receipt(&config().tables, &owned, "", FullDisk).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert!((1..owned.routes.len()).contains(&super::ENCODED_ROWS.get()));
    }

    /// Load-bearing: following a planted `fib-owned.json` symlink adopts the
    /// forged routes for kernel replace/delete, and writing through it
    /// replaces the link's target.
    #[test]
    fn owned_state_symlink_is_neither_trusted_nor_written_through() {
        let state = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = state.path().join("fib-owned.json");
        let forged = outside.path().join("victim");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        write_owned_state(&forged, &config.tables, &one_owned_route()).unwrap();
        let forged_bytes = std::fs::read(&forged).unwrap();
        std::os::unix::fs::symlink(&forged, &path).unwrap();

        assert_eq!(load_owned_state(&config), FibOwnedState::default());

        write_owned_state(&path, &config.tables, &FibOwnedState::default()).unwrap();
        assert_eq!(std::fs::read(&forged).unwrap(), forged_bytes);
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());

        // The `.stale` evidence copy is written the same way.
        let evidence = stale_owned_state_path(&path);
        std::os::unix::fs::symlink(&forged, &evidence).unwrap();
        write_owned_state(&path, &config.tables, &one_owned_route()).unwrap();
        let mut changed = config.clone();
        changed.tables[0].metric = 201;
        assert!(load_owned_state(&changed).routes.is_empty());
        assert_eq!(std::fs::read(&forged).unwrap(), forged_bytes);
        assert!(std::fs::symlink_metadata(&evidence).unwrap().is_file());
    }

    /// Load-bearing: a FIFO receipt blocks a plain read at boot, and a
    /// group-writable one may have been forged by another user.
    #[test]
    fn owned_state_non_regular_or_shared_file_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());

        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        assert_eq!(load_owned_state(&config), FibOwnedState::default());
        std::fs::remove_file(&path).unwrap();

        let owned = one_owned_route();
        write_owned_state(&path, &config.tables, &owned).unwrap();
        assert_eq!(load_owned_state(&config), owned, "a private receipt loads");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(load_owned_state(&config), FibOwnedState::default());
    }

    #[test]
    fn owned_state_load_preserves_unreadable_and_malformed_receipts() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let path = state.join("fib-owned.json");
        let evidence = stale_owned_state_path(&path);
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        config.owned_state_directory = Some(Arc::new(
            crate::PinnedRuntimeStateDirectory::prepare(&state).unwrap(),
        ));
        for (bytes, mode) in [("{", 0o600), ("untrusted", 0o664)] {
            write_private_fixture(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(load_owned_state(&config), FibOwnedState::default());
            assert!(!path.exists(), "live receipt not quarantined: {bytes}");
            assert_eq!(load_owned_state(&config), FibOwnedState::default());
            write_owned_state(&path, &config.tables, &one_owned_route()).unwrap();
            assert_eq!(std::fs::read_to_string(&evidence).unwrap(), bytes);
        }
    }

    #[test]
    fn owned_state_empty_and_missing_fields_are_quarantined() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let path = state.join("fib-owned.json");
        let evidence = stale_owned_state_path(&path);
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        config.owned_state_directory = Some(Arc::new(
            crate::PinnedRuntimeStateDirectory::prepare(&state).unwrap(),
        ));
        let mut base = serde_json::to_value(PersistedFibOwnedState {
            version: OWNED_STATE_VERSION,
            base_generation: String::new(),
            tables: config
                .tables
                .iter()
                .map(PersistedFibTableSignature::from)
                .collect(),
            routes: vec![persisted_v5_route()],
            in_flight: Vec::new(),
            transition_tables: Vec::new(),
            transition_empty: false,
            boot_id: None,
            recovery: None,
            kept_on_purpose: false,
        })
        .unwrap();
        base.as_object_mut().unwrap().remove("routes");
        for (name, bytes) in [
            ("empty", Vec::new()),
            ("empty object", b"{}".to_vec()),
            ("missing routes", serde_json::to_vec(&base).unwrap()),
            (
                "wrong field type",
                b"{\"version\":5,\"tables\":\"none\",\"routes\":[]}".to_vec(),
            ),
        ] {
            write_private_fixture(&path, &bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                load_owned_state(&config),
                FibOwnedState::default(),
                "{name}"
            );
            assert!(!path.exists(), "{name}: live receipt not quarantined");
            assert_eq!(std::fs::read(&evidence).unwrap(), bytes, "{name}");
            std::fs::remove_file(&evidence).unwrap();
            assert_eq!(
                load_owned_state(&config),
                FibOwnedState::default(),
                "{name}"
            );
        }
    }

    #[test]
    fn owned_state_write_refuses_read_only_directory_without_partial_state() {
        use std::os::unix::fs::PermissionsExt as _;

        if nix::unistd::geteuid().as_raw() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let first = owned_with(v4(24));
        write_owned_state(&path, &config.tables, &first).unwrap();
        let before = std::fs::read(&path).unwrap();
        let before_names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = write_owned_state(&path, &config.tables, &owned_with(v4(25)));
        let after_names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(after_names, before_names, "a refused write left residue");
        assert_eq!(load_owned_state(&config), first);
    }

    #[test]
    fn owned_state_persistence_round_trips_and_ignores_config_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route.clone());

        write_owned_state(&path, &config.tables, &owned).unwrap();
        assert_eq!(load_owned_state(&config), owned);

        let mut changed = config.clone();
        changed.tables[0].metric = 201;
        assert!(load_owned_state(&changed).routes.is_empty());
        // The mismatch preserves a `.stale` evidence copy but leaves the
        // original in place: if the daemon crashes again before the next
        // persist, a restart under the ORIGINAL config must still adopt
        // the unchanged tables' routes instead of stranding them.
        assert!(path.exists());
        assert!(stale_owned_state_path(&path).exists());
        assert_eq!(load_owned_state(&config), owned);
    }

    /// A scoped source neighbor's interface survives a restart: owned state
    /// records the name, restore re-interns it, and the restored row equals
    /// the re-projection of the same best route (whose session context also
    /// carries its negotiated ASN), so the first pass after the restart
    /// plans no metadata refresh. Numbered rows write no `peer_interface`.
    #[test]
    fn restored_scoped_row_matches_its_reprojection_without_a_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut scoped =
            route_from_peer(v4(25), ip("192.0.2.2"), RouteOrigin::Ebgp, 0, ip("fe80::1"));
        scoped.aspa_context = AspaContextId::intern_scoped(
            rustbgpd_wire::AspaValidationContext {
                neighbor_asn: Some(64_512),
                ..rustbgpd_wire::AspaValidationContext::default()
            },
            Some("eth0"),
        );
        let candidates: Vec<FibInstallCandidate> = [scoped, route(v4(24), ip("192.0.2.1"))]
            .into_iter()
            .map(|best| FibInstallCandidate {
                next_hops: vec![FibInstallNextHop {
                    next_hop: best.next_hop,
                    link_local_next_hop: None,
                    next_hop_scope: None,
                    peer: best.peer,
                    path_id: 0,
                    weight: 1,
                }],
                best,
            })
            .collect();
        let intent = crate::fib::project_fib_intent(&config.tables, &candidates);
        let owned = FibOwnedState {
            routes: intent.routes.clone(),
            ..FibOwnedState::default()
        };

        write_owned_state(&path, &config.tables, &owned).unwrap();
        let persisted = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            persisted.matches("peer_interface").count(),
            1,
            "only the scoped row records its interface"
        );
        assert!(persisted.contains("\"eth0\""));
        let restored = load_owned_state(&config);
        let kernel = FibKernelSnapshot {
            routes: owned
                .routes
                .values()
                .map(|route| {
                    (
                        route.key,
                        FibKernelRoute {
                            target: route.target.clone(),
                            protocol: route.protocol,
                        },
                    )
                })
                .collect(),
            ..Default::default()
        };
        let plan = compute_fib_diff(&intent, &restored, &kernel);
        assert_eq!(plan.ops, Vec::new(), "no metadata refresh after restart");
        assert_eq!(restored, owned);

        let scoped_row = &restored.routes[&key(v4(25))];
        let status = status_for_route(scoped_row, FibRuntimeState::Installed, String::new());
        assert_eq!(status.peer_scope.peer_interface().as_deref(), Some("eth0"));
        let numbered_row = &restored.routes[&key(v4(24))];
        assert_eq!(numbered_row.peer_scope, AspaContextId::DEFAULT);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one production-path regression follows accepted config through FIB projection, publication and API pagination"
    )]
    async fn scoped_fib_projection_keeps_same_address_peers_separate_in_api_pages() {
        use rustbgpd_api::proto::rib_service_server::RibService as _;
        use rustbgpd_api::{proto, rib_service::RibService};

        let source = crate::test_support::tier_authorized_uds_test_config(
            r#"
[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "fe80::1"
interface = "eth0"
remote_asn = 65002

[[neighbors]]
address = "fe80::1"
interface = "eth1"
remote_asn = 65003

[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
"#,
        );
        let accepted = crate::config::Config::load_toml_with_diagnostics(&source, "fixture")
            .expect("same-address neighbors with a FIB table are accepted");
        let candidates: Vec<_> = accepted
            .neighbors
            .iter()
            .enumerate()
            .flat_map(|(peer_index, peer)| {
                (0..2).map(move |route_index| {
                    let prefix = Prefix::V4(Ipv4Prefix::new(
                        Ipv4Addr::new(
                            203,
                            0,
                            113,
                            u8::try_from(peer_index * 2 + route_index).unwrap(),
                        ),
                        32,
                    ));
                    let mut best = route_from_peer(
                        prefix,
                        ip("192.0.2.2"),
                        RouteOrigin::Ebgp,
                        0,
                        peer.address.parse().unwrap(),
                    );
                    best.aspa_context = AspaContextId::intern_scoped(
                        rustbgpd_wire::AspaValidationContext::default(),
                        peer.interface.as_deref(),
                    );
                    FibInstallCandidate {
                        next_hops: vec![FibInstallNextHop {
                            next_hop: best.next_hop,
                            link_local_next_hop: None,
                            next_hop_scope: None,
                            peer: best.peer,
                            path_id: 0,
                            weight: 1,
                        }],
                        best,
                    }
                })
            })
            .collect();
        let intent = crate::fib::project_fib_intent(&accepted.fib_tables, &candidates);
        assert_eq!(intent.routes.len(), 4);
        assert_eq!(intent.drops, Vec::new());
        let rows: Vec<FibRuntimeStatus> = intent
            .routes
            .values()
            .map(|route| status_for_route(route, FibRuntimeState::Installed, "owned".to_string()))
            .collect();
        let (_source, receiver) = watch::channel(Arc::new(FibStatusRows::from(rows)));
        let (tx, _rx) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            crate::make_fib_route_snapshot(receiver).await.unwrap(),
        );
        for interface in ["eth0", "eth1"] {
            for page_size in [0, 1] {
                let mut token = String::new();
                let mut prefixes = Vec::new();
                loop {
                    let response = service
                        .list_fib_routes(tonic::Request::new(proto::ListFibRoutesRequest {
                            peer_address: format!("fe80::1%{interface}"),
                            page_size,
                            page_token: token,
                            ..Default::default()
                        }))
                        .await
                        .unwrap()
                        .into_inner();
                    assert_eq!(response.total_count, 2, "{interface} page_size={page_size}");
                    for row in response.routes {
                        assert_eq!(row.peer_interface, interface);
                        prefixes.push(row.prefix);
                    }
                    token = response.next_page_token;
                    if token.is_empty() {
                        break;
                    }
                }
                let expected = if interface == "eth0" {
                    ["203.0.113.0", "203.0.113.1"]
                } else {
                    ["203.0.113.2", "203.0.113.3"]
                };
                assert_eq!(prefixes, expected);
            }
        }
    }

    /// ADR-0079: reordering `[[fib_tables]]` stanzas is not a config
    /// change — the signature comparison is per table and set-wise, so
    /// every owned route survives and no quarantine evidence is written.
    #[test]
    fn reordering_fib_tables_preserves_owned_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.tables = vec![
            table("edge", 1000, 200, &["ipv4_unicast"]),
            table("core", 2000, 300, &["ipv4_unicast"]),
        ];
        config.owned_state_path = Some(path.clone());
        let mut owned = FibOwnedState::default();
        let edge_route = fib_route(v4(24), ip("192.0.2.1"));
        let core_route = fib_route_in("core", 2000, 300, v4(25), ip("192.0.2.2"));
        owned.routes.insert(edge_route.key, edge_route);
        owned.routes.insert(core_route.key, core_route);
        write_owned_state(&path, &config.tables, &owned).unwrap();

        let mut reordered = config.clone();
        reordered.tables.reverse();
        assert_eq!(load_owned_state(&reordered), owned);
        assert!(!stale_owned_state_path(&path).exists());
    }

    /// ADR-0079: editing one table's signature drops only that table's
    /// owned routes; the untouched table keeps crash-restart adoption.
    /// A `.stale` evidence copy is preserved alongside the live file.
    #[test]
    fn editing_one_table_drops_only_its_routes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.tables = vec![
            table("edge", 1000, 200, &["ipv4_unicast"]),
            table("core", 2000, 300, &["ipv4_unicast"]),
        ];
        config.owned_state_path = Some(path.clone());
        let mut owned = FibOwnedState::default();
        let edge_route = fib_route(v4(24), ip("192.0.2.1"));
        let core_route = fib_route_in("core", 2000, 300, v4(25), ip("192.0.2.2"));
        owned.routes.insert(edge_route.key, edge_route.clone());
        owned.routes.insert(core_route.key, core_route);
        write_owned_state(&path, &config.tables, &owned).unwrap();

        let mut changed = config.clone();
        changed.tables[1].max_routes = Some(10);
        let loaded = load_owned_state(&changed);
        assert_eq!(loaded.routes.len(), 1);
        assert_eq!(loaded.routes.get(&edge_route.key), Some(&edge_route));
        assert!(path.exists());
        assert!(stale_owned_state_path(&path).exists());

        // Removing the table entirely behaves the same way.
        let mut removed = config.clone();
        removed.tables.truncate(1);
        let loaded = load_owned_state(&removed);
        assert_eq!(loaded.routes.len(), 1);
        assert_eq!(loaded.routes.get(&edge_route.key), Some(&edge_route));
    }

    /// ADR-0079: adding a new table is additive — every persisted table
    /// still matches, so nothing is dropped and no evidence copy is
    /// written.
    #[test]
    fn adding_a_table_preserves_existing_owned_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        write_owned_state(&path, &config.tables, &owned).unwrap();

        let mut grown = config.clone();
        grown
            .tables
            .push(table("core", 2000, 300, &["ipv4_unicast"]));
        assert_eq!(load_owned_state(&grown), owned);
        assert!(!stale_owned_state_path(&path).exists());
    }

    #[test]
    fn owned_state_quarantines_retired_versions_without_taking_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        for version in 1..=4 {
            let mut row = serde_json::to_value(persisted_v5_route()).unwrap();
            for (since, name) in [
                (2, "next_hops"),
                (3, "weights"),
                (4, "next_hop_ifindexes"),
                (5, "next_hop_ifindex"),
            ] {
                if version < since {
                    row.as_object_mut().unwrap().remove(name);
                }
            }
            let bytes = serde_json::to_vec(&serde_json::json!({
                "version": version,
                "tables": config.tables.iter().map(PersistedFibTableSignature::from).collect::<Vec<_>>(),
                "routes": [row],
            })).unwrap();
            write_private_fixture(&path, &bytes).unwrap();
            assert_eq!(
                load_owned_state(&config),
                FibOwnedState::default(),
                "v{version}"
            );
            assert!(!path.exists());
            let stale = stale_owned_state_path(&path);
            assert_eq!(std::fs::read(&stale).unwrap(), bytes);
            std::fs::remove_file(stale).unwrap();
        }
    }

    /// The v0.75.0 release wrote this receipt for two installed routes. The
    /// current reader must adopt both under the same `[[fib_tables]]` entry,
    /// and reject rows without a protocol under v6, or any future version.
    #[test]
    fn released_v075_owned_state_loads_and_future_version_is_quarantined() {
        let bytes = include_str!("../tests/fixtures/state/v0.75.0/fib-owned.json");
        // The released config enabled the since-removed `[event_history]`.
        let released_toml = include_str!("../tests/fixtures/state/v0.75.0/config.toml")
            .replace("[event_history]\nenabled = true\n", "");
        let released =
            crate::config::Config::load_toml_with_diagnostics(&released_toml, "test").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let config = FibRuntimeConfig {
            tables: released.fib_tables,
            owned_state_path: Some(path.clone()),
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        };
        write_private_fixture(&path, bytes).unwrap();

        let owned = load_owned_state(&config);
        let expected: Vec<FibRoute> = [
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::new(203, 0, 113, 1), 32),
        ]
        .into_iter()
        .map(|(address, len)| {
            FibRoute::new(
                FibRouteKey {
                    table_id: 1000,
                    metric: 200,
                    prefix: Prefix::V4(Ipv4Prefix::new(address, len)),
                },
                "fixture".to_string(),
                FibRouteTarget::single(ip("192.0.2.3")),
                ip("192.0.2.3"),
                AspaContextId::DEFAULT,
                RouteOrigin::Ebgp,
                0,
            )
        })
        .collect();
        assert_eq!(owned.routes.values().cloned().collect::<Vec<_>>(), expected);
        assert!(owned.in_flight.is_empty() && owned.transition_tables.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        assert!(!stale_owned_state_path(&path).exists());

        for version in [6, 7] {
            let future = bytes.replacen("\"version\": 5,", &format!("\"version\": {version},"), 1);
            assert_ne!(future, bytes);
            write_private_fixture(&path, &future).unwrap();
            assert_eq!(load_owned_state(&config), FibOwnedState::default());
            assert!(!path.exists());
            assert_eq!(
                std::fs::read_to_string(stale_owned_state_path(&path)).unwrap(),
                future
            );
        }
    }

    #[test]
    fn released_v087_v089_v090_owned_states_load_and_future_version_is_quarantined() {
        use std::os::unix::fs::PermissionsExt as _;

        for (version, peer) in [
            ("0.87.0", "172.32.10.3"),
            ("0.89.1", "172.32.11.3"),
            ("0.90.4", "172.32.12.3"),
        ] {
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/state/v{version}"));
            let released = crate::config::Config::load_toml_with_diagnostics(
                &std::fs::read_to_string(fixture.join("config.toml")).unwrap(),
                "test",
            )
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fib-owned.json");
            let bytes = std::fs::read(fixture.join("fib-owned.json")).unwrap();
            write_private_fixture(&path, &bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let config = FibRuntimeConfig {
                tables: released.fib_tables,
                owned_state_path: Some(path.clone()),
                policies: Policies::default(),
                accepted: None,
                owned_state_directory: None,
                multipath_relax: false,
                link_bandwidth_weighted: false,
            };
            let owned = load_owned_state(&config);
            let expected: Vec<FibRoute> = [(198, 51, 100, 0, 24), (203, 0, 113, 66, 32)]
                .into_iter()
                .map(|(a, b, c, d, len)| {
                    FibRoute::new(
                        FibRouteKey {
                            table_id: 1000,
                            metric: 200,
                            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len)),
                        },
                        "edge".to_string(),
                        FibRouteTarget::single(ip(peer)),
                        ip(peer),
                        AspaContextId::DEFAULT,
                        RouteOrigin::Ebgp,
                        0,
                    )
                })
                .collect();
            assert_eq!(
                owned.routes.values().cloned().collect::<Vec<_>>(),
                expected,
                "{version}"
            );
            assert!(owned.in_flight.is_empty() && owned.transition_tables.is_empty());
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{version}");
            assert!(!stale_owned_state_path(&path).exists(), "{version}");

            let mut future: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            future["version"] = serde_json::json!(7);
            let future = serde_json::to_vec(&future).unwrap();
            write_private_fixture(&path, &future).unwrap();
            assert_eq!(
                load_owned_state(&config),
                FibOwnedState::default(),
                "{version}"
            );
            assert!(!path.exists(), "{version}");
            assert_eq!(
                std::fs::read(stale_owned_state_path(&path)).unwrap(),
                future,
                "{version}"
            );
        }
    }

    /// A syntactically valid current-generation route for shape-mismatch
    /// mutation tests; must itself pass validation.
    fn persisted_v5_route() -> PersistedFibRoute {
        PersistedFibRoute {
            table_name: "edge".to_string(),
            protocol: None,
            table_id: 1000,
            metric: 200,
            prefix_addr: ip("203.0.113.0"),
            prefix_len: 24,
            next_hop: Some(ip("192.0.2.1")),
            next_hop_ifindex: None,
            next_hops: vec![ip("192.0.2.1"), ip("192.0.2.2")],
            weights: vec![1, 1],
            next_hop_ifindexes: vec![0, 0],
            peer: ip("198.51.100.1"),
            peer_interface: None,
            origin_type: PersistedRouteOrigin::Ebgp,
            path_id: 0,
            hold_ended: false,
        }
    }

    /// Assert `route` under declared `version` trips the given invariant
    /// category and that loading such a file owns nothing and quarantines the
    /// artifact byte-for-byte — renamed aside like an unsupported version,
    /// never mutated or deleted.
    fn assert_shape_quarantined(version: u32, route: PersistedFibRoute, detail: &str) {
        assert_eq!(
            owned_state_shape_mismatch(&route),
            Some(detail),
            "expected invariant category for v{version}"
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let persisted = PersistedFibOwnedState {
            version,
            base_generation: String::new(),
            tables: config
                .tables
                .iter()
                .map(PersistedFibTableSignature::from)
                .collect(),
            routes: vec![route],
            in_flight: Vec::new(),
            transition_tables: Vec::new(),
            transition_empty: false,
            boot_id: None,
            recovery: None,
            kept_on_purpose: false,
        };
        let bytes = serde_json::to_vec_pretty(&persisted).unwrap();
        write_private_fixture(&path, &bytes).unwrap();

        let loaded = load_owned_state(&config);

        assert!(
            loaded.routes.is_empty(),
            "{detail}: mismatched owned-state must own nothing"
        );
        assert!(!path.exists(), "{detail}: artifact must be quarantined");
        assert_eq!(
            std::fs::read(stale_owned_state_path(&path)).unwrap(),
            bytes,
            "{detail}: quarantined evidence must be byte-identical"
        );
    }

    #[test]
    fn owned_state_v1_payload_declaring_v5_is_quarantined() {
        // The inverse: claimed-current with only the v1 scalar shape must not
        // fall back to the scalar upgrade path.
        let route = PersistedFibRoute {
            next_hop_ifindex: None,
            next_hops: Vec::new(),
            weights: Vec::new(),
            next_hop_ifindexes: Vec::new(),
            ..persisted_v5_route()
        };
        assert_shape_quarantined(5, route, "missing_next_hops");
    }

    #[test]
    fn owned_state_misaligned_generation_shapes_are_quarantined() {
        let base = persisted_v5_route;
        assert_eq!(
            owned_state_shape_mismatch(&base()),
            None,
            "mutation base must itself be valid"
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                next_hop: Some(ip("192.0.2.99")),
                ..base()
            },
            "scalar_best_not_in_set",
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                weights: vec![1],
                ..base()
            },
            "weights_misaligned",
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                weights: vec![1, 1, 1],
                ..base()
            },
            "weights_misaligned",
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                weights: vec![0, 1],
                ..base()
            },
            "weight_out_of_range",
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                weights: vec![300, 1],
                ..base()
            },
            "weight_out_of_range",
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                next_hop_ifindexes: vec![0],
                ..base()
            },
            "ifindexes_misaligned",
        );
        assert_shape_quarantined(
            5,
            PersistedFibRoute {
                next_hop: None,
                next_hop_ifindex: Some(9),
                ..base()
            },
            "scalar_ifindex_without_scalar_next_hop",
        );
    }

    #[test]
    fn owned_state_round_trips_multipath_next_hops() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut route = fib_route(v4(24), ip("192.0.2.1"));
        // Best is .2 even though .1 sorts lower, to prove the best survives the
        // persist/reload round-trip (not just the canonical set).
        route.target = FibRouteTarget::from_set_with_best(
            ip("192.0.2.2"),
            [ip("192.0.2.1"), ip("192.0.2.2")].map(FibNextHop::equal),
        );
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);

        write_owned_state(&path, &config.tables, &owned).unwrap();

        let loaded = load_owned_state(&config);
        assert_eq!(loaded, owned);
        assert_eq!(
            loaded.routes.values().next().unwrap().target.primary(),
            ip("192.0.2.2")
        );
    }

    #[test]
    fn owned_state_round_trips_weighted_next_hops() {
        // ADR-0068: the v3 envelope persists per-next-hop weights, so a
        // crash-restart recovers the exact weighted set and does not flatten it
        // to equal-cost (which would briefly mis-balance before the RIB re-syncs).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut route = fib_route(v4(24), ip("192.0.2.1"));
        route.target = FibRouteTarget::from_next_hops([
            FibNextHop {
                addr: ip("192.0.2.1"),
                scope: None,
                weight: 256,
            },
            FibNextHop {
                addr: ip("192.0.2.2"),
                scope: None,
                weight: 64,
            },
        ]);
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);

        write_owned_state(&path, &config.tables, &owned).unwrap();

        let loaded = load_owned_state(&config);
        assert_eq!(loaded, owned, "v3 persists per-next-hop weights");
    }

    #[test]
    fn owned_state_round_trips_scoped_link_local_next_hops() {
        // ADR-0069: scoped link-local next-hops must survive crash-restart owned
        // state; otherwise the reconciler would treat its own kernel route as
        // drifted after reload.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut route = fib_route(v4(24), ip("fe80::2"));
        route.target = FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::2"), 7)]);
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);

        write_owned_state(&path, &config.tables, &owned).unwrap();

        let loaded = load_owned_state(&config);
        assert_eq!(loaded, owned, "v5 persists link-local output ifindex");
    }

    #[test]
    fn owned_state_matches_v5_bytes_before_and_after_an_uncertain_replace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let tables = config().tables;
        let mut owned = FibOwnedState::default();
        let first = fib_route(v4(24), ip("192.0.2.1"));
        let second = fib_route(v4(25), ip("192.0.2.2"));
        let mut alternate = first.clone();
        alternate.target = FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::2"), 7)]);
        owned.routes.insert(second.key, second);
        owned.routes.insert(first.key, first);
        owned.transition_tables = tables.clone();
        owned.transition_tables[0].max_routes = Some(100);

        for pending in [false, true] {
            if pending {
                assert!(record_write_ahead(&mut owned, &alternate));
            }
            let prior = PersistedFibOwnedState {
                version: 5,
                base_generation: String::new(),
                tables: table_signatures(&tables),
                routes: owned
                    .routes
                    .values()
                    .map(PersistedFibRoute::from)
                    .collect::<Vec<_>>(),
                in_flight: owned
                    .in_flight
                    .values()
                    .map(PersistedFibRoute::from)
                    .collect(),
                transition_tables: table_signatures(&owned.transition_tables),
                transition_empty: owned.transition_empty,
                boot_id: current_boot_id(),
                recovery: None,
                kept_on_purpose: false,
            };
            write_owned_state(&path, &tables, &owned).unwrap();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                serde_json::to_vec(&prior).unwrap()
            );
        }
    }

    #[test]
    fn owned_state_round_trips_scoped_link_local_best_ifindex() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut route = fib_route(v4(24), ip("fe80::2"));
        route.target = FibRouteTarget::from_set_with_best_hop(
            FibNextHop::scoped(ip("fe80::2"), 9),
            [
                FibNextHop::scoped(ip("fe80::2"), 7),
                FibNextHop::scoped(ip("fe80::2"), 9),
            ],
        );
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);

        write_owned_state(&path, &config.tables, &owned).unwrap();

        let loaded = load_owned_state(&config);
        let target = &loaded.routes.values().next().unwrap().target;
        assert_eq!(target.primary(), ip("fe80::2"));
        assert_eq!(
            target.primary_next_hop().scope.map(|scope| scope.ifindex),
            Some(9)
        );
        assert_eq!(loaded, owned, "v5 persists the best link-local ifindex");
    }

    #[test]
    fn owned_state_load_keeps_the_interface_of_a_resolved_gateway() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let persisted = PersistedFibOwnedState {
            version: OWNED_STATE_VERSION,
            base_generation: String::new(),
            tables: config
                .tables
                .iter()
                .map(PersistedFibTableSignature::from)
                .collect(),
            routes: vec![PersistedFibRoute {
                table_name: "edge".to_string(),
                protocol: None,
                table_id: 1000,
                metric: 200,
                prefix_addr: ip("203.0.113.0"),
                prefix_len: 24,
                next_hop: Some(ip("192.0.2.1")),
                next_hop_ifindex: None,
                next_hops: vec![ip("192.0.2.1")],
                weights: vec![1],
                next_hop_ifindexes: vec![7],
                peer: ip("198.51.100.1"),
                peer_interface: None,
                origin_type: PersistedRouteOrigin::Ebgp,
                path_id: 0,
                hold_ended: false,
            }],
            in_flight: Vec::new(),
            transition_tables: Vec::new(),
            transition_empty: false,
            boot_id: None,
            recovery: None,
            kept_on_purpose: false,
        };
        write_private_fixture(&path, serde_json::to_vec_pretty(&persisted).unwrap()).unwrap();

        let loaded = load_owned_state(&config);

        let route = loaded.routes.values().next().unwrap();
        assert_eq!(
            route.target.next_hops[0],
            FibNextHop::scoped(ip("192.0.2.1"), 7)
        );
    }

    #[test]
    fn changing_maximum_paths_invalidates_owned_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        write_owned_state(&path, &config.tables, &owned).unwrap();
        assert_eq!(load_owned_state(&config), owned);

        // Flipping `maximum_paths` changes the table signature, so the prior
        // owned-state is treated as foreign config and quarantined.
        let mut changed = config.clone();
        changed.tables[0].maximum_paths = Some(2);
        assert!(load_owned_state(&changed).routes.is_empty());
    }

    #[test]
    fn writing_out_the_default_maximum_paths_keeps_owned_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        for (saved, current, kept) in [
            (None, Some(1), true),
            (Some(1), None, true),
            (Some(1), Some(2), false),
            (Some(2), None, false),
        ] {
            config.tables[0].maximum_paths = saved;
            write_owned_state(&path, &config.tables, &owned).unwrap();
            config.tables[0].maximum_paths = current;
            let loaded = load_owned_state(&config);
            assert_eq!(loaded == owned, kept, "{saved:?} then {current:?}");
            assert_eq!(
                loaded.routes.is_empty(),
                !kept,
                "{saved:?} then {current:?}"
            );
        }
    }

    #[test]
    fn writing_out_the_default_maximum_paths_keeps_a_v0_90_4_record() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state/v0.90.4");
        let released = crate::config::Config::load_toml_with_diagnostics(
            &std::fs::read_to_string(fixture.join("config.toml")).unwrap(),
            "test",
        )
        .unwrap();
        let record = std::fs::read_to_string(fixture.join("fib-owned.json")).unwrap();
        let unset = r#""maximum_paths":null"#;
        assert_eq!(record.matches(unset).count(), 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config_with(released.fib_tables);
        config.owned_state_path = Some(path.clone());
        // The first record is the released one; the other has the default written out.
        for (saved, current, rows) in [
            (unset, None, 2),
            (unset, Some(1), 2),
            (unset, Some(2), 0),
            (r#""maximum_paths":1"#, None, 2),
            (r#""maximum_paths":1"#, Some(1), 2),
        ] {
            write_private_fixture(&path, record.replace(unset, saved)).unwrap();
            config.tables[0].maximum_paths = current;
            let loaded = load_owned_state(&config);
            assert_eq!(loaded.routes.len(), rows, "{saved} then {current:?}");
        }
    }

    #[test]
    fn changing_per_class_maximum_paths_invalidates_owned_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        write_owned_state(&path, &config.tables, &owned).unwrap();
        assert_eq!(load_owned_state(&config), owned);

        let mut ebgp_changed = config.clone();
        ebgp_changed.tables[0].maximum_paths_ebgp = Some(2);
        assert!(
            load_owned_state(&ebgp_changed).routes.is_empty(),
            "changing maximum_paths_ebgp must invalidate owned-state"
        );

        write_owned_state(&path, &config.tables, &owned).unwrap();
        let mut ibgp_changed = config.clone();
        ibgp_changed.tables[0].maximum_paths_ibgp = Some(2);
        assert!(
            load_owned_state(&ibgp_changed).routes.is_empty(),
            "changing maximum_paths_ibgp must invalidate owned-state"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn restart_with_static_alias_withdraws_only_the_receipted_bgp_route() {
        use netlink_packet_route::route::RouteProtocol;

        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let owned = one_owned_route();
        let installed = owned.routes.values().next().unwrap();
        let bgp = build_route_message(installed).unwrap();
        let mut other = build_route_message(&fib_route(v4(24), ip("192.0.2.2"))).unwrap();
        other.header.protocol = RouteProtocol::Static;

        // No BGP row, then both possible dump orders for equal-priority IPv4 aliases.
        for rows in [&[&other][..], &[&other, &bgp], &[&bgp, &other]] {
            persist_owned_state(&config, &owned, &metrics()).unwrap();
            let mut restarted = load_owned_state(&config);
            assert_eq!(restarted.routes, owned.routes);
            let mut fib = FakeFib::default();
            for &msg in rows {
                ingest_route_message(msg, &config.tables, &mut fib.kernel);
            }
            reconcile_once(
                &config,
                &rib_with_routes(Vec::new()),
                &mut fib,
                &metrics(),
                &watch::channel(Arc::default()).0,
                &mut restarted,
                &CancellationToken::new(),
            )
            .await;
            if rows
                .iter()
                .any(|msg| msg.header.protocol == RouteProtocol::Bgp)
            {
                assert!(
                    matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route == installed),
                    "lost ownership without deleting the BGP alias: ops={:?}, receipt={:?}",
                    fib.applied,
                    load_owned_state(&config).routes
                );
            } else {
                assert!(fib.applied.is_empty(), "a static route alone is foreign");
            }
            let survivor = &fib.kernel.routes[&installed.key];
            assert_eq!(survivor.protocol, 4);
            assert_eq!(survivor.target.primary(), ip("192.0.2.2"));
            assert!(fib.kernel.aliases.values().all(Vec::is_empty));
            assert!(load_owned_state(&config).routes.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn restart_never_claims_a_nexthop_object_with_the_recorded_gateway() {
        use netlink_packet_route::route::{RouteAttribute, RouteProtocol};

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config();
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
        for (prefix, old, new) in [
            (v4(24), ip("192.0.2.1"), ip("192.0.2.2")),
            (v6(64), ip("2001:db8::1"), ip("2001:db8::2")),
        ] {
            let previous = fib_route(prefix, old);
            let mut object = build_route_message(&previous).unwrap();
            // Linux's compatibility dump includes both NH_ID and the gateway.
            object.attributes.push(RouteAttribute::NhId(7));
            let mut other = build_route_message(&fib_route(prefix, new)).unwrap();
            other.header.protocol = RouteProtocol::Static;
            let receipt = FibOwnedState {
                routes: BTreeMap::from([(previous.key, previous.clone())]),
                ..Default::default()
            };

            for rows in [&[&object][..], &[&object, &other], &[&other, &object]] {
                let mut fib = FakeFib::default();
                for &msg in rows {
                    ingest_route_message(msg, &cfg.tables, &mut fib.kernel);
                }
                persist_owned_state(&cfg, &receipt, &metrics()).unwrap();
                let mut owned = load_owned_state(&cfg);
                let mut shutdown = owned.clone();
                let desired = || rib_with_routes(vec![route(prefix, new)]);
                for reason in ["owned_route_drifted", "foreign_route_exists"] {
                    let statuses =
                        reconcile_config_for_test(cfg.clone(), desired(), &mut fib, &mut owned)
                            .await;
                    assert_eq!(statuses.len(), 1);
                    assert_eq!(statuses[0].reason, reason, "{prefix:?}: {rows:?}");
                    assert!(load_owned_state(&cfg).routes.is_empty());
                    assert!(fib.applied.is_empty(), "{:?}", fib.applied);
                }

                // A stop before the first reconcile must preserve the same row.
                drain_owned(
                    &cfg,
                    &mut fib,
                    &metrics(),
                    &watch::channel(Arc::default()).0,
                    &mut shutdown,
                )
                .await;
                assert!(fib.applied.is_empty(), "{:?}", fib.applied);
                assert_eq!(shutdown.routes.len(), 1, "a stop does not decide");

                let mut pending = FibOwnedState {
                    in_flight: receipt.routes.clone(),
                    ..Default::default()
                };
                assert!(resolve_in_flight(&mut pending, &fib.kernel));
                assert!(pending.routes.is_empty(), "adopted foreign row: {rows:?}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn alias_order_controls_replace_but_not_ownership_or_drain() {
        use netlink_packet_route::route::RouteProtocol;
        let previous = fib_route(v4(24), ip("192.0.2.1"));
        let desired = fib_route(v4(24), ip("192.0.2.3"));
        let ours = build_route_message(&previous).unwrap();
        let mut foreign = build_route_message(&fib_route(v4(24), ip("192.0.2.9"))).unwrap();
        let mut intent = FibIntent::default();
        intent.routes.insert(previous.key, desired.clone());
        let config = config();
        for protocol in [RouteProtocol::Static, RouteProtocol::Bgp] {
            foreign.header.protocol = protocol;
            for foreign_first in [true, false] {
                let mut owned = one_owned_route();
                let mut fib = FakeFib::default();
                let rows = if foreign_first {
                    [&foreign, &ours]
                } else {
                    [&ours, &foreign]
                };
                for msg in rows {
                    ingest_route_message(msg, &config.tables, &mut fib.kernel);
                }
                let plan = compute_fib_diff(&intent, &owned, &fib.kernel);
                if foreign_first {
                    assert!(plan.ops.is_empty(), "{plan:?}");
                    assert_eq!(
                        plan.drops,
                        [FibDrop::ForeignRouteExists { key: previous.key }]
                    );
                } else {
                    assert_eq!(
                        plan.ops,
                        [FibOp::Replace {
                            previous: previous.clone(),
                            desired: desired.clone()
                        }]
                    );
                }
                let mut frozen = intent.clone();
                frozen.frozen_tables.insert(previous.key.table_key(), 1);
                let plan = compute_fib_diff(&frozen, &owned, &fib.kernel);
                assert!(plan.ops.is_empty() && plan.drops.is_empty(), "{plan:?}");
                drain_owned(
                    &config,
                    &mut fib,
                    &metrics(),
                    &watch::channel(Arc::default()).0,
                    &mut owned,
                )
                .await;
                assert_eq!(fib.applied, [FibOp::Remove(previous.clone())]);
                assert!(owned.routes.is_empty());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn losing_our_alias_does_not_transfer_ownership_to_the_survivor() {
        let mut owned = one_owned_route();
        let old = owned.routes[&key(v4(24))].clone();
        let other = fib_route(v4(24), ip("192.0.2.9"));
        let mut fib = FakeFib::default();
        for row in [&other, &old] {
            ingest_route_message(
                &build_route_message(row).unwrap(),
                &config().tables,
                &mut fib.kernel,
            );
        }
        let statuses = reconcile_for_test(
            vec![route(v4(24), old.target.primary())],
            &mut fib,
            &mut owned,
        )
        .await;
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(owned.routes[&old.key].target, old.target);
        // A fresh dump now has only another BGP writer's gateway, which
        // happens to be the new best path. Neither adopt nor delete it.
        fib.kernel = FibKernelSnapshot::default();
        ingest_route_message(
            &build_route_message(&other).unwrap(),
            &config().tables,
            &mut fib.kernel,
        );
        let mut draining = owned.clone();
        let statuses = reconcile_for_test(
            vec![route(v4(24), other.target.primary())],
            &mut fib,
            &mut owned,
        )
        .await;
        assert_eq!(statuses[0].reason, "owned_route_drifted");
        drain_owned(
            &config(),
            &mut fib,
            &metrics(),
            &watch::channel(Arc::default()).0,
            &mut draining,
        )
        .await;
        assert!(owned.routes.is_empty());
        assert_eq!(draining.routes.len(), 1, "a stop does not decide");
        assert_eq!(fib.applied, []);
        assert_eq!(fib.kernel.routes[&old.key].target, other.target);
    }

    #[tokio::test]
    async fn delta_one_change_reads_one_candidate_at_both_sizes() {
        for count in [10_000_u32, 40_000] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.owned_state_path = Some(dir.path().join("fib-owned.json"));
            let mut owned = FibOwnedState::default();
            let gateway = ip("192.0.2.1");
            let changed = ip("192.0.2.3");
            let mut rows = Vec::new();
            let mut fib = FakeFib {
                delta_current: true,
                ..FakeFib::default()
            };
            for index in 0..count {
                let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 | index), 32));
                let mut row = fib_route(prefix, gateway);
                // The table reverted to 186, but one old route still needs v6.
                if index == 0 {
                    row.protocol = 201;
                }
                rows.push(status_for_route(&row, FibRuntimeState::Installed, "owned"));
                owned.routes.insert(row.key, row);
            }
            persist_owned_state(&config, &owned, &metrics()).unwrap();
            let dirty = rows[17].prefix;
            let (tx, mut rx) = mpsc::channel(1);
            let query = tokio::spawn(async move {
                let Some(RibUpdate::QueryFibInstallCandidatesExact {
                    prefixes, reply, ..
                }) = rx.recv().await
                else {
                    panic!("expected an exact read")
                };
                assert_eq!(prefixes, [dirty]);
                reply
                    .send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                        best_routes: [0; 2],
                        candidates: routes_to_candidates(&[route(dirty, changed)], 1)
                            .into_iter()
                            .map(Some)
                            .collect(),
                        observed_version: rustbgpd_rib::RoutePageVersion::default(),
                    }))
                    .unwrap();
            });
            let pinned = Arc::new(FibStatusRows::from(rows));
            let (status, reader) = watch::channel(Arc::clone(&pinned));
            let mut unresolved = UnresolvedHolds::default();
            let mut queue = delta::Queue::default();
            queue.after_pass(true, &mut fib, &config, &owned, &unresolved, &pinned);
            let mut window = RouteEventWindow::new();
            queue.enqueue(Some(dirty), &mut window);
            queue.enqueue(Some(dirty), &mut window);
            assert!(
                queue
                    .apply(
                        &config,
                        &tx,
                        &mut fib,
                        &metrics(),
                        &status,
                        &broadcast::channel(1).0,
                        &mut owned,
                        &mut unresolved,
                        &CancellationToken::new(),
                        None,
                    )
                    .await
            );
            query.await.unwrap();
            assert_eq!(fib.dump_calls, 0);
            let recovered = load_owned_state(&config);
            assert_eq!(recovered.routes[&key(pinned[0].prefix)].protocol, 201);
            assert_eq!(recovered.routes[&key(dirty)].target.primary(), changed);
            assert!(
                matches!(&fib.applied[..],[FibOp::Replace{desired,..}] if desired.key==key(dirty) && desired.target.primary()==changed)
            );
            assert_eq!(reader.borrow()[17].next_hop, Some(changed));
            assert_eq!(pinned[17].next_hop, Some(gateway));
            assert_eq!(reader.borrow().len(), count as usize);
        }
    }

    #[tokio::test]
    async fn delta_updates_remote_row_beside_local_rejection_but_defers_the_rejected_key() {
        let mut config = config();
        // The rejected route takes no place in the table.
        config.tables[0].max_routes = Some(1);
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib {
            delta_current: true,
            ..FakeFib::default()
        };
        let mut unresolved = UnresolvedHolds::default();
        let mut queue = delta::Queue::default();
        let mut window = RouteEventWindow::new();
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let token = CancellationToken::new();
        let metrics = metrics();
        let local = v4(25);
        let remote = v4(24);
        let feed = |via| rib_with_routes(vec![route(remote, ip(via)), route(local, ip("0.0.0.0"))]);
        reconcile_once(
            &config,
            &feed("192.0.2.1"),
            &mut fib,
            &metrics,
            &status,
            &mut owned,
            &token,
        )
        .await;
        let before = reader.borrow().clone();
        assert_eq!(before[0].state, FibRuntimeState::Rejected);
        assert_eq!(before[0].prefix, local);
        queue.after_pass(true, &mut fib, &config, &owned, &unresolved, &before);
        queue.enqueue(Some(remote), &mut window);
        assert!(
            queue
                .apply(
                    &config,
                    &feed("192.0.2.3"),
                    &mut fib,
                    &metrics,
                    &status,
                    &broadcast::channel(1).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        assert_eq!(reader.borrow()[0], before[0]);
        assert_eq!(reader.borrow()[1].next_hop, Some(ip("192.0.2.3")));
        queue.enqueue(Some(local), &mut window);
        assert!(
            !queue
                .apply(
                    &config,
                    &feed("192.0.2.4"),
                    &mut fib,
                    &metrics,
                    &status,
                    &broadcast::channel(1).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        assert_eq!(reader.borrow()[1].next_hop, Some(ip("192.0.2.3")));
    }

    #[tokio::test(start_paused = true)]
    async fn lost_delta_reply_stops_batch_and_full_dump_settles_only_attempted_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib {
            delta_current: true,
            ..FakeFib::default()
        };
        let mut unresolved = UnresolvedHolds::default();
        let mut queue = delta::Queue::default();
        let mut window = RouteEventWindow::new();
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let token = CancellationToken::new();
        let metrics = metrics();
        let old = ip("192.0.2.1");
        let new = ip("192.0.2.3");
        let keys = [v4(24), v4(25)];
        let feed = |gateway| rib_with_routes(keys.map(|prefix| route(prefix, gateway)).to_vec());
        reconcile_once(
            &config,
            &feed(old),
            &mut fib,
            &metrics,
            &status,
            &mut owned,
            &token,
        )
        .await;
        queue.after_pass(
            true,
            &mut fib,
            &config,
            &owned,
            &unresolved,
            &reader.borrow(),
        );
        for prefix in keys {
            queue.enqueue(Some(prefix), &mut window);
        }
        fib.applied.clear();
        fib.hang_next_apply = true;
        assert!(
            !queue
                .apply(
                    &config,
                    &feed(new),
                    &mut fib,
                    &metrics,
                    &status,
                    &broadcast::channel(1).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        assert_eq!(fib.applied.len(), 1);
        let mut recovered = load_owned_state(&config);
        assert_eq!(recovered.in_flight.len(), 1);
        assert_eq!(recovered.in_flight[&key(keys[0])].target.primary(), new);
        assert_eq!(recovered.routes[&key(keys[1])].target.primary(), old);
        assert_eq!(reader.borrow()[0].next_hop, Some(old));
        fib.applied.clear();
        reconcile_once(
            &config,
            &feed(new),
            &mut fib,
            &metrics,
            &status,
            &mut recovered,
            &token,
        )
        .await;
        assert!(
            matches!(&fib.applied[..],[FibOp::Replace{desired,..}] if desired.key==key(keys[1]))
        );
        assert!(recovered.in_flight.is_empty());
        assert_eq!(load_owned_state(&config), recovered);
        assert!(reader.borrow().iter().all(|row| row.next_hop == Some(new)));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_delta_rechecks_unchanged_reply() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("noop");
            setup_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_delta_rechecks_unchanged_reply",
            );
            return;
        }
        let prefix = v4(24);
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let config = config();
        let token = CancellationToken::new();
        let metrics = metrics();
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let mut queue = delta::Queue::default();
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let rib = rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]);
        reconcile_once(
            &config, &rib, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        queue.after_pass(
            true,
            &mut fib,
            &config,
            &owned,
            &unresolved,
            &reader.borrow(),
        );
        queue.enqueue(Some(prefix), &mut RouteEventWindow::new());

        // The exact query has left the actor, but its unchanged answer has
        // not arrived. A foreign NEW alone sends no deletion hint.
        let (tx, mut rx) = mpsc::channel(1);
        let responder = rib.clone();
        let change = tokio::spawn(async move {
            let query = rx.recv().await.unwrap();
            assert!(matches!(
                query,
                RibUpdate::QueryFibInstallCandidatesExact { .. }
            ));
            replace_static_route(1000, "203.0.113.0/24", "192.0.2.4");
            responder.send(query).await.unwrap();
        });
        let accepted = queue
            .apply(
                &config,
                &tx,
                &mut fib,
                &metrics,
                &status,
                &broadcast::channel(1).0,
                &mut owned,
                &mut unresolved,
                &token,
                None,
            )
            .await;
        drop(tx);
        change.await.unwrap();
        assert!(!accepted, "stale no-op skipped the required full pass");
        reconcile_once(
            &config, &rib, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        assert!(owned.routes.is_empty());
        assert!(route_show(1000, "203.0.113.0/24").contains("via 192.0.2.4"));
    }

    #[tokio::test]
    async fn delta_failed_removal_receipt_retries_on_empty_pass() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live");
        let offline = dir.path().join("offline");
        std::fs::create_dir(&live).unwrap();
        let mut config = config();
        config.owned_state_path = Some(live.join("fib-owned.json"));
        let mut fib = FakeFib {
            delta_current: true,
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let mut queue = delta::Queue::default();
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let token = CancellationToken::new();
        let metrics = metrics();
        let prefix = v4(24);
        let rib = rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]);
        reconcile_once(
            &config, &rib, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        queue.after_pass(
            true,
            &mut fib,
            &config,
            &owned,
            &unresolved,
            &reader.borrow(),
        );
        queue.enqueue(Some(prefix), &mut RouteEventWindow::new());
        // Lose both publication paths after staging but before the ACK.
        // A non-directory fails deterministically even when running as root.
        let path = live.clone();
        let saved = offline.clone();
        fib.on_apply = Some(Box::new(move |op| {
            assert!(matches!(op, FibOp::Remove(_)));
            std::fs::rename(&path, &saved).unwrap();
            std::fs::write(&path, []).unwrap();
            delta_receipt::SHORT_APPEND.set(Some(40));
        }));
        let empty = rib_with_routes(Vec::new());
        assert!(
            !queue
                .apply(
                    &config,
                    &empty,
                    &mut fib,
                    &metrics,
                    &status,
                    &broadcast::channel(1).0,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        assert!(owned.routes.is_empty());
        assert!(fib.kernel.routes.is_empty());
        fib.on_apply = None;
        fib.applied.clear();
        reconcile_once(
            &config, &empty, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        std::fs::remove_file(&live).unwrap();
        std::fs::rename(&offline, &live).unwrap();
        assert!(load_owned_state(&config).routes.contains_key(&key(prefix)));
        reconcile_once(
            &config, &empty, &mut fib, &metrics, &status, &mut owned, &token,
        )
        .await;
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        assert!(
            !load_owned_state(&config).routes.contains_key(&key(prefix)),
            "restart reclaimed a confirmed removal after storage recovered"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lagged_delta_feed_requests_a_full_read() {
        let (tx, rx) = broadcast::channel(1);
        let mut rx = Some(rx);
        tx.send(Some(v4(24))).unwrap();
        tx.send(Some(v4(25))).unwrap();
        assert_eq!(
            recv_fib_candidate_change(&mut rx).await,
            Err(broadcast::error::RecvError::Lagged(1))
        );
        assert_eq!(recv_fib_candidate_change(&mut rx).await, Ok(Some(v4(25))));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_delta_notices_silent_link_loss() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("delta-link");
            setup_unicast_netns(&ns);
            // Below 1280 bytes the interface has no IPv6, whose own route
            // messages would hide that the IPv4 route leaves without one.
            ns.exec("ip", &["link", "set", "fib0", "mtu", "1200"]);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_delta_notices_silent_link_loss",
            );
            return;
        }
        let rib = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let (status, _reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let mut owned = FibOwnedState::default();
        for _ in 0..2 {
            run("ip", &["link", "set", "fib0", "up"]);
            reconcile_once(
                &config(),
                &rib,
                &mut fib,
                &metrics(),
                &status,
                &mut owned,
                &CancellationToken::new(),
            )
            .await;
            assert!(route_show(1000, "203.0.113.0/24").contains("via 192.0.2.1"));
            assert!(fib.delta_current(), "a full read starts a new proof");
            run("ip", &["link", "set", "fib0", "down"]);
            assert_eq!(route_show(1000, "203.0.113.0/24").trim(), "");
            assert!(!fib.delta_current(), "the lost route went unnoticed");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_delta_rejects_intervening_foreign_row() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("delta");
            setup_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_delta_rejects_intervening_foreign_row",
            );
            return;
        }
        exercise_protocol_delta_and_foreign_replace().await;
    }

    #[cfg(target_os = "linux")]
    async fn exercise_protocol_delta_and_foreign_replace() {
        let prefix = v4(24);
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut owned = FibOwnedState::default();
        let mut queue = delta::Queue::default();
        let mut unresolved = UnresolvedHolds::default();
        let (status, reader) = watch::channel(Arc::new(FibStatusRows::default()));
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.tables[0].protocol = 201;
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let token = CancellationToken::new();
        let metrics = metrics();
        let events = broadcast::channel(16).0;
        let rib = |via| rib_with_routes(vec![route(prefix, ip(via))]);
        reconcile_once(
            &config,
            &rib("192.0.2.1"),
            &mut fib,
            &metrics,
            &status,
            &mut owned,
            &token,
        )
        .await;
        assert!(
            fib.delta_current(),
            "clean full install did not establish continuity"
        );
        queue.after_pass(
            true,
            &mut fib,
            &config,
            &owned,
            &unresolved,
            &reader.borrow(),
        );
        let mut window = RouteEventWindow::new();
        queue.enqueue(Some(prefix), &mut window);
        assert!(
            queue
                .apply(
                    &config,
                    &rib("192.0.2.3"),
                    &mut fib,
                    &metrics,
                    &status,
                    &events,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        assert!(route_show(1000, "203.0.113.0/24").contains("via 192.0.2.3"));
        assert!(fib.delta_current());
        assert_eq!(reader.borrow().iter().next().unwrap().protocol, 201);
        let recovered = load_owned_state(&config);
        assert_eq!(recovered.routes.values().next().unwrap().protocol, 201);
        assert!(recovered.in_flight.is_empty());
        assert_eq!(
            recovered.routes.values().next().unwrap().target,
            FibRouteTarget::single(ip("192.0.2.3"))
        );
        queue.enqueue(Some(prefix), &mut window);
        replace_static_route(1000, "203.0.113.0/24", "192.0.2.4");
        assert!(
            !queue
                .apply(
                    &config,
                    &rib("192.0.2.5"),
                    &mut fib,
                    &metrics,
                    &status,
                    &events,
                    &mut owned,
                    &mut unresolved,
                    &token,
                    None,
                )
                .await
        );
        reconcile_once(
            &config,
            &rib("192.0.2.5"),
            &mut fib,
            &metrics,
            &status,
            &mut owned,
            &token,
        )
        .await;
        let row = route_show(1000, "203.0.113.0/24");
        assert!(
            row.contains("proto static") && row.contains("via 192.0.2.4"),
            "{row}"
        );
        assert!(owned.routes.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reverse_kernel_walk_retains_only_differences() {
        fn peak(count: u32, change: bool) -> usize {
            let config = config();
            let gateway = ip("192.0.2.1");
            let mut owned = FibOwnedState::default();
            let mut builder = FibIntentBuilder::new(&config.tables, &BTreeMap::new());
            let deadline = tokio::time::Instant::now() + PLANNING_TIMEOUT;
            for index in 0..count {
                let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 | index), 32));
                let row = fib_route(prefix, gateway);
                owned.routes.insert(row.key, row);
                let next_hop = if change && index == 1 {
                    ip("192.0.2.2")
                } else {
                    gateway
                };
                let candidates = routes_to_candidates(&[route(prefix, next_hop)], 1);
                assert!(builder.push_until(&candidates, deadline, &mut owned));
            }
            let intent = builder.finish();
            let mut snapshot = FibKernelSnapshot::default();
            let mut previous = None;
            for route in owned.routes.values().rev() {
                let message = build_route_message(route).unwrap();
                ingest_route_with_previous(
                    &message,
                    &config.tables,
                    &mut snapshot,
                    &mut previous,
                    DumpScope::Compare(&owned, &intent),
                );
            }
            let plan = compute_fib_diff(&intent, &owned, &snapshot);
            assert_eq!(plan.ops.len(), usize::from(change));
            if change {
                assert!(matches!(plan.ops[0], FibOp::Replace { .. }));
            }
            assert_eq!(plan.drops, []);
            // Both sinks only add entries during their respective walks. At
            // this point they coexist, before the kernel result is dropped.
            intent.routes.len() + intent.retained_keys.len() + snapshot.routes.len()
        }
        for change in [false, true] {
            let small = peak(10_000, change);
            let large = peak(40_000, change);
            assert_eq!(small, large, "table-sized reconciliation scratch");
            assert_eq!(large, 2 * usize::from(change));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn separated_aliases_restore_the_first_match_in_dump_order() {
        use netlink_packet_route::route::RouteAttribute;
        let mut owned = one_owned_route();
        let unrelated = fib_route(v6(64), ip("2001:db8::1"));
        owned.routes.insert(unrelated.key, unrelated.clone());
        let old = &owned.routes[&key(v4(24))];
        let tables = config().tables;
        let intent = FibIntent::default();
        let scope = DumpScope::Compare(&owned, &intent);
        let ours = build_route_message(old).unwrap();
        let mut object = ours.clone();
        object.attributes.push(RouteAttribute::NhId(7));
        for object_first in [true, false] {
            for row in owned.routes.values() {
                row.mark_wanted();
            }
            let mut snapshot = FibKernelSnapshot::default();
            let other = build_route_message(&unrelated).unwrap();
            let messages = if object_first {
                [&object, &other, &ours]
            } else {
                [&ours, &other, &object]
            };
            for msg in messages {
                ingest_route_with_previous(msg, &tables, &mut snapshot, &mut None, scope);
            }
            assert_eq!(snapshot.routes.len(), 1);
            assert_eq!(snapshot.aliases[&old.key].len(), 1);
            assert!(
                snapshot
                    .nexthop_object_rows
                    .contains(&(old.key, usize::from(!object_first)))
            );
            assert!(snapshot.contains_owned(&snapshot.routes[&old.key], old));
            assert_eq!(compute_fib_diff(&intent, &owned, &snapshot).ops, []);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_partial_dump_cannot_suppress_a_repair_on_the_next_pass() {
        let mut owned = one_owned_route();
        let row = &owned.routes[&key(v4(24))];
        row.mark_wanted();
        let msg = build_route_message(row).unwrap();
        let mut partial = FibKernelSnapshot::default();
        ingest_route_with_previous(
            &msg,
            &config().tables,
            &mut partial,
            &mut None,
            DumpScope::Compare(&owned, &FibIntent::default()),
        );
        assert!(partial.routes.is_empty());
        // The multipart stream was cancelled before DONE. Its comparison
        // must not survive into a complete empty dump in the next pass.
        drop(partial);
        let mut fib = FakeFib::default();
        let candidate = route(row.key.prefix, row.target.primary());
        let expected = FibOp::Add(row.clone());
        let statuses = reconcile_for_test(vec![candidate], &mut fib, &mut owned).await;
        assert_eq!(fib.applied, [expected]);
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn existing_desired_bgp_alias_blocks_replace_of_first_owned_route() {
        let previous = fib_route(v4(24), ip("192.0.2.1"));
        let desired = fib_route(v4(24), ip("192.0.2.3"));
        let mut snapshot = FibKernelSnapshot::default();
        let tables = config().tables;
        for row in [&previous, &desired] {
            ingest_route_message(&build_route_message(row).unwrap(), &tables, &mut snapshot);
        }
        let mut intent = FibIntent::default();
        intent.routes.insert(desired.key, desired);
        let plan = compute_fib_diff(&intent, &one_owned_route(), &snapshot);
        assert!(plan.ops.is_empty(), "{plan:?}");
        assert_eq!(
            plan.drops,
            [FibDrop::ForeignRouteExists { key: previous.key }]
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn ambiguous_bgp_aliases_block_replace_withdraw_and_drain() {
        let mut owned = one_owned_route();
        let ours = owned.routes[&key(v4(24))].clone();
        let mut intent = FibIntent::default();
        intent
            .routes
            .insert(ours.key, fib_route(v4(24), ip("192.0.2.3")));
        let config = config();
        let row = build_route_message(&ours).unwrap();
        let mut other = row.clone();
        other.header.protocol = netlink_packet_route::route::RouteProtocol::Static;
        // A leading static alias must not hide two later ownership matches.
        for static_first in [false, true] {
            let mut fib = FakeFib::default();
            if static_first {
                ingest_route_message(&other, &config.tables, &mut fib.kernel);
            }
            for _ in 0..2 {
                ingest_route_message(&row, &config.tables, &mut fib.kernel);
            }
            for wanted in [&intent, &FibIntent::default()] {
                let plan = compute_fib_diff(wanted, &owned, &fib.kernel);
                assert!(plan.ops.is_empty(), "{plan:?}");
                assert_eq!(plan.drops, [FibDrop::ForeignRouteExists { key: ours.key }]);
            }
            drain_owned(
                &config,
                &mut fib,
                &metrics(),
                &watch::channel(Arc::default()).0,
                &mut owned,
            )
            .await;
            assert_eq!(fib.applied, []);
            assert_eq!(owned.routes[&ours.key], ours);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn ipv6_source_specific_route_does_not_alias_owned_route() {
        let previous = fib_route(v6(64), ip("2001:db8::1"));
        let desired = fib_route(v6(64), ip("2001:db8::3"));
        let ours = build_route_message(&previous).unwrap();
        let mut source_specific = ours.clone();
        source_specific.header.source_prefix_length = 64;
        let untouched = source_specific.clone();
        let config = config();
        for source_first in [false, true] {
            let ingest_both = |fib: &mut FakeFib| {
                if source_first {
                    ingest_route_message(&source_specific, &config.tables, &mut fib.kernel);
                }
                ingest_route_message(&ours, &config.tables, &mut fib.kernel);
                if !source_first {
                    ingest_route_message(&source_specific, &config.tables, &mut fib.kernel);
                }
                assert_eq!(fib.kernel.routes[&previous.key].target, previous.target);
                assert!(
                    fib.kernel
                        .aliases
                        .get(&previous.key)
                        .is_none_or(Vec::is_empty),
                    "source-specific route must not become an owned alias: {:?}",
                    fib.kernel.aliases
                );
            };

            let mut fib = FakeFib::default();
            ingest_both(&mut fib);
            let mut owned = FibOwnedState::default();
            owned.routes.insert(previous.key, previous.clone());
            let (status_tx, _status_rx) = watch::channel(Arc::default());
            reconcile_once(
                &config,
                &rib_with_routes(vec![route(v6(64), ip("2001:db8::3"))]),
                &mut fib,
                &metrics(),
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            )
            .await;
            assert_eq!(
                fib.applied,
                [FibOp::Replace {
                    previous: previous.clone(),
                    desired: desired.clone(),
                }]
            );
            assert_eq!(owned.routes[&previous.key], desired);

            let mut fib = FakeFib::default();
            ingest_both(&mut fib);
            let mut owned = FibOwnedState::default();
            owned.routes.insert(previous.key, previous.clone());
            let (status_tx, _status_rx) = watch::channel(Arc::default());
            reconcile_once(
                &config,
                &rib_with_routes(Vec::new()),
                &mut fib,
                &metrics(),
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            )
            .await;
            assert_eq!(fib.applied, [FibOp::Remove(previous.clone())]);
            assert!(owned.routes.is_empty());

            let mut fib = FakeFib::default();
            ingest_both(&mut fib);
            let mut owned = FibOwnedState::default();
            owned.routes.insert(previous.key, previous.clone());
            let (status_tx, _status_rx) = watch::channel(Arc::default());
            drain_owned(&config, &mut fib, &metrics(), &status_tx, &mut owned).await;
            assert_eq!(fib.applied, [FibOp::Remove(previous.clone())]);
            assert!(owned.routes.is_empty());
            assert!(fib.kernel.routes.is_empty() && fib.kernel.aliases.is_empty());
        }
        assert_eq!(source_specific, untouched);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_ahead_alternate_must_not_displace_a_live_owned_alias() {
        let old = fib_route(v4(24), ip("192.0.2.1"));
        let new = fib_route(v4(24), ip("192.0.2.3"));
        let mut foreign = build_route_message(&old).unwrap();
        foreign.header.protocol = netlink_packet_route::route::RouteProtocol::Static;
        for previous in [false, true] {
            let mut owned = one_owned_route();
            owned.in_flight.insert(new.key, new.clone());
            let mut snapshot = FibKernelSnapshot::default();
            let tables = config().tables;
            ingest_route_message(&foreign, &tables, &mut snapshot);
            ingest_route_message(&build_route_message(&new).unwrap(), &tables, &mut snapshot);
            if previous {
                ingest_route_message(&build_route_message(&old).unwrap(), &tables, &mut snapshot);
            }
            assert!(resolve_in_flight(&mut owned, &snapshot));
            let expected = if previous { &old } else { &new };
            let plan = compute_fib_diff(&FibIntent::default(), &owned, &snapshot);
            assert_eq!(plan.ops, [FibOp::Remove(expected.clone())]);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partial_multipath_alias_is_not_a_single_gateway_receipt() {
        use netlink_packet_route::route::RouteAttribute;
        let owned = one_owned_route();
        let ours = &owned.routes[&key(v4(24))];
        let mut mixed = ours.clone();
        mixed.target = FibRouteTarget::from_next_hops([
            FibNextHop::equal(ip("192.0.2.1")),
            FibNextHop::equal(ip("192.0.2.9")),
        ]);
        let mut msg = build_route_message(&mixed).unwrap();
        for attr in &mut msg.attributes {
            if let RouteAttribute::MultiPath(hops) = attr {
                // A directly connected leg carries an interface but no gateway.
                hops[1].attributes.clear();
                hops[1].interface_index = 7;
            }
        }
        let mut snapshot = FibKernelSnapshot::default();
        ingest_route_message(&msg, &config().tables, &mut snapshot);
        let intent = FibIntent::default();
        assert_eq!(
            compute_fib_diff(&intent, &owned, &snapshot).ops,
            [FibOp::Forget(ours.key)]
        );
        ingest_route_message(
            &build_route_message(ours).unwrap(),
            &config().tables,
            &mut snapshot,
        );
        let plan = compute_fib_diff(&intent, &owned, &snapshot);
        assert_eq!(plan.ops, []);
        assert_eq!(plan.drops, [FibDrop::ForeignRouteExists { key: ours.key }]);
    }

    #[cfg(target_os = "linux")]
    fn reversed_multipath_withdraw_route() -> (FibRoute, netlink_packet_route::route::RouteMessage)
    {
        use netlink_packet_route::route::RouteAttribute;

        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([
                FibNextHop::equal(ip("192.0.2.1")),
                FibNextHop::equal(ip("192.0.2.2")),
            ]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut msg = build_route_message(&route).unwrap();
        for attr in &mut msg.attributes {
            if let RouteAttribute::MultiPath(hops) = attr {
                hops.reverse();
            }
        }
        (route, msg)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn reversed_order_ecmp_withdraw_preserves_route_and_receipt() {
        let (route, reversed) = reversed_multipath_withdraw_route();
        let mut fib = FakeFib::default();
        ingest_route_message(&reversed, &config().tables, &mut fib.kernel);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };

        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;

        assert!(
            fib.applied.is_empty(),
            "reordered multipath row must not be deleted: {:?}",
            fib.applied
        );
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
        assert_eq!(owned.routes[&route.key], route);

        let mut fib = FakeFib::default();
        ingest_route_message(
            &build_route_message(&route).unwrap(),
            &config().tables,
            &mut fib.kernel,
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert!(statuses.is_empty(), "{statuses:?}");
        assert_eq!(
            fib.applied,
            [FibOp::Remove(route.clone())],
            "a second dump in canonical order must clear the conflict and delete"
        );
        assert!(owned.routes.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn reversed_order_ecmp_nonzero_alias_index_blocks_delete() {
        let (route, reversed) = reversed_multipath_withdraw_route();
        let earlier = fib_route(v4(24), ip("192.0.2.9"));
        let mut fib = FakeFib::default();
        ingest_route_message(
            &build_route_message(&earlier).unwrap(),
            &config().tables,
            &mut fib.kernel,
        );
        ingest_route_message(&reversed, &config().tables, &mut fib.kernel);
        assert_eq!(fib.kernel.aliases[&route.key].len(), 1);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };

        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;

        assert!(fib.applied.is_empty(), "{:?}", fib.applied);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
        assert_eq!(owned.routes[&route.key], route);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn ipv6_nexthop_object_alias_ahead_of_inline_route_blocks_delete() {
        use netlink_packet_route::route::RouteAttribute;

        let key = key(v6(64));
        let earlier = FibRoute::new(
            key,
            "edge".to_string(),
            FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::1"), 2)]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let route = FibRoute::new(
            key,
            "edge".to_string(),
            FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::1"), 3)]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut nexthop_object = build_route_message(&earlier).unwrap();
        nexthop_object.attributes.push(RouteAttribute::NhId(7));
        let mut fib = FakeFib::default();
        ingest_route_message(&nexthop_object, &config().tables, &mut fib.kernel);
        ingest_route_message(
            &build_route_message(&route).unwrap(),
            &config().tables,
            &mut fib.kernel,
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };

        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;

        assert!(
            fib.applied.is_empty(),
            "nexthop-object alias must block delete: {:?}",
            fib.applied
        );
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
        assert_eq!(owned.routes[&route.key], route);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn reversed_order_ecmp_shutdown_drain_preserves_route_and_receipt() {
        let (route, reversed) = reversed_multipath_withdraw_route();
        let mut fib = FakeFib::default();
        ingest_route_message(&reversed, &config().tables, &mut fib.kernel);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let (status_tx, _status_rx) = watch::channel(Arc::default());

        drain_owned(&config(), &mut fib, &metrics(), &status_tx, &mut owned).await;

        assert!(
            fib.applied.is_empty(),
            "drain must not delete a reordered multipath row: {:?}",
            fib.applied
        );
        assert_eq!(owned.routes[&route.key], route);
    }

    fn scoped_route_and_snapshot(
        route_scope: Option<u32>,
        earlier_scope: Option<u32>,
    ) -> (FibRoute, FibOwnedState, FibKernelSnapshot) {
        let hop = |scope: Option<u32>| FibNextHop {
            addr: ip("fe80::1"),
            scope: scope.map(|ifindex| FibNextHopScope { ifindex }),
            weight: 1,
        };
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([hop(route_scope)]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let earlier_target = FibRouteTarget::from_next_hops([hop(earlier_scope)]);
        let snapshot = FibKernelSnapshot {
            routes: BTreeMap::from([(
                route.key,
                FibKernelRoute {
                    target: earlier_target,
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            )]),
            aliases: BTreeMap::from([(
                route.key,
                vec![FibKernelRoute {
                    target: route.target.clone(),
                    protocol: route.protocol,
                }],
            )]),
            ..Default::default()
        };
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        (route, owned, snapshot)
    }

    #[tokio::test]
    async fn earlier_scoped_bgp_alias_with_a_different_scope_clears_and_unknown_scope_blocks() {
        let (route, owned, snapshot) = scoped_route_and_snapshot(Some(3), Some(2));
        let mut fib = FakeFib {
            kernel: snapshot.clone(),
            ..Default::default()
        };
        let mut owned_withdraw = owned.clone();
        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned_withdraw).await;
        assert!(statuses.is_empty(), "{statuses:?}");
        let [FibOp::Remove(remove)] = fib.applied.as_slice() else {
            panic!("expected one remove, got {:?}", fib.applied);
        };
        assert_eq!(remove.key, route.key);
        assert!(owned_withdraw.routes.is_empty());

        let mut fib = FakeFib {
            kernel: snapshot,
            ..Default::default()
        };
        let mut owned_drain = owned.clone();
        let (status_tx, _status_rx) = watch::channel(Arc::default());
        drain_owned(
            &config(),
            &mut fib,
            &metrics(),
            &status_tx,
            &mut owned_drain,
        )
        .await;
        assert_eq!(fib.applied.len(), 1, "drain must withdraw the owned route");
        assert!(owned_drain.routes.is_empty());

        for (route_scope, earlier_scope) in [(None, Some(2)), (Some(3), None)] {
            let (route, owned, snapshot) = scoped_route_and_snapshot(route_scope, earlier_scope);
            let plan = compute_fib_diff(&FibIntent::default(), &owned, &snapshot);
            assert!(plan.ops.is_empty(), "unknown scope must stay conservative");
            assert_eq!(plan.drops, [FibDrop::ForeignRouteExists { key: route.key }]);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn overlapping_earlier_bgp_multipath_blocks_delete_until_clear() {
        let mut owned = one_owned_route();
        let ours = owned.routes[&key(v4(24))].clone();
        let mut earlier = ours.clone();
        earlier.target = FibRouteTarget::from_next_hops([
            FibNextHop::equal(ip("192.0.2.1")),
            FibNextHop::equal(ip("192.0.2.9")),
        ]);
        let mut fib = FakeFib::default();
        for row in [&earlier, &ours] {
            ingest_route_message(
                &build_route_message(row).unwrap(),
                &config().tables,
                &mut fib.kernel,
            );
        }
        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert_eq!(statuses[0].reason, "foreign_route_exists");
        let (status, _) = watch::channel(Arc::default());
        drain_owned(&config(), &mut fib, &metrics(), &status, &mut owned).await;
        assert_eq!(fib.applied, []);
        assert_eq!(owned.routes[&ours.key], ours);
        fib.kernel = FibKernelSnapshot::default();
        ingest_route_message(
            &build_route_message(&ours).unwrap(),
            &config().tables,
            &mut fib.kernel,
        );
        drain_owned(&config(), &mut fib, &metrics(), &status, &mut owned).await;
        assert_eq!(fib.applied, [FibOp::Remove(ours)]);
    }

    #[test]
    fn loaded_owned_state_allows_crash_restart_replace_when_kernel_still_matches() {
        let previous = fib_route(v4(24), ip("192.0.2.1"));
        let desired = fib_route(v4(24), ip("192.0.2.2"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(previous.key, previous.clone());
        let intent = FibIntent {
            routes: BTreeMap::from([(desired.key, desired.clone())]),
            ..FibIntent::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                previous.key,
                FibKernelRoute {
                    target: previous.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Replace { previous, desired }]);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn loaded_owned_state_still_preserves_kernel_drift_after_restart() {
        let previous = fib_route(v4(24), ip("192.0.2.1"));
        let desired = fib_route(v4(24), ip("192.0.2.2"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(previous.key, previous.clone());
        let intent = FibIntent {
            routes: BTreeMap::from([(desired.key, desired)]),
            ..FibIntent::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                previous.key,
                FibKernelRoute {
                    target: FibRouteTarget::single(ip("192.0.2.99")),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Forget(previous.key)]);
        assert_eq!(
            plan.drops,
            vec![FibDrop::OwnedRouteDrifted { route: previous }]
        );
    }

    #[tokio::test]
    async fn reconcile_persists_owned_state_after_successful_install() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib_tx = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);

        let statuses =
            reconcile_config_for_test(config.clone(), rib_tx, &mut fib, &mut owned).await;

        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(load_owned_state(&config), owned);
    }

    #[test]
    fn batch_receipt_stages_only_possible_targets_and_never_commits_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let metrics = metrics();
        let old = fib_route(v4(24), ip("192.0.2.1"));
        let new = fib_route(v4(25), ip("192.0.2.2"));
        let repair = fib_route(v4(26), ip("192.0.2.3"));
        let replacement = fib_route(v4(24), ip("192.0.2.4"));
        let ops = [
            FibOp::Add(new.clone()),
            FibOp::Add(repair.clone()),
            FibOp::Replace {
                previous: old.clone(),
                desired: replacement.clone(),
            },
        ];

        let mut owned = FibOwnedState::default();
        persist_write_ahead(&config, &mut owned, ops[..1].iter().map(op_route), &metrics)
            .unwrap()
            .unwrap();
        assert_eq!(load_owned_state(&config).routes[&new.key], new);
        assert_eq!(owned, FibOwnedState::default());

        owned.routes.insert(old.key, old);
        owned.routes.insert(repair.key, repair);
        let prior = owned.clone();
        assert!(
            persist_write_ahead(
                &config,
                &mut owned,
                ops[1..2].iter().map(op_route),
                &metrics
            )
            .is_none()
        );
        persist_write_ahead(&config, &mut owned, ops.iter().map(op_route), &metrics)
            .unwrap()
            .unwrap();
        let mut expected = prior.clone();
        expected.routes.insert(new.key, new);
        expected.in_flight.insert(replacement.key, replacement);
        assert_eq!(load_owned_state(&config), expected);
        assert_eq!(owned, prior);

        config.owned_state_path = Some(dir.path().to_path_buf());
        assert!(
            persist_write_ahead(&config, &mut owned, ops.iter().map(op_route), &metrics)
                .unwrap()
                .is_err()
        );
        assert_eq!(owned, prior);
    }

    #[tokio::test]
    async fn confirmed_new_keys_keep_the_write_ahead_file_but_repairs_must_settle() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        // Keep the inode alive so a second rename cannot reuse its number.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let capture = path.clone();
        let mut fib = FakeFib {
            on_apply: Some(Box::new(move |_| {
                tx.send(std::fs::File::open(&capture).unwrap()).unwrap();
            })),
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let routes = |hop| vec![route(v4(24), hop), route(v4(25), ip("192.0.2.2"))];
        reconcile_config_for_test(
            config.clone(),
            rib_with_routes(routes(ip("192.0.2.1"))),
            &mut fib,
            &mut owned,
        )
        .await;
        assert_eq!(owned.routes.len(), 2);
        assert_eq!(load_owned_state(&config), owned);
        for _ in 0..2 {
            let at_apply = rx.try_recv().unwrap();
            assert_eq!(
                at_apply.metadata().unwrap().ino(),
                path.metadata().unwrap().ino(),
                "replaced a complete write-ahead file"
            );
        }

        // A missing kernel row also produces Add. With a changed next hop
        // the first file records both targets; only the second is final.
        fib.kernel.routes.clear();
        fib.applied.clear();
        reconcile_config_for_test(
            config.clone(),
            rib_with_routes(routes(ip("192.0.2.9"))),
            &mut fib,
            &mut owned,
        )
        .await;
        assert!(matches!(
            fib.applied.as_slice(),
            [FibOp::Add(_), FibOp::Add(_)]
        ));
        let at_apply = rx.try_recv().unwrap();
        assert_ne!(
            at_apply.metadata().unwrap().ino(),
            path.metadata().unwrap().ino()
        );
        assert_eq!(load_owned_state(&config), owned);
        assert!(owned.in_flight.is_empty());
    }

    #[tokio::test]
    async fn reconcile_skips_owned_state_persist_when_plan_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib_tx = rib_with_routes(Vec::new());

        let statuses = reconcile_config_for_test(config, rib_tx, &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 0);
        assert!(!path.exists());
    }

    // The fail-stop hold seam exists only in debug builds; without it the proof
    // would race the watchdog grace, so the test is not compiled in release.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn forwarding_state_fenced_actor_keeps_compensated_candidate_family() {
        const CHILD_ENV: &str = "RUSTBGPD_FIB_FORWARDING_FENCE_CHILD";
        const MARKER: &str = "forwarding fence actor proof complete";
        if std::env::var_os(CHILD_ENV).is_some() {
            assert_fenced_actor_forwarding_union().await;
            println!("{MARKER}");
            // The real dependency watchdog retains the fenced owner and ends
            // this test subprocess once the parent releases its fail-stop.
            std::future::pending::<()>().await;
        }
        let child = crate::test_support::run_fail_stop_child(
            "fib_runtime::tests::forwarding_state_fenced_actor_keeps_compensated_candidate_family",
            CHILD_ENV,
            MARKER,
        )
        .await;
        assert!(
            child.stdout.contains(MARKER),
            "forwarding fence subprocess failed: {}\n{}\n{}",
            child.status,
            child.stdout,
            child.stderr,
        );
        assert_eq!(
            child.status.code(),
            Some(rustbgpd_api::runtime_config_settlement::AMBIGUOUS_CONFIG_EXIT_STATUS),
            "the fenced owner must fail-stop the process"
        );
    }

    #[cfg(debug_assertions)]
    async fn assert_fenced_actor_forwarding_union() {
        use rustbgpd_api::health_probe::DaemonGate;
        use rustbgpd_api::runtime_config_settlement::{
            RuntimeConfigFenceReason, RuntimeConfigOperationKind, RuntimeConfigSettlementWatchdog,
        };
        use rustbgpd_api::server::RuntimeConfigCoordinator;
        use rustbgpd_transport::LocalForwardingState;

        let prior = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let candidate = vec![table("edge", 1000, 200, &["ipv6_unicast"])];
        let mut startup: crate::config::Config = toml::from_str(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"",
        )
        .unwrap();
        startup.fib_tables.clone_from(&prior);
        let watchdog = RuntimeConfigSettlementWatchdog::new();
        let state = Arc::new(
            crate::forwarding_state::ForwardingState::new(&startup)
                .with_settlement(watchdog.clone()),
        );
        let confirmed = crate::forwarding_state::ForwardingState::new(&startup)
            .with_settlement(watchdog.clone());
        confirmed.record_fib_attempt(&candidate);
        confirmed.publish_fib(&prior);
        let coordinator = RuntimeConfigCoordinator::new();
        let permit = coordinator.acquire().await.unwrap();
        let (operation, _executor_guard) = watchdog.register_owned(
            RuntimeConfigOperationKind::FibSet,
            coordinator,
            permit,
            DaemonGate::new(),
            None,
            None,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let (rib_tx, _count, _candidates) = rib_with_events(vec![
            route(v4(24), ip("192.0.2.1")),
            route(v6(64), ip("2001:db8::1")),
        ]);
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            config_with(prior.clone()),
            rib_tx.clone(),
            rib_tx,
            FakeFib::default(),
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            Some(state.clone()),
        );
        for tables in [candidate, prior.clone()] {
            let (reply, response) = oneshot::channel();
            handle
                .command_sender()
                .send(FibRuntimeCommand::OwnedReplaceTables { tables, reply })
                .await
                .unwrap();
            assert_eq!(response.await.unwrap(), OwnedFibReplaceOutcome::Applied);
            assert_eq!(state.kernel_families(), vec![(Afi::Ipv4, Safi::Unicast)]);
        }
        let (reply, response) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::GetTables { reply })
            .await
            .unwrap();
        assert_eq!(response.await.unwrap(), prior);
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::AcknowledgementLost));
        assert_eq!(
            confirmed.kernel_families(),
            vec![(Afi::Ipv4, Safi::Unicast)],
            "confirmed rollback clears candidate effects before a later fence"
        );
        assert_eq!(
            state.kernel_families(),
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
            "uncertain compensation must retain a family absent from current actor tables"
        );
        state.publish_fib(&[]);
        assert_eq!(
            state.kernel_families(),
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
            "late publication after the terminal fence cannot erase possible effects"
        );
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn removing_the_last_table_of_a_family_at_run_time_is_a_loss() {
        use crate::forwarding_state::{ForwardingState, LossLog};
        use rustbgpd_transport::LocalForwardingState;

        let both = table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
        let second = table("second", 1001, 200, &["ipv4_unicast"]);
        for blackhole in [false, true] {
            let mut startup: crate::config::Config = toml::from_str(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                 [global.telemetry]\nlog_format = \"json\"",
            )
            .unwrap();
            startup.fib_tables = vec![both.clone(), second.clone()];
            startup.global.honor_blackhole = blackhole;
            startup.global.install_blackhole_discard = blackhole;
            let log = LossLog::default();
            let state = Arc::new(ForwardingState::new(&startup).with_loss_log(log.clone()));
            let (rib_tx, _count, _candidates) = rib_with_events(vec![
                route(v4(24), ip("192.0.2.1")),
                route(v6(64), ip("2001:db8::1")),
            ]);
            let handle = spawn_with_fib(
                config_with(startup.fib_tables.clone()),
                rib_tx.clone(),
                rib_tx,
                FakeFib::default(),
                metrics(),
                watch::channel(Arc::default()).0,
                broadcast::channel(16).0,
                CancellationToken::new(),
                Some(state.clone()),
            );
            // The second table still has IPv4 when the first one goes.
            for (tables, lost) in [
                (vec![second.clone()], [false, true, false, false]),
                (Vec::new(), [true, false, false, false]),
            ] {
                let (reply, response) = oneshot::channel();
                handle
                    .command_sender()
                    .send(FibRuntimeCommand::OwnedReplaceTables {
                        tables: tables.clone(),
                        reply,
                    })
                    .await
                    .unwrap();
                assert_eq!(response.await.unwrap(), OwnedFibReplaceOutcome::Applied);
                let recorded = std::mem::take(&mut *log.0.lock().unwrap());
                state.publish_fib(&tables);
                assert_eq!(
                    state.kernel_families(),
                    [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
                    "a neighbor that is down can still hold the old routes"
                );
                // Discard routes stay in the kernel without a table.
                assert_eq!(recorded, if blackhole { vec![] } else { vec![lost] });
            }
            handle.shutdown().await;
        }
    }

    /// A crash during the removal must find the loss on disk, also when only
    /// some of the routes go, and a rollback must not take it back.
    #[tokio::test]
    async fn the_loss_of_a_family_is_recorded_before_its_routes_go() {
        use crate::forwarding_state::{ForwardingState, LossLog};
        use rustbgpd_transport::LocalForwardingState;

        for partial in [false, true] {
            let mut startup: crate::config::Config = toml::from_str(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                 [global.telemetry]\nlog_format = \"json\"",
            )
            .unwrap();
            let tables = vec![table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"])];
            startup.fib_tables.clone_from(&tables);
            let log = LossLog::default();
            let state = Arc::new(ForwardingState::new(&startup).with_loss_log(log.clone()));
            let at_removal = Arc::new(std::sync::Mutex::new(Vec::new()));
            let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (sink, recorded, signal) = (at_removal.clone(), log.clone(), fail.clone());
            let fib = FakeFib {
                on_apply: Some(Box::new(move |op: &FibOp| {
                    let removed = match op {
                        FibOp::Remove(route) => Some(route.key.prefix),
                        _ => None,
                    };
                    if removed.is_some() {
                        sink.lock()
                            .unwrap()
                            .push(recorded.0.lock().unwrap().clone());
                    }
                    let fails = partial && matches!(removed, Some(Prefix::V4(_)));
                    signal.store(fails, Ordering::SeqCst);
                })),
                fail_apply_signal: Some(fail),
                ..FakeFib::default()
            };
            let (rib_tx, _count, _candidates) = rib_with_events(vec![
                route(v4(24), ip("192.0.2.1")),
                route(v6(64), ip("2001:db8::1")),
            ]);
            let handle = spawn_with_fib(
                config_with(tables.clone()),
                rib_tx.clone(),
                rib_tx,
                fib,
                metrics(),
                watch::channel(Arc::default()).0,
                broadcast::channel(16).0,
                CancellationToken::new(),
                Some(state.clone()),
            );
            let replace = async |tables: Vec<FibTableConfig>| {
                let (reply, response) = oneshot::channel();
                handle
                    .command_sender()
                    .send(FibRuntimeCommand::OwnedReplaceTables { tables, reply })
                    .await
                    .unwrap();
                response.await.unwrap()
            };
            // Installs both routes and removes nothing.
            assert_eq!(
                replace(tables.clone()).await,
                OwnedFibReplaceOutcome::Applied
            );
            assert!(log.0.lock().unwrap().is_empty());

            let outcome = replace(Vec::new()).await;
            if partial {
                assert!(
                    matches!(outcome, OwnedFibReplaceOutcome::CompensationAmbiguous(_)),
                    "{outcome:?}"
                );
            } else {
                assert_eq!(outcome, OwnedFibReplaceOutcome::Applied);
            }
            let both = vec![[true, true, false, false]];
            let at_removal = at_removal.lock().unwrap().clone();
            assert!(at_removal.len() >= 2, "{at_removal:?}");
            assert!(
                at_removal.iter().all(|seen| *seen == both),
                "{at_removal:?}"
            );

            // The config file was not written: back to the previous tables.
            assert_eq!(
                replace(tables.clone()).await,
                OwnedFibReplaceOutcome::Applied
            );
            state.publish_fib(&tables);
            assert_eq!(*log.0.lock().unwrap(), both);
            state.publish_fib(&[]);
            assert_eq!(state.kernel_families().len(), 2, "the loss is still there");
            handle.shutdown().await;
        }
    }

    #[tokio::test]
    async fn replace_tables_pre_apply_bail_restores_previous_owned_state_signature() {
        // A table replacement whose reconcile bails before the apply phase (kernel
        // dump failure here) leaves `owned` untouched. The candidate signatures
        // were written before the reconcile, so the cancel path must put the
        // previous ones back: leaving the candidate stamp would make a restart
        // under the unchanged config drop the previous tables' owned rows.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let previous_signatures = table_signatures(&config.tables);
        let (rib_tx, _query_count, _candidates_tx) = rib_with_events(Vec::new());
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config,
            rib_tx.clone(),
            rib_tx,
            FakeFib {
                fail_dump: Some("netlink unavailable".to_string()),
                ..FakeFib::default()
            },
            metrics(),
            status_tx,
            event_tx,
            shutdown.clone(),
            None,
        );

        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![table("edge2", 1001, 200, &["ipv4_unicast"])],
                reply: reply_tx,
            })
            .await
            .unwrap();
        let result = reply_rx.await.unwrap();
        assert!(matches!(
            result,
            OwnedFibReplaceOutcome::RejectedNoEffect(_)
        ));
        let persisted: PersistedFibOwnedState =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(persisted.tables, previous_signatures);
        handle.shutdown().await;
    }

    /// Linux skips the old row and the second read fails after the healthy part
    /// of the table change reached the kernel. Only an untouched kernel may be
    /// reported as no effect.
    #[tokio::test(start_paused = true)]
    async fn replace_tables_reports_changes_made_before_a_failed_second_read() {
        let old = table("edge", 1000, 200, &["ipv4_unicast"]);
        let new = table("edge2", 1001, 200, &["ipv4_unicast"]);
        let mut narrowed = old.clone();
        narrowed.allowed_neighbors = vec!["203.0.113.99".into()];
        for (tables, expected) in [
            (vec![new.clone()], "ambiguous"),
            (vec![narrowed, new], "applied"),
            (Vec::new(), "no effect"),
        ] {
            let lose = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let fib = FakeFib {
                lose_rows: Some(lose.clone()),
                fail_retry: Some("interrupted"),
                ..FakeFib::default()
            };
            let rib = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
            let (status_tx, mut status) = watch::channel(Arc::new(FibStatusRows::default()));
            let (event_tx, mut events) = broadcast::channel(16);
            let handle = spawn_with_fib(
                config_with(vec![old.clone()]),
                rib.clone(),
                rib,
                fib,
                metrics(),
                status_tx,
                event_tx,
                CancellationToken::new(),
                None,
            );
            status.changed().await.unwrap();
            events.try_recv().expect("installed in the first table");
            lose.store(true, Ordering::SeqCst);
            let (reply, outcome) = oneshot::channel();
            handle
                .command_sender()
                .send(FibRuntimeCommand::OwnedReplaceTables { tables, reply })
                .await
                .unwrap();
            let outcome = match outcome.await.unwrap() {
                OwnedFibReplaceOutcome::Applied => "applied",
                OwnedFibReplaceOutcome::RejectedNoEffect(_) => "no effect",
                OwnedFibReplaceOutcome::CompensationAmbiguous(_) => "ambiguous",
            };
            assert_eq!(events.try_recv().is_ok(), expected != "no effect");
            assert_eq!(outcome, expected);
            handle.shutdown().await;
        }
    }

    /// Capture the owned-state file as it stood when each kernel op was sent:
    /// what a restart would read after a crash right after that op.
    fn capture_file_at_apply(path: PathBuf) -> (ApplyHook, CapturedFiles) {
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = captured.clone();
        let hook = Box::new(move |_: &FibOp| {
            sink.lock().unwrap().push(std::fs::read(&path).ok());
        });
        (hook, captured)
    }

    fn restore_crash_file(path: &Path, bytes: Option<&Vec<u8>>) {
        match bytes {
            Some(bytes) => write_private_fixture(path, bytes).unwrap(),
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn persist_failures(metrics: &BgpMetrics) -> f64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_fib_owned_state_persist_failures_total")
            .and_then(|family| family.get_metric().first().cloned())
            .map_or(0.0, |metric| metric.get_counter().get_value())
    }

    #[tokio::test(start_paused = true)]
    async fn restart_after_cleanup_preserves_unattempted_bgp_rows() {
        for previous in [None, Some(ip("192.0.2.99"))] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = config();
            config.owned_state_path = Some(dir.path().join("fib-owned.json"));
            let first = fib_route(v4(24), ip("192.0.2.1"));
            let skipped = fib_route(v4(25), ip("192.0.2.2"));
            let mut owned = FibOwnedState::default();
            let mut fib = FakeFib::default();
            if let Some(hop) = previous {
                let old = fib_route(v4(25), hop);
                fib.kernel.routes.insert(
                    old.key,
                    FibKernelRoute {
                        target: old.target.clone(),
                        protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                    },
                );
                owned.routes.insert(old.key, old);
            }
            fib.hang_next_apply = true;
            let test_metrics = metrics();
            let (status, _) = watch::channel(Arc::default());
            reconcile_once(
                &config,
                &rib_with_routes(vec![
                    route(first.key.prefix, ip("192.0.2.1")),
                    route(skipped.key.prefix, ip("192.0.2.2")),
                ]),
                &mut fib,
                &test_metrics,
                &status,
                &mut owned,
                &CancellationToken::new(),
            )
            .await;
            assert!(matches!(fib.applied.as_slice(), [FibOp::Add(row)] if row.key == first.key));
            assert_eq!(persist_failures(&test_metrics).to_bits(), 0.0_f64.to_bits());

            let mut restarted = load_owned_state(&config);
            // Another BGP writer now owns exactly the forwarding value the
            // second operation would have installed. Protocol alone cannot distinguish it.
            fib.kernel.routes.insert(
                skipped.key,
                FibKernelRoute {
                    target: skipped.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            );
            fib.applied.clear();
            reconcile_once(
                &config,
                &rib_with_routes(Vec::new()),
                &mut fib,
                &test_metrics,
                &status,
                &mut restarted,
                &CancellationToken::new(),
            )
            .await;
            assert!(
                fib.kernel.routes.contains_key(&skipped.key),
                "restart withdrew the unattempted target (previous hop {previous:?})"
            );
            assert!(!fib.kernel.routes.contains_key(&first.key));
            assert!(restarted.routes.is_empty());
        }
    }

    #[tokio::test]
    async fn crash_between_kernel_add_and_persist_leaves_route_removable() {
        // The write-ahead record must reach disk before the kernel Add, so a
        // restart from the file as it stood at that moment still owns the row
        // and removes it once BGP withdraws it (not `foreign_route_exists`).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let (hook, captured) = capture_file_at_apply(path.clone());
        let mut fib = FakeFib {
            on_apply: Some(hook),
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let rib_tx = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let statuses =
            reconcile_config_for_test(config.clone(), rib_tx, &mut fib, &mut owned).await;
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        let captured = captured.lock().unwrap().clone();
        assert_eq!(captured.len(), 1, "one kernel Add");

        restore_crash_file(&path, captured[0].as_ref());
        let mut restarted = load_owned_state(&config);
        assert_eq!(restarted.routes, owned.routes);
        let mut fib = FakeFib {
            kernel: fib.kernel.clone(),
            ..FakeFib::default()
        };
        let statuses = reconcile_config_for_test(
            config.clone(),
            rib_with_routes(Vec::new()),
            &mut fib,
            &mut restarted,
        )
        .await;
        assert!(statuses.is_empty(), "{statuses:?}");
        assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(_)]));
        assert!(fib.kernel.routes.is_empty());
        assert!(load_owned_state(&config).routes.is_empty());
    }

    #[tokio::test]
    async fn protocol_only_replace_recovers_before_or_after_the_kernel_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib = || rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        reconcile_config_for_test(config.clone(), rib(), &mut fib, &mut owned).await;
        let key = *owned.routes.first_key_value().unwrap().0;
        for next in [201, 202, DEFAULT_FIB_PROTOCOL] {
            let old = config.tables[0].protocol;
            let before = fib.kernel.clone();
            config.tables[0].protocol = next;
            // An offline edit, just like a live one, must retain the receipt.
            owned = load_owned_state(&config);
            assert_eq!(owned.routes[&key].protocol, old);
            let (hook, captured) = capture_file_at_apply(path.clone());
            fib.on_apply = Some(hook);
            fib.applied.clear();
            let rows = reconcile_config_for_test(config.clone(), rib(), &mut fib, &mut owned).await;
            assert!(matches!(fib.applied.as_slice(), [FibOp::Replace { .. }]));
            assert_eq!(rows[0].protocol, next);
            assert_eq!(fib.kernel.routes[&key].protocol, next);
            let settled = std::fs::read_to_string(&path).unwrap();
            assert_eq!(
                settled.contains("\"protocol\":"),
                next != DEFAULT_FIB_PROTOCOL
            );
            let staged = captured.lock().unwrap()[0].clone().unwrap();
            for kernel in [before, fib.kernel.clone()] {
                for startup in [old, next] {
                    let mut boot = config.clone();
                    boot.tables[0].protocol = startup;
                    restore_crash_file(&path, Some(&staged));
                    let mut recovered = load_owned_state(&boot);
                    assert_eq!(recovered.routes[&key].protocol, old);
                    assert_eq!(recovered.in_flight[&key].protocol, next);
                    let mut restarted = FakeFib {
                        kernel: kernel.clone(),
                        ..FakeFib::default()
                    };
                    let rows = reconcile_config_for_test(
                        boot.clone(),
                        rib(),
                        &mut restarted,
                        &mut recovered,
                    )
                    .await;
                    assert_eq!(rows[0].state, FibRuntimeState::Installed);
                    assert_eq!(rows[0].protocol, startup);
                    assert_eq!(restarted.kernel.routes[&key].protocol, startup);
                    assert_eq!(
                        restarted.applied.len(),
                        usize::from(kernel.routes[&key].protocol != startup)
                    );
                    assert!(load_owned_state(&boot).in_flight.is_empty());
                }
            }
            write_private_fixture(&path, settled).unwrap();
        }
    }

    #[tokio::test]
    async fn protocol_alone_never_claims_a_foreign_route_or_an_alias() {
        let mut config = config();
        config.tables[0].protocol = 201;
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib = || rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        reconcile_config_for_test(config.clone(), rib(), &mut fib, &mut owned).await;
        let key = *owned.routes.first_key_value().unwrap().0;
        fib.applied.clear();
        let mut event = drift_event(
            KernelRouteEventKind::Del,
            1000,
            200,
            Some(key.prefix),
            false,
        );
        event.protocol = 201;
        assert!(kernel_route_drift_wakes(&event, &[], &owned));
        event.kind = KernelRouteEventKind::New;
        assert!(!kernel_route_drift_wakes(&event, &config.tables, &owned));
        event.protocol = DEFAULT_FIB_PROTOCOL;
        assert!(kernel_route_drift_wakes(&event, &config.tables, &owned));
        let mut empty = FibOwnedState::default();
        let rows = reconcile_config_for_test(config.clone(), rib(), &mut fib, &mut empty).await;
        assert_eq!(rows[0].reason.as_str(), "foreign_route_exists");
        assert_eq!(rows[0].protocol, 201);
        assert!(empty.routes.is_empty());
        let mut alias = fib.kernel.routes[&key].clone();
        alias.protocol = 202;
        fib.kernel.aliases.insert(key, vec![alias.clone()]);
        config.tables[0].protocol = 202;
        let rows = reconcile_config_for_test(config.clone(), rib(), &mut fib, &mut owned).await;
        assert!(
            rows.iter()
                .any(|row| row.reason.as_str() == "foreign_route_exists")
        );
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        // The same target with the wrong protocol cannot authorize a delete.
        fib.kernel.aliases.clear();
        fib.kernel.routes.insert(key, alias.clone());
        reconcile_config_for_test(config, rib_with_routes(Vec::new()), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes[&key], alias);
        assert!(owned.routes.is_empty());
    }

    #[test]
    fn reserved_protocol_cannot_authorize_a_kernel_write() {
        for protocol in [0, 1, 2, 3, 4, 197] {
            let mut row = persisted_v5_route();
            row.protocol = Some(protocol);
            assert_shape_quarantined(PROTOCOL_STATE_VERSION, row, "invalid_protocol");
        }
    }

    #[tokio::test]
    async fn crash_during_replace_adopts_whichever_target_the_kernel_holds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let old_hop = ip("192.0.2.1");
        let new_hop = ip("192.0.2.9");
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        reconcile_config_for_test(
            config.clone(),
            rib_with_routes(vec![route(v4(24), old_hop)]),
            &mut fib,
            &mut owned,
        )
        .await;
        let before_kernel = fib.kernel.clone();
        let (hook, captured) = capture_file_at_apply(path.clone());
        fib.on_apply = Some(hook);
        reconcile_config_for_test(
            config.clone(),
            rib_with_routes(vec![route(v4(24), new_hop)]),
            &mut fib,
            &mut owned,
        )
        .await;
        assert!(matches!(fib.applied.last(), Some(FibOp::Replace { .. })));
        let captured = captured.lock().unwrap().clone();
        assert_eq!(captured.len(), 1, "one kernel Replace");

        // Crash after the kernel took the new target, and crash before it did.
        for (kernel, applied) in [(fib.kernel.clone(), 0), (before_kernel, 1)] {
            restore_crash_file(&path, captured[0].as_ref());
            let mut restarted = load_owned_state(&config);
            let mut fib = FakeFib {
                kernel,
                ..FakeFib::default()
            };
            let statuses = reconcile_config_for_test(
                config.clone(),
                rib_with_routes(vec![route(v4(24), new_hop)]),
                &mut fib,
                &mut restarted,
            )
            .await;
            assert_eq!(statuses.len(), 1);
            assert_eq!(
                statuses[0].state,
                FibRuntimeState::Installed,
                "{statuses:?}"
            );
            assert_eq!(fib.applied.len(), applied, "{:?}", fib.applied);
            assert_eq!(restarted.routes, owned.routes);
            assert!(restarted.in_flight.is_empty());
            assert!(load_owned_state(&config).in_flight.is_empty());
        }
    }

    #[tokio::test]
    async fn owned_state_persist_failure_holds_installs_until_the_write_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        // A directory at the target path makes every publication fail.
        std::fs::create_dir(&path).unwrap();
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let mut owned = owned_with(v4(25));
        let stale = owned.routes.values().next().unwrap().clone();
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            stale.key,
            FibKernelRoute {
                target: stale.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let desired = vec![route(v4(24), ip("192.0.2.1"))];

        reconcile_once(
            &config,
            &rib_with_routes(desired.clone()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let statuses = status_rx.borrow().as_ref().clone();
        let held = statuses
            .iter()
            .find(|status| status.prefix == v4(24))
            .unwrap();
        assert_eq!(held.state, FibRuntimeState::Failed);
        assert!(
            held.reason.starts_with("owned_state_persist_failed:"),
            "{}",
            held.reason
        );
        // The unrecorded install is held; the withdrawal still runs.
        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route.key == stale.key),
            "{:?}",
            fib.applied
        );
        assert!(persist_failures(&metrics) >= 1.0);
        assert!(!dir.path().join("fib-owned.json.tmp").exists());

        std::fs::remove_dir(&path).unwrap();
        reconcile_once(
            &config,
            &rib_with_routes(desired),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(load_owned_state(&config), owned);
        assert_eq!(owned.routes.len(), 1);
    }

    #[test]
    fn failed_owned_state_write_keeps_the_previous_file_and_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let first = owned_with(v4(24));
        write_owned_state(&path, &config.tables, &first).unwrap();

        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(true));
        let result = write_owned_state(&path, &config.tables, &owned_with(v4(25)));
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(false));

        assert!(result.is_err());
        assert_eq!(load_owned_state(&config), first);
        assert!(!dir.path().join("fib-owned.json.tmp").exists());
    }

    #[tokio::test]
    async fn owned_replace_is_not_applied_when_owned_state_cannot_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        std::fs::create_dir(&path).unwrap();
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let mut config = config_with(tables.clone());
        config.owned_state_path = Some(path);
        let (rib_tx, _count, _candidates) = rib_with_events(Vec::new());
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            config,
            rib_tx.clone(),
            rib_tx,
            FakeFib::default(),
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );

        let mut capped = tables[0].clone();
        capped.max_routes = Some(10);
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![capped],
                reply,
            })
            .await
            .unwrap();
        // The candidate signatures are written before any kernel change, so a
        // failed write is a clean rejection.
        assert!(matches!(
            outcome.await.unwrap(),
            OwnedFibReplaceOutcome::RejectedNoEffect(reason)
                if reason.contains("could not persist owned-state")
        ));
        let (reply, current) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::GetTables { reply })
            .await
            .unwrap();
        assert_eq!(current.await.unwrap(), tables);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn candidate_table_install_stays_recoverable_when_later_writes_fail() {
        // A table change adds a table and installs into it; every owned-state
        // write after that install fails. Whatever the reply, each kernel row
        // must be adoptable by a restart under the table set the actor settled
        // on. Reverting to the previous set after the install would leave the
        // candidate-table row outside every recorded signature.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let previous = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let mut candidate = previous.clone();
        candidate.push(table("edge2", 1001, 200, &["ipv4_unicast"]));
        let mut config = config_with(previous.clone());
        config.owned_state_path = Some(path);
        let installed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = installed.clone();
        let fib = FakeFib {
            on_apply: Some(Box::new(move |op: &FibOp| {
                if let FibOp::Add(route) = op {
                    sink.lock().unwrap().push(route.key);
                    if route.key.table_id == 1001 {
                        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(true));
                    }
                }
            })),
            ..FakeFib::default()
        };
        let (rib_tx, _count, _candidates) =
            rib_with_events(vec![route(v4(24), ip("198.51.100.1"))]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            config.clone(),
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: candidate,
                reply,
            })
            .await
            .unwrap();
        let outcome = outcome.await.unwrap();
        let (reply, current) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::GetTables { reply })
            .await
            .unwrap();
        config.tables = current.await.unwrap();
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(false));

        let installed = installed.lock().unwrap().clone();
        assert!(
            installed.iter().any(|key| key.table_id == 1001),
            "{installed:?}"
        );
        let recovered = load_owned_state(&config);
        for key in &installed {
            assert!(
                recovered.routes.contains_key(key),
                "{key:?} not recoverable after {outcome:?}"
            );
        }
        handle.shutdown().await;
    }

    #[test]
    fn malformed_in_flight_entry_quarantines_the_owned_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        let owned = owned_with(v4(24));
        write_owned_state(&path, &config.tables, &owned).unwrap();
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut alternate = document["routes"][0].clone();
        // v5 requires one weight per next hop; an empty list is a torn shape.
        alternate["weights"] = serde_json::json!([]);
        document["in_flight"] = serde_json::json!([alternate]);
        std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

        let loaded = load_owned_state(&config);

        assert_eq!(loaded, FibOwnedState::default());
        assert!(stale_owned_state_path(&path).exists());
    }

    /// Spawn the actor on `tables` with one RIB route, wait for its first
    /// install, apply `candidate` through `OwnedReplaceTables`, and return
    /// the reply plus every kernel Add the actor sent. The actor keeps
    /// running, as it would between the reply and the caller publishing
    /// the candidate config.
    async fn apply_table_change(
        config: FibRuntimeConfig,
        candidate: Vec<FibTableConfig>,
    ) -> (
        FibRuntimeHandle,
        OwnedFibReplaceOutcome,
        Arc<std::sync::Mutex<Vec<FibRoute>>>,
    ) {
        let installed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = installed.clone();
        let fib = FakeFib {
            on_apply: Some(Box::new(move |op: &FibOp| {
                if let FibOp::Add(route) = op {
                    sink.lock().unwrap().push(route.clone());
                }
            })),
            ..FakeFib::default()
        };
        let (rib_tx, _count, _candidates) =
            rib_with_events(vec![route(v4(24), ip("198.51.100.1"))]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            config,
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: candidate,
                reply,
            })
            .await
            .unwrap();
        let outcome = outcome.await.unwrap();
        (handle, outcome, installed)
    }

    #[tokio::test]
    async fn crash_before_config_publish_keeps_edited_table_rows_owned() {
        // The caller publishes the candidate config only after `Applied`; a
        // crash before that boots the previous `[[fib_tables]]`, which must
        // still match the owned-state file for the edited table.
        let dir = tempfile::tempdir().unwrap();
        let previous = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let mut edited = previous[0].clone();
        edited.max_routes = Some(10);
        let mut config = config_with(previous);
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));

        let (handle, outcome, installed) = apply_table_change(config.clone(), vec![edited]).await;

        assert_eq!(outcome, OwnedFibReplaceOutcome::Applied);
        let installed = installed.lock().unwrap().clone();
        assert_eq!(installed.len(), 1);
        let restarted = load_owned_state(&config);
        assert_eq!(restarted.routes.get(&installed[0].key), Some(&installed[0]));
        handle.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn narrowing_table_families_preserves_drifted_foreign_route_in_removed_family() {
        let previous = table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
        let narrowed = table("edge", 1000, 200, &["ipv4_unicast"]);
        let owned_v6 = fib_route(v6(32), ip("2001:db8::1"));
        let drifted_v6 = fib_route(v6(32), ip("2001:db8::99"));
        let owned = FibOwnedState {
            routes: BTreeMap::from([(owned_v6.key, owned_v6.clone())]),
            transition_tables: vec![previous],
            ..Default::default()
        };
        let config = config_with(vec![narrowed]);

        let dump_tables = tables_to_dump(&config, &owned);
        let msg = build_route_message(&drifted_v6).unwrap();
        let mut snapshot = FibKernelSnapshot::default();
        ingest_route_message(&msg, &dump_tables, &mut snapshot);

        assert!(
            snapshot.routes.contains_key(&owned_v6.key),
            "kernel dump must observe owned IPv6 route after narrowing families"
        );
        let plan = compute_fib_diff(&FibIntent::default(), &owned, &snapshot);
        assert!(
            matches!(plan.ops.as_slice(), [FibOp::Forget(key)] if *key == owned_v6.key),
            "drifted foreign IPv6 route must be forgotten, not deleted: {:?}",
            plan.ops
        );
    }

    #[tokio::test]
    async fn narrowing_table_families_rejects_failed_withdraw_and_drains_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let dual = table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
        let v4_only = table("edge", 1000, 200, &["ipv4_unicast"]);
        let mut cfg = config_with(vec![dual.clone()]);
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));

        let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let removed_keys = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = removed_keys.clone();
        let fib = FakeFib {
            fail_apply_signal: Some(fail_flag.clone()),
            on_apply: Some(Box::new(move |op: &FibOp| {
                if let FibOp::Remove(route) = op {
                    sink.lock().unwrap().push(route.key);
                }
            })),
            ..FakeFib::default()
        };

        let (rib_tx, _count, _candidates) = rib_with_events(vec![
            route(v4(24), ip("198.51.100.1")),
            route(v6(32), ip("2001:db8::1")),
        ]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg,
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx
                .borrow()
                .iter()
                .filter(|status| status.state == FibRuntimeState::Installed)
                .count()
                < 2
            {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        fail_flag.store(true, Ordering::SeqCst);
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![v4_only],
                reply,
            })
            .await
            .unwrap();
        let outcome = outcome.await.unwrap();
        assert!(
            matches!(outcome, OwnedFibReplaceOutcome::CompensationAmbiguous(_)),
            "failed out-of-family withdraw must not return Applied: {outcome:?}"
        );

        let (tables_reply, active_tables) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::GetTables {
                reply: tables_reply,
            })
            .await
            .unwrap();
        assert_eq!(active_tables.await.unwrap(), vec![dual]);

        removed_keys.lock().unwrap().clear();
        fail_flag.store(false, Ordering::SeqCst);
        handle.shutdown().await;
        let drained = removed_keys.lock().unwrap().clone();
        assert!(
            drained.contains(&key(v6(32))),
            "shutdown drain must remove the still-owned IPv6 route: {drained:?}"
        );
    }

    #[tokio::test]
    async fn shutdown_drain_removes_out_of_family_owned_route_without_transition_table() {
        let owned_v6 = fib_route(v6(32), ip("2001:db8::1"));
        let config = config_with(vec![table("edge", 1000, 200, &["ipv4_unicast"])]);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(owned_v6.key, owned_v6.clone())]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            owned_v6.key,
            FibKernelRoute {
                target: owned_v6.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let (status_tx, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let remaining = DrainProgress::new(&owned);

        #[cfg(target_os = "linux")]
        {
            let dump_tables = tables_to_dump(&config, &owned);
            let msg = build_route_message(&owned_v6).unwrap();
            let mut snapshot = FibKernelSnapshot::default();
            ingest_route_message(&msg, &dump_tables, &mut snapshot);
            assert!(
                snapshot.routes.contains_key(&owned_v6.key),
                "Linux dump ingestion must cover out-of-family owned routes even without transition_tables"
            );
        }

        drain_owned_with_events(
            &config,
            &mut fib,
            &metrics(),
            &status_tx,
            &event_tx,
            &mut owned,
            &remaining,
        )
        .await;

        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route.key == owned_v6.key),
            "shutdown drain must observe and withdraw owned out-of-family route: {:?}",
            fib.applied
        );
        assert!(!fib.kernel.routes.contains_key(&owned_v6.key));
        assert_eq!(owned.routes.len(), 0);
    }

    fn rib_with_peer_group_churn(
        routes: Vec<Route>,
        peer: PeerId,
        group: &str,
        churn_enabled: Arc<std::sync::atomic::AtomicBool>,
    ) -> mpsc::Sender<RibUpdate> {
        rib_with_changing_peer_groups(routes, [(peer, group.to_string())].into(), churn_enabled)
    }

    fn rib_with_changing_peer_groups(
        routes: Vec<Route>,
        groups: BTreeMap<PeerId, String>,
        churn_enabled: Arc<std::sync::atomic::AtomicBool>,
    ) -> mpsc::Sender<RibUpdate> {
        let (candidates_tx, _) = broadcast::channel(64);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let v1 = rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 1,
            };
            let v2 = rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 2,
            };
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryPeerGroupsVersioned { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::VersionedPeerGroups {
                            groups: groups.clone().into_iter().collect(),
                            observed_version: v1,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(&routes, max_paths),
                            next_cursor: None,
                            observed_version: v1,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let all = routes_to_candidates(&routes, max_paths);
                        let candidates = prefixes
                            .iter()
                            .map(|prefix| all.iter().find(|c| c.best.prefix == *prefix).cloned())
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
                            observed_version: v1,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let peer_groups = if churn_enabled.load(Ordering::SeqCst) {
                            v2
                        } else {
                            v1
                        };
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: v1,
                            peer_groups,
                        }));
                    }
                    RibUpdate::SubscribeFibCandidateChanges { reply } => {
                        let _ = reply.send(candidates_tx.subscribe());
                    }
                    _ => {}
                }
            }
        });
        rib_tx
    }

    #[tokio::test]
    async fn narrowing_peer_group_table_families_under_peer_group_churn_withdraws_removed_family() {
        let dir = tempfile::tempdir().unwrap();
        let mut dual = table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
        dual.allowed_peer_groups = vec!["transit".to_string()];
        let mut v4_only = table("edge", 1000, 200, &["ipv4_unicast"]);
        v4_only.allowed_peer_groups = vec!["transit".to_string()];
        let mut cfg = config_with(vec![dual]);
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));

        let kept_v4 = route(v4(24), ip("198.51.100.1"));
        let dropped_v6 = route(v6(32), ip("2001:db8::1"));
        let peer = kept_v4.peer;
        let churn_enabled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rib_tx = rib_with_peer_group_churn(
            vec![kept_v4, dropped_v6],
            peer,
            "transit",
            churn_enabled.clone(),
        );

        let removed_keys = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = removed_keys.clone();
        let fib = FakeFib {
            on_apply: Some(Box::new(move |op: &FibOp| {
                if let FibOp::Remove(route) = op {
                    sink.lock().unwrap().push(route.key);
                }
            })),
            ..FakeFib::default()
        };
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg,
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx
                .borrow()
                .iter()
                .filter(|status| status.state == FibRuntimeState::Installed)
                .count()
                < 2
            {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // Trigger peer-group churn while narrowing families from dual-stack to
        // IPv4-only. Peer-group churn must not restore out-of-family IPv6 rows.
        churn_enabled.store(true, Ordering::SeqCst);
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![v4_only],
                reply,
            })
            .await
            .unwrap();
        let outcome = outcome.await.unwrap();
        assert_eq!(
            outcome,
            OwnedFibReplaceOutcome::Applied,
            "peer-group churn must not block out-of-family withdrawal: {outcome:?}"
        );
        assert!(
            removed_keys.lock().unwrap().contains(&key(v6(32))),
            "IPv6 route must be withdrawn despite concurrent peer-group churn"
        );
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn crash_before_config_publish_withdraws_rows_in_candidate_only_tables() {
        // A table change adds a table and installs into it; the daemon then
        // crashes before the candidate config is published and boots the
        // previous set. The new table's row must be withdrawn, not left in
        // a table the booted daemon never looks at.
        let dir = tempfile::tempdir().unwrap();
        let previous = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let mut candidate = previous.clone();
        candidate.push(table("edge2", 1001, 200, &["ipv4_unicast"]));
        let mut config = config_with(previous);
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));

        let (handle, outcome, installed) = apply_table_change(config.clone(), candidate).await;

        assert_eq!(outcome, OwnedFibReplaceOutcome::Applied);
        let installed = installed.lock().unwrap().clone();
        let added = installed
            .iter()
            .find(|route| route.key.table_id == 1001)
            .unwrap()
            .clone();
        let mut restarted = load_owned_state(&config);
        assert!(restarted.routes.contains_key(&added.key));
        let mut fib = FakeFib::default();
        for route in &installed {
            fib.kernel.routes.insert(
                route.key,
                FibKernelRoute {
                    target: route.target.clone(),
                    protocol: route.protocol,
                },
            );
        }
        let statuses = reconcile_config_for_test(
            config.clone(),
            rib_with_routes(vec![route(v4(24), ip("198.51.100.1"))]),
            &mut fib,
            &mut restarted,
        )
        .await;

        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route.key == added.key),
            "{:?}",
            fib.applied
        );
        assert!(!fib.kernel.routes.contains_key(&added.key));
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert!(!load_owned_state(&config).routes.contains_key(&added.key));
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn two_generations_sharing_table_a_drops_a_on_offline_removal_and_skips_empty_dump() {
        // ADR-0079: offline removal of table A must drop A's ownership rather
        // than actively withdrawing it, even if an earlier runtime edit left a
        // two-generation receipt where both generations shared A.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let shared = table("a", 1000, 200, &["ipv4_unicast"]);
        let retired = table("b", 1001, 200, &["ipv4_unicast"]);
        let kept = table("c", 1002, 200, &["ipv4_unicast"]);

        let shared_route = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let kept_route = fib_route_in("c", 1002, 200, v4(24), ip("198.51.100.2"));
        let persisted_owned = FibOwnedState {
            routes: BTreeMap::from([
                (shared_route.key, shared_route.clone()),
                (kept_route.key, kept_route.clone()),
            ]),
            transition_tables: vec![shared.clone(), retired],
            ..Default::default()
        };
        write_owned_state(&path, &[shared, kept.clone()], &persisted_owned).unwrap();

        // Offline removal of A: boot with only [C].
        let mut kept_cfg = config_with(vec![kept]);
        kept_cfg.owned_state_path = Some(path.clone());
        let mut loaded = load_owned_state(&kept_cfg);

        assert!(
            !loaded.routes.contains_key(&shared_route.key),
            "offline-removed table A shared across both generations must drop ownership: {:?}",
            loaded.routes
        );
        assert!(
            loaded.routes.contains_key(&kept_route.key),
            "unchanged table C keeps ownership"
        );
        assert_eq!(
            loaded.transition_tables.len(),
            0,
            "neither shared A nor empty retired B should remain in transition_tables: {:?}",
            loaded.transition_tables
        );
        assert_eq!(
            tables_to_dump(&kept_cfg, &loaded)
                .iter()
                .map(|t| t.table_id)
                .collect::<Vec<_>>(),
            vec![1002],
            "empty retired tables must not be dumped"
        );
        assert!(stale_owned_state_path(&path).exists());

        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            shared_route.key,
            FibKernelRoute {
                target: shared_route.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        reconcile_config_for_test(kept_cfg, rib_with_routes(vec![]), &mut fib, &mut loaded).await;
        assert!(
            !fib.applied
                .iter()
                .any(|op| matches!(op, FibOp::Remove(route) if route.key == shared_route.key)),
            "offline-removed table A must not be actively withdrawn: {:?}",
            fib.applied
        );
        assert!(fib.kernel.routes.contains_key(&shared_route.key));
    }

    #[test]
    fn a_written_default_of_maximum_paths_does_not_hide_the_other_set_of_tables() {
        // A stop during a change left both sets. The start must keep the one it
        // did not use, so that a restart with that file still knows the rows.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let withdrawn = table("a", 1000, 200, &["ipv4_unicast"]);
        let used = table("b", 1001, 200, &["ipv4_unicast"]);
        let mut other = used.clone();
        other.maximum_paths = Some(2);
        let rows = [
            fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1")),
            fib_route_in("b", 1001, 200, v4(24), ip("198.51.100.1")),
        ];
        let owned = FibOwnedState {
            routes: rows.into_iter().map(|row| (row.key, row)).collect(),
            transition_tables: vec![withdrawn, other.clone()],
            ..Default::default()
        };
        write_owned_state(&path, std::slice::from_ref(&used), &owned).unwrap();

        let mut written = used;
        written.maximum_paths = Some(1);
        let mut config = config_with(vec![written]);
        config.owned_state_path = Some(path);
        let loaded = load_owned_state(&config);
        assert_eq!(loaded.routes.len(), 2);
        assert!(
            loaded.transition_tables.contains(&other),
            "{:?}",
            loaded.transition_tables
        );
    }

    #[tokio::test]
    async fn subsequent_table_edit_rollback_preserves_unfinished_withdrawal_signature_across_crash()
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let pending = table("a", 1000, 200, &["ipv4_unicast"]);
        let active = table("b", 1001, 200, &["ipv4_unicast"]);
        let mut edited = active.clone();
        edited.max_routes = Some(50);

        let pending_route = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let active_route = fib_route_in("b", 1001, 200, v4(24), ip("198.51.100.1"));
        let initial_owned = FibOwnedState {
            routes: BTreeMap::from([
                (pending_route.key, pending_route.clone()),
                (active_route.key, active_route.clone()),
            ]),
            transition_tables: vec![pending],
            ..Default::default()
        };
        write_owned_state(&path, std::slice::from_ref(&active), &initial_owned).unwrap();

        let mut cfg = config_with(vec![active.clone()]);
        cfg.owned_state_path = Some(path.clone());

        // Fail A's withdrawal while keeping B's kernel row intact.
        let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut fib = FakeFib {
            fail_apply_signal: Some(fail_flag),
            ..FakeFib::default()
        };
        for existing in [&pending_route, &active_route] {
            fib.kernel.routes.insert(
                existing.key,
                FibKernelRoute {
                    target: existing.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            );
        }
        let (rib_tx, _count, _candidates) =
            rib_with_events(vec![route(v4(24), ip("198.51.100.1"))]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg,
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // A second edit changes B while A's withdrawal is still unfinished.
        // The orphan guard rejects and rolls back the edit because A still has
        // an unwithdrawn owned route outside [B'].
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![edited.clone()],
                reply,
            })
            .await
            .unwrap();
        assert!(matches!(
            outcome.await.unwrap(),
            OwnedFibReplaceOutcome::CompensationAmbiguous(_)
        ));

        // Simulate crash before A finishes withdrawing; booting either the
        // reverted [B] or the candidate [B'] must keep A recoverable.
        for booted in [active, edited] {
            let mut restart_cfg = config_with(vec![booted]);
            restart_cfg.owned_state_path = Some(path.clone());
            let recovered = load_owned_state(&restart_cfg);
            assert!(
                recovered.routes.contains_key(&pending_route.key),
                "unfinished withdrawal for table A must remain recoverable after rollback: {recovered:?}"
            );
            assert!(
                recovered
                    .transition_tables
                    .iter()
                    .any(|t| t.table_id == 1000 && t.metric == 200),
                "table A signature must be retained in transition_tables: {:?}",
                recovered.transition_tables
            );
        }
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn metric_zero_transition_table_is_dropped_not_withdrawn_while_normal_table_withdraws() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let legacy_zero = table("legacy_zero", 1000, 0, &["ipv4_unicast"]);
        let retired_normal = table("retired_normal", 1001, 200, &["ipv4_unicast"]);
        let kept = table("kept", 1002, 200, &["ipv4_unicast"]);

        let zero_route = fib_route_in("legacy_zero", 1000, 0, v4(24), ip("198.51.100.1"));
        let normal_route = fib_route_in("retired_normal", 1001, 200, v4(24), ip("198.51.100.2"));
        let persisted_owned = FibOwnedState {
            routes: BTreeMap::from([
                (zero_route.key, zero_route.clone()),
                (normal_route.key, normal_route.clone()),
            ]),
            transition_tables: vec![legacy_zero, retired_normal],
            ..Default::default()
        };
        write_owned_state(&path, std::slice::from_ref(&kept), &persisted_owned).unwrap();

        let mut cfg = config_with(vec![kept]);
        cfg.owned_state_path = Some(path.clone());
        let mut loaded = load_owned_state(&cfg);

        assert!(
            !loaded.routes.contains_key(&zero_route.key),
            "metric-0 transition table must be dropped rather than scheduled for withdrawal"
        );
        assert!(
            !loaded
                .transition_tables
                .iter()
                .any(|t| t.table_id == 1000 && t.metric == 0),
            "metric-0 signature must never enter withdraw_tables"
        );
        assert!(
            loaded.routes.contains_key(&normal_route.key),
            "normal retired transition table must still be recovered for withdrawal"
        );
        assert!(stale_owned_state_path(&path).exists());

        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            normal_route.key,
            FibKernelRoute {
                target: normal_route.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        reconcile_config_for_test(cfg, rib_with_routes(vec![]), &mut fib, &mut loaded).await;

        assert!(
            !fib.applied
                .iter()
                .any(|op| matches!(op, FibOp::Remove(route) if route.key.metric == 0)),
            "no Remove may be planned for metric-0 rows: {:?}",
            fib.applied
        );
        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route.key == normal_route.key),
            "normal retired table must still be withdrawn: {:?}",
            fib.applied
        );
    }

    #[tokio::test]
    async fn recovery_flag_both_families_defer_one_read_until_worker_start() {
        use rustbgpd_transport::LocalForwardingState;
        for blackhole in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fib-owned.json");
            let a = table("a", 1000, 200, &["ipv4_unicast"]);
            let b = table("b", 1001, 200, &["ipv6_unicast"]);
            let c = table("c", 1002, 200, &["ipv6_unicast"]);
            let row = fib_route_in("b", 1001, 200, v6(64), ip("2001:db8::2"));
            let mut config: crate::config::Config = toml::from_str("[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"").unwrap();
            config.fib_tables = vec![a];
            if blackhole {
                config.global.honor_blackhole = true;
                config.global.install_blackhole_discard = true;
            } else {
                config.fib_tables.push(c);
            }
            let mut current = config.fib_tables.clone();
            current.push(b);
            let owned = FibOwnedState {
                routes: BTreeMap::from([(row.key, row)]),
                transition_tables: config.fib_tables.clone(),
                ..Default::default()
            };
            write_owned_state(&path, &current, &owned).unwrap();
            let state = Arc::new(crate::forwarding_state::ForwardingState::new(&config));
            let mut cfg = config_with(config.fib_tables);
            cfg.owned_state_path = Some(path);
            OWNED_READS.set(0);
            let startup = prepare(cfg, Some(state.clone()), None);
            assert_eq!(state.kernel_families().len(), 2);
            assert_eq!(OWNED_READS.get(), 0, "peers must not wait for receipt IO");
            let (tx, _rx) = mpsc::channel(4);
            let handle = spawn_with_connector(
                startup,
                tx.clone(),
                tx,
                metrics(),
                watch::channel(Arc::default()).0,
                broadcast::channel(16).0,
                CancellationToken::new(),
                |_| Ok::<_, std::io::Error>(FakeFib::default()),
            )
            .unwrap();
            assert_eq!(OWNED_READS.get(), 0);
            handle.shutdown().await;
            assert_eq!(OWNED_READS.get(), 1);
            state.publish_fib(&[]);
            let families = state.kernel_families();
            assert!(families.contains(&(Afi::Ipv6, Safi::Unicast)));
            assert_eq!(families.contains(&(Afi::Ipv4, Safi::Unicast)), blackhole);
        }
    }
    #[tokio::test]
    async fn recovery_flag_failed_connector() {
        use rustbgpd_transport::LocalForwardingState;
        let state = startup_roles(v6(64), true, StartupCase::FailedConnector);
        assert!(
            state
                .kernel_families()
                .contains(&(Afi::Ipv6, Safi::Unicast))
        );
    }
    #[derive(Clone, Copy)]
    enum StartupCase {
        Transition,
        FailedConnector,
        Ordinary,
        Unreadable,
    }

    fn startup_roles(
        prefix: Prefix,
        in_flight: bool,
        case: StartupCase,
    ) -> Arc<crate::forwarding_state::ForwardingState> {
        use rustbgpd_transport::LocalForwardingState;
        let fail_connect = matches!(case, StartupCase::FailedConnector);
        let transition = matches!(case, StartupCase::Transition | StartupCase::FailedConnector);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let (kept, removed, hop) = match prefix {
            Prefix::V4(_) => ("ipv6_unicast", "ipv4_unicast", ip("198.51.100.2")),
            Prefix::V6(_) => ("ipv4_unicast", "ipv6_unicast", ip("2001:db8::2")),
        };
        let a = table("a", 1000, 200, &[kept]);
        let b = table("b", 1001, 200, &[removed]);
        let route = fib_route_in("b", 1001, 200, prefix, hop);
        let mut owned = FibOwnedState::default();
        if transition {
            owned.transition_tables.push(a.clone());
        }
        if in_flight {
            owned.in_flight.insert(route.key, route);
        } else {
            owned.routes.insert(route.key, route);
        }
        if matches!(case, StartupCase::Unreadable) {
            std::fs::create_dir(&path).unwrap();
        } else {
            write_owned_state(&path, &[a.clone(), b], &owned).unwrap();
        }
        let mut config: crate::config::Config = toml::from_str("[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"").unwrap();
        config.fib_tables = vec![a];
        let state = Arc::new(crate::forwarding_state::ForwardingState::new(&config));
        let mut cfg = config_with(config.fib_tables);
        cfg.owned_state_path = Some(path);
        let startup = prepare(cfg, Some(state.clone()), None);
        if transition && !fail_connect {
            assert_eq!(
                state.kernel_families().len(),
                2,
                "discovery can open before FIB startup"
            );
        }
        let (tx, _rx) = mpsc::channel(4);
        let handle = spawn_with_connector(
            startup,
            tx.clone(),
            tx,
            metrics(),
            watch::channel(Arc::default()).0,
            broadcast::channel(16).0,
            CancellationToken::new(),
            |_| {
                if fail_connect {
                    Err(std::io::Error::other("netlink setup"))
                } else {
                    Ok(FakeFib::default())
                }
            },
        );
        if fail_connect {
            assert!(handle.is_none());
        } else {
            handle.unwrap().task.abort();
        }
        state
    }

    fn check_recovery_flag(prefix: Prefix, family: Afi, in_flight: bool) {
        use rustbgpd_transport::LocalForwardingState;
        let state = startup_roles(prefix, in_flight, StartupCase::Transition);
        assert_eq!(
            state.kernel_families(),
            [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
        );
        state.publish_fib(&[]);
        assert_eq!(state.kernel_families(), [(family, Safi::Unicast)]);
        let both = table("both", 1002, 200, &["ipv4_unicast", "ipv6_unicast"]);
        state.record_fib_attempt(std::slice::from_ref(&both));
        state.publish_fib(&[both]);
        assert_eq!(state.kernel_families().len(), 2);
        state.publish_fib(&[]);
        assert_eq!(state.kernel_families(), [(family, Safi::Unicast)]);
    }

    #[tokio::test]
    async fn recovery_flag_owned_ipv4() {
        check_recovery_flag(v4(24), Afi::Ipv4, false);
    }
    #[tokio::test]
    async fn recovery_flag_owned_ipv6() {
        check_recovery_flag(v6(64), Afi::Ipv6, false);
    }
    #[tokio::test]
    async fn recovery_flag_in_flight() {
        check_recovery_flag(v6(64), Afi::Ipv6, true);
    }
    /// Runtime edit adds a family to a kept table, crash, offline undo.
    #[tokio::test]
    async fn recovery_flag_family_removed_from_a_kept_table() {
        use rustbgpd_transport::LocalForwardingState;
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Saved {
            Row,
            InFlight,
            // Only in the delta file, not in the full record.
            Delta,
        }
        for saved in [Saved::Row, Saved::InFlight, Saved::Delta] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fib-owned.json");
            let narrow = table("a", 1000, 200, &["ipv4_unicast"]);
            let wide = table("a", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
            let row = fib_route_in("a", 1000, 200, v6(64), ip("2001:db8::2"));
            let mut owned = FibOwnedState {
                transition_tables: vec![narrow.clone()],
                ..Default::default()
            };
            match saved {
                Saved::Row => drop(owned.routes.insert(row.key, row.clone())),
                Saved::InFlight => drop(owned.in_flight.insert(row.key, row.clone())),
                Saved::Delta => {}
            }
            let generation = "a".repeat(32);
            write_owned_state_at(
                &path,
                None,
                std::slice::from_ref(&wide),
                &owned,
                &generation,
            )
            .unwrap();
            if saved == Saved::Delta {
                let mut running = config_with(vec![wide]);
                running.owned_state_path = Some(path.clone());
                delta_receipt::Journal::default()
                    .stage(&running, &owned, &[FibOp::Add(row.clone())])
                    .unwrap();
            }
            let mut config: crate::config::Config = toml::from_str("[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"").unwrap();
            config.fib_tables = vec![narrow];
            let state = Arc::new(crate::forwarding_state::ForwardingState::new(&config));
            let mut cfg = config_with(config.fib_tables);
            cfg.owned_state_path = Some(path);
            let startup = prepare(cfg, Some(state.clone()), None);
            let removed = Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = removed.clone();
            let mut fib = FakeFib {
                on_apply: Some(Box::new(move |op: &FibOp| {
                    if let FibOp::Remove(route) = op {
                        sink.lock().unwrap().push(route.key);
                    }
                })),
                ..FakeFib::default()
            };
            fib.kernel.routes.insert(
                row.key,
                FibKernelRoute {
                    target: row.target.clone(),
                    protocol: row.protocol,
                },
            );
            let (tx, _count, _events) = rib_with_events(Vec::new());
            let (status_tx, _status_rx) = watch::channel(Arc::default());
            let handle = spawn_with_connector(
                startup,
                tx.clone(),
                tx,
                metrics(),
                status_tx,
                broadcast::channel(16).0,
                CancellationToken::new(),
                |_| Ok::<_, std::io::Error>(fib),
            )
            .unwrap();
            // Startup pass, not the shutdown drain, must do the delete.
            tokio::time::timeout(Duration::from_secs(5), async {
                while removed.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("startup removes the IPv6 row");
            assert_eq!(removed.lock().unwrap().as_slice(), &[row.key]);
            let families = state.kernel_families();
            handle.shutdown().await;
            assert!(
                families.contains(&(Afi::Ipv6, Safi::Unicast)),
                "{saved:?}: IPv6 row removed, OPEN still says F=1: {families:?}"
            );
        }
    }
    #[tokio::test]
    async fn review_clean_stop_then_offline_removal() {
        use crate::forwarding_state::ForwardingState;
        use rustbgpd_transport::LocalForwardingState;
        use std::os::unix::fs::PermissionsExt as _;
        for clean in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fib-owned.json");
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap());
            let store = crate::GrRestartMarkerStore::new(pinned.clone());
            let a = table("a", 1000, 200, &["ipv4_unicast"]);
            let b = table("b", 1001, 200, &["ipv6_unicast"]);
            let row = fib_route_in("b", 1001, 200, v6(64), ip("2001:db8::2"));
            let mut config: crate::config::Config = toml::from_str("[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'").unwrap();
            config.fib_tables = vec![a.clone(), b];
            let mut owned = FibOwnedState {
                routes: BTreeMap::from([(row.key, row.clone())]),
                ..Default::default()
            };
            if !clean {
                owned.transition_tables.push(a.clone());
            }
            write_owned_state(&path, &config.fib_tables, &owned).unwrap();
            let duration = Duration::from_mins(2);
            let until = std::time::Instant::now() + duration;
            if clean {
                store.write_selected(duration, None).unwrap();
                store.record_losses(ForwardingState::new(&config).shutdown_families(), duration);
            } else {
                config.fib_tables.pop();
            }
            let mut cfg = config_with(config.fib_tables.clone());
            cfg.owned_state_path = Some(path.clone());
            let state = ForwardingState::new(&config).with_restart_loss(store.restart_loss(until));
            let mut loaded = load_recovery(&cfg, Some(&state));
            let mut fib = FakeFib::default();
            fib.kernel.routes.insert(
                row.key,
                FibKernelRoute {
                    target: row.target.clone(),
                    protocol: row.protocol,
                },
            );
            let remaining = DrainProgress::new(&loaded);
            drain_owned_with_events(
                &cfg,
                &mut fib,
                &metrics(),
                &watch::channel(Arc::default()).0,
                &broadcast::channel(16).0,
                &mut loaded,
                &remaining,
            )
            .await;
            assert!(!fib.kernel.routes.contains_key(&row.key));
            assert!(load_owned_state(&cfg).routes.is_empty());
            config.fib_tables = vec![a];
            let next = crate::GrRestartMarkerStore::new(pinned);
            assert_eq!(next.read().unwrap().is_some(), clean);
            let after = ForwardingState::new(&config).with_restart_loss(next.restart_loss(until));
            assert_eq!(
                after.kernel_families(),
                [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
                "clean={clean}"
            );
        }
    }

    #[tokio::test]
    async fn recovery_flag_excludes_offline_edits_and_unreadable_receipts() {
        use rustbgpd_transport::LocalForwardingState;
        for case in [StartupCase::Ordinary, StartupCase::Unreadable] {
            let state = startup_roles(v6(64), false, case);
            assert_eq!(state.kernel_families(), [(Afi::Ipv4, Safi::Unicast)]);
        }
    }
    #[tokio::test]
    async fn empty_startup_after_offline_removal_of_both_nonempty_generations_skips_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let a = table("a", 1000, 200, &["ipv4_unicast"]);
        let b = table("b", 1001, 200, &["ipv4_unicast"]);
        let route_a = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let route_b = fib_route_in("b", 1001, 200, v4(24), ip("198.51.100.2"));
        // A completed [A] -> [A,B] still records A as the prior generation.
        // B is unique to the new generation, but [] matches neither one.
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route_a.key, route_a), (route_b.key, route_b)]),
            transition_tables: vec![a.clone()],
            ..Default::default()
        };
        write_owned_state(&path, &[a, b], &owned).unwrap();
        let mut cfg = config_with(vec![]);
        cfg.owned_state_path = Some(path.clone());
        let (tx, _rx) = mpsc::channel(4);
        let handle = spawn_with_connector(
            prepare(cfg, None, None),
            tx.clone(),
            tx,
            metrics(),
            watch::channel(Arc::default()).0,
            broadcast::channel(16).0,
            CancellationToken::new(),
            |_| Ok::<_, std::io::Error>(FakeFib::default()),
        );
        assert!(handle.is_none(), "offline edits must not start a drain");
        assert!(stale_owned_state_path(&path).exists());
    }

    #[tokio::test]
    async fn empty_startup_config_recovers_unfinished_last_table_removal_only_for_transition() {
        // 1. Unfinished N->0 runtime removal leaves tables=[], transition_tables=[A].
        //    Startup with empty config must spawn a recovery-only worker that
        //    withdraws A's kernel route, clears the receipt, and exits.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let removed_table = table("a", 1000, 200, &["ipv4_unicast"]);
        let removed_route = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let persisted_owned = FibOwnedState {
            routes: BTreeMap::from([(removed_route.key, removed_route.clone())]),
            transition_tables: vec![removed_table.clone()],
            ..Default::default()
        };
        write_owned_state(&path, &[], &persisted_owned).unwrap();

        let removed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = removed.clone();
        let mut fib = FakeFib {
            on_apply: Some(Box::new(move |op: &FibOp| {
                if let FibOp::Remove(route) = op {
                    sink.lock().unwrap().push(route.key);
                }
            })),
            ..FakeFib::default()
        };
        fib.kernel.routes.insert(
            removed_route.key,
            FibKernelRoute {
                target: removed_route.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut empty_cfg = config_with(vec![]);
        empty_cfg.owned_state_path = Some(path.clone());
        let (rib_tx, _rib_rx) = mpsc::channel(4);
        let (status_tx, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_connector(
            prepare(empty_cfg.clone(), None, None),
            rib_tx.clone(),
            rib_tx.clone(),
            metrics(),
            status_tx.clone(),
            event_tx.clone(),
            CancellationToken::new(),
            |_| Ok::<_, std::io::Error>(fib),
        )
        .expect("empty config with pending N->0 transition receipt must spawn recovery worker");

        tokio::time::timeout(Duration::from_secs(2), handle.task)
            .await
            .expect("recovery worker should exit after draining")
            .unwrap();
        assert_eq!(removed.lock().unwrap().as_slice(), &[removed_route.key]);
        let raw_after = std::fs::read_to_string(&path).unwrap();
        let persisted_after: PersistedFibOwnedState = serde_json::from_str(&raw_after).unwrap();
        assert_eq!(persisted_after.routes.len(), 0);
        assert_eq!(persisted_after.in_flight.len(), 0);
        assert_eq!(persisted_after.transition_tables.len(), 0);
        assert!(!persisted_after.transition_empty);
        assert!(
            !raw_after.contains("\"transition_empty\""),
            "cleaned receipt must omit transition_empty when false: {raw_after}"
        );
        let after = load_owned_state(&empty_cfg);
        assert_eq!(after.routes.len(), 0);
        assert_eq!(after.transition_tables.len(), 0);

        // 2. Offline removal of the last table (tables=[A], transition_tables=[])
        //    drops ownership per ADR-0079 and does NOT spawn a recovery worker.
        let offline_dir = tempfile::tempdir().unwrap();
        let offline_path = offline_dir.path().join("fib-owned.json");
        let offline_owned = FibOwnedState {
            routes: BTreeMap::from([(removed_route.key, removed_route)]),
            ..Default::default()
        };
        write_owned_state(&offline_path, &[removed_table], &offline_owned).unwrap();
        let mut offline_cfg = config_with(vec![]);
        offline_cfg.owned_state_path = Some(offline_path.clone());
        assert!(
            spawn_with_connector(
                prepare(offline_cfg, None, None),
                rib_tx.clone(),
                rib_tx,
                metrics(),
                status_tx,
                event_tx,
                CancellationToken::new(),
                |_| Ok::<_, std::io::Error>(FakeFib::default()),
            )
            .is_none(),
            "offline removal of last table must drop ownership without spawning recovery"
        );
        assert!(stale_owned_state_path(&offline_path).exists());
    }

    #[tokio::test(start_paused = true)]
    async fn empty_startup_recovery_retries_failed_cleanup_write_until_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let removed_table = table("a", 1000, 200, &["ipv4_unicast"]);
        let removed_route = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let persisted_owned = FibOwnedState {
            routes: BTreeMap::from([(removed_route.key, removed_route.clone())]),
            transition_tables: vec![removed_table],
            ..Default::default()
        };
        write_owned_state(&path, &[], &persisted_owned).unwrap();

        let applied = Arc::new(tokio::sync::Notify::new());
        let applied_tx = applied.clone();
        let block_path = path.clone();
        let mut fib = FakeFib {
            on_apply: Some(Box::new(move |op: &FibOp| {
                if matches!(op, FibOp::Remove(_)) {
                    // Replace the target path with a directory after load so
                    // both post-apply and cleanup writes fail until restored.
                    let _ = std::fs::remove_file(&block_path);
                    let _ = std::fs::create_dir(&block_path);
                    applied_tx.notify_one();
                }
            })),
            ..FakeFib::default()
        };
        fib.kernel.routes.insert(
            removed_route.key,
            FibKernelRoute {
                target: removed_route.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut empty_cfg = config_with(vec![]);
        empty_cfg.owned_state_path = Some(path.clone());
        let (rib_tx, _rib_rx) = mpsc::channel(4);
        let (status_tx, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let metrics = metrics();
        let handle = spawn_with_connector(
            prepare(empty_cfg, None, None),
            rib_tx.clone(),
            rib_tx,
            metrics,
            status_tx,
            event_tx,
            CancellationToken::new(),
            |_| Ok::<_, std::io::Error>(fib),
        )
        .expect("pending N->0 transition must spawn recovery worker");

        tokio::time::timeout(Duration::from_secs(1), applied.notified())
            .await
            .expect("recovery pass should withdraw the route");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !handle.task.is_finished(),
            "recovery worker must stay running when the cleanup persist fails"
        );

        // Restore writability and advance to the next interval tick.
        std::fs::remove_dir(&path).unwrap();
        tokio::time::advance(RECONCILE_INTERVAL).await;
        tokio::time::timeout(Duration::from_secs(1), handle.task)
            .await
            .expect("recovery worker must exit once cleanup write succeeds")
            .unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        let persisted: PersistedFibOwnedState = serde_json::from_str(&raw).unwrap();
        assert_eq!(persisted.routes.len(), 0);
        assert_eq!(persisted.in_flight.len(), 0);
        assert_eq!(persisted.transition_tables.len(), 0);
        assert!(!persisted.transition_empty);
        assert!(!raw.contains("\"transition_empty\""));
    }

    fn seed_pending_a_active_b_state(
        path: &Path,
        pending: FibTableConfig,
        active: &FibTableConfig,
        pending_route: &FibRoute,
        active_route: &FibRoute,
        fib: &mut FakeFib,
    ) {
        let initial_owned = FibOwnedState {
            routes: BTreeMap::from([
                (pending_route.key, pending_route.clone()),
                (active_route.key, active_route.clone()),
            ]),
            transition_tables: vec![pending],
            ..Default::default()
        };
        write_owned_state(path, std::slice::from_ref(active), &initial_owned).unwrap();
        for existing in [pending_route, active_route] {
            fib.kernel.routes.insert(
                existing.key,
                FibKernelRoute {
                    target: existing.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            );
        }
    }

    fn assert_pre_apply_crash_recovers_pending(
        dir: &Path,
        path: &Path,
        booted_configs: [FibTableConfig; 2],
        pending_key: FibRouteKey,
    ) {
        let pre_apply_bytes = std::fs::read(path).unwrap();
        let pre_apply: PersistedFibOwnedState = serde_json::from_slice(&pre_apply_bytes).unwrap();
        assert!(
            pre_apply
                .transition_tables
                .iter()
                .any(|t| t.table_id == pending_key.table_id && t.metric == pending_key.metric),
            "pre-apply receipt must carry forward pending table: {:?}",
            pre_apply.transition_tables
        );
        let crash_path = dir.join("pre-apply-crash.json");
        write_private_fixture(&crash_path, &pre_apply_bytes).unwrap();
        for booted in booted_configs {
            let mut restart_cfg = config_with(vec![booted]);
            restart_cfg.owned_state_path = Some(crash_path.clone());
            assert!(
                load_owned_state(&restart_cfg)
                    .routes
                    .contains_key(&pending_key)
            );
        }
    }

    #[tokio::test]
    async fn accepted_second_table_edit_preserves_unfinished_withdrawal_before_apply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let pending = table("a", 1000, 200, &["ipv4_unicast"]);
        let active = table("b", 1001, 200, &["ipv4_unicast"]);
        let mut edited = active.clone();
        edited.max_routes = Some(50);

        let pending_route = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let active_route = fib_route_in("b", 1001, 200, v4(24), ip("198.51.100.1"));
        let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (step_tx, mut step_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        let mut fib = FakeFib {
            fail_apply_signal: Some(fail_flag.clone()),
            apply_step: Some(step_tx),
            ..FakeFib::default()
        };
        seed_pending_a_active_b_state(
            &path,
            pending,
            &active,
            &pending_route,
            &active_route,
            &mut fib,
        );

        let mut cfg = config_with(vec![active.clone()]);
        cfg.owned_state_path = Some(path.clone());
        let (rib_tx, _count, _candidates) =
            rib_with_events(vec![route(v4(24), ip("198.51.100.1"))]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg,
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );

        // Let the initial startup pass attempt and fail A's withdrawal.
        let initial_ack = tokio::time::timeout(Duration::from_secs(1), step_rx.recv())
            .await
            .expect("initial startup pass should reach Remove(A)")
            .unwrap();
        let _ = initial_ack.send(());
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // Allow A's withdrawal to succeed during an accepted second edit to B'.
        fail_flag.store(false, std::sync::atomic::Ordering::SeqCst);
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![edited.clone()],
                reply,
            })
            .await
            .unwrap();

        // Pause right before Remove(A): candidate receipt is already durable on disk.
        let edit_ack = tokio::time::timeout(Duration::from_secs(1), step_rx.recv())
            .await
            .expect("second edit should reach Remove(A) after writing candidate receipt")
            .unwrap();
        assert_pre_apply_crash_recovers_pending(
            dir.path(),
            &path,
            [active, edited],
            pending_route.key,
        );

        let _ = edit_ack.send(());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), outcome)
                .await
                .unwrap()
                .unwrap(),
            OwnedFibReplaceOutcome::Applied
        );
        let shutdown_task = tokio::spawn(handle.shutdown());
        while let Ok(Some(ack)) = tokio::time::timeout(Duration::from_secs(1), step_rx.recv()).await
        {
            let _ = ack.send(());
        }
        shutdown_task.await.unwrap();
    }

    #[tokio::test]
    async fn recovery_retains_shared_signatures_so_later_offline_removal_drops_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let shared_a = table("a", 1000, 200, &["ipv4_unicast"]);
        let mut shared_a2 = shared_a.clone();
        shared_a2.max_routes = Some(50);
        let retired_b = table("b", 1001, 200, &["ipv4_unicast"]);
        let kept_c = table("c", 1002, 200, &["ipv4_unicast"]);

        let route_a = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let route_b = fib_route_in("b", 1001, 200, v4(24), ip("198.51.100.2"));
        let route_c = fib_route_in("c", 1002, 200, v4(24), ip("198.51.100.3"));
        let initial = FibOwnedState {
            routes: BTreeMap::from([
                (route_a.key, route_a.clone()),
                (route_b.key, route_b.clone()),
                (route_c.key, route_c.clone()),
            ]),
            transition_tables: vec![shared_a.clone(), retired_b.clone()],
            ..Default::default()
        };
        write_owned_state(&path, &[shared_a2.clone(), kept_c.clone()], &initial).unwrap();

        // 1. Restart with [A2, C]: B is still pending withdrawal, so the
        //    non-booted signature A (max_routes=None) must stay in
        //    transition_tables alongside B.
        let mut restart_a2c = config_with(vec![shared_a2.clone(), kept_c.clone()]);
        restart_a2c.owned_state_path = Some(path.clone());
        let recovered = load_owned_state(&restart_a2c);
        assert!(recovered.routes.contains_key(&route_a.key));
        assert!(recovered.routes.contains_key(&route_b.key));
        assert!(recovered.routes.contains_key(&route_c.key));
        assert!(
            recovered
                .transition_tables
                .iter()
                .any(|t| t.table_id == 1000 && t.metric == 200 && t.max_routes.is_none()),
            "shared table A must retain the non-booted generation signature while B is kept: {:?}",
            recovered.transition_tables
        );

        // 2. Persist the recovered state under [A2, C]; restarting with either
        //    [A2, C] or the older [A, B] must still recover A's routes.
        write_owned_state(&path, &[shared_a2.clone(), kept_c.clone()], &recovered).unwrap();
        let mut restart_ab = config_with(vec![shared_a, retired_b]);
        restart_ab.owned_state_path = Some(path.clone());
        let recovered_ab = load_owned_state(&restart_ab);
        assert!(
            recovered_ab.routes.contains_key(&route_a.key)
                && recovered_ab.routes.contains_key(&route_b.key),
            "restarting under older [A, B] must keep A and B owned: {recovered_ab:?}"
        );
        let recovered_a2c = load_owned_state(&restart_a2c);
        assert!(
            recovered_a2c.routes.contains_key(&route_a.key)
                && recovered_a2c.routes.contains_key(&route_c.key),
            "restarting under [A2, C] must keep A2 and C owned: {recovered_a2c:?}"
        );

        // 3. Offline removal of A (restart with [C] only) must drop ownership
        //    of A and leave A's kernel route untouched.
        let mut offline_c = config_with(vec![kept_c]);
        offline_c.owned_state_path = Some(path.clone());
        let mut after_offline = load_owned_state(&offline_c);
        assert!(
            !after_offline.routes.contains_key(&route_a.key),
            "offline removal of shared table A after recovery persist must drop A: {:?}",
            after_offline.routes
        );
        assert!(stale_owned_state_path(&path).exists());

        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route_a.key,
            FibKernelRoute {
                target: route_a.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        reconcile_config_for_test(
            offline_c,
            rib_with_routes(vec![]),
            &mut fib,
            &mut after_offline,
        )
        .await;
        assert!(
            !fib.applied
                .iter()
                .any(|op| matches!(op, FibOp::Remove(route) if route.key == route_a.key)),
            "offline-removed table A must not be withdrawn: {:?}",
            fib.applied
        );
        assert!(fib.kernel.routes.contains_key(&route_a.key));
    }

    #[tokio::test]
    async fn empty_generation_add_transition_recovers_on_empty_startup_with_v5_compat() {
        #[derive(Deserialize)]
        struct LegacyV5Envelope {
            version: u32,
            tables: Vec<PersistedFibTableSignature>,
            routes: Vec<PersistedFibRoute>,
        }

        // [A] -> [] succeeds, then [] -> [B] succeeds and installs B's route,
        // then the daemon crashes before saving [B] to the config file and
        // restarts with []. B's route must be recovered for withdrawal.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let table_a = table("a", 1000, 200, &["ipv4_unicast"]);
        let table_b = table("b", 1001, 200, &["ipv4_unicast"]);
        let route_b = fib_route_in("b", 1001, 200, v4(24), ip("198.51.100.1"));

        let mut cfg = config_with(vec![table_a]);
        cfg.owned_state_path = Some(path.clone());
        let (rib_tx, _count, _candidates) =
            rib_with_events(vec![route(v4(24), ip("198.51.100.1"))]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg,
            rib_tx.clone(),
            rib_tx,
            FakeFib::default(),
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![],
                reply,
            })
            .await
            .unwrap();
        assert_eq!(outcome.await.unwrap(), OwnedFibReplaceOutcome::Applied);

        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![table_b],
                reply,
            })
            .await
            .unwrap();
        assert_eq!(outcome.await.unwrap(), OwnedFibReplaceOutcome::Applied);

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.contains("\"transition_empty\":true"),
            "empty-generation transition must serialize transition_empty: {raw}"
        );
        let legacy: LegacyV5Envelope = serde_json::from_str(&raw).unwrap();
        assert_eq!(legacy.version, OWNED_STATE_VERSION);
        assert_eq!(legacy.tables.len(), 1);
        assert_eq!(legacy.routes.len(), 1);

        let mut empty_cfg = config_with(vec![]);
        empty_cfg.owned_state_path = Some(path);
        let recovered = load_owned_state(&empty_cfg);
        assert!(
            recovered.routes.contains_key(&route_b.key),
            "crash after [] -> [B] before saving config must recover B for withdrawal: {recovered:?}"
        );
        assert!(
            recovered
                .transition_tables
                .iter()
                .any(|t| t.table_id == 1001 && t.metric == 200),
            "table B must be in transition_tables for withdrawal: {:?}",
            recovered.transition_tables
        );

        let mut non_transition_json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        non_transition_json
            .as_object_mut()
            .unwrap()
            .remove("transition_empty");
        let legacy_path = dir.path().join("legacy-v5.json");
        std::fs::write(
            &legacy_path,
            serde_json::to_vec(&non_transition_json).unwrap(),
        )
        .unwrap();
        let mut legacy_empty_cfg = config_with(vec![]);
        legacy_empty_cfg.owned_state_path = Some(legacy_path);
        assert!(
            load_owned_state(&legacy_empty_cfg).routes.is_empty(),
            "legacy v5 receipt without transition_empty must treat empty config as offline removal"
        );
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn empty_generation_rollback_transition_recovers_on_empty_startup() {
        // [A] -> [] fails to withdraw A's route and reverts to [A], while the
        // config on disk already holds []. Restarting with [] must still
        // recover A for withdrawal.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let table_a = table("a", 1000, 200, &["ipv4_unicast"]);
        let route_a = fib_route_in("a", 1000, 200, v4(24), ip("198.51.100.1"));
        let mut cfg = config_with(vec![table_a]);
        cfg.owned_state_path = Some(path.clone());
        let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fib = FakeFib {
            fail_apply_signal: Some(fail_flag.clone()),
            ..FakeFib::default()
        };
        let (rib_tx, _count, _candidates) =
            rib_with_events(vec![route(v4(24), ip("198.51.100.1"))]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg,
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        fail_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![],
                reply,
            })
            .await
            .unwrap();
        assert!(matches!(
            outcome.await.unwrap(),
            OwnedFibReplaceOutcome::CompensationAmbiguous(_)
        ));

        let mut empty_cfg = config_with(vec![]);
        empty_cfg.owned_state_path = Some(path);
        let recovered = load_owned_state(&empty_cfg);
        assert!(
            recovered.routes.contains_key(&route_a.key),
            "crash after rolled-back [A] -> [] with empty config on disk must recover A: {recovered:?}"
        );
        assert!(
            recovered
                .transition_tables
                .iter()
                .any(|t| t.table_id == 1000 && t.metric == 200),
            "table A must be in transition_tables for withdrawal: {:?}",
            recovered.transition_tables
        );
        handle.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_apply_deadline_marks_unknown_and_keeps_write_ahead() {
        // A kernel request whose reply never arrives must not wedge the pass.
        // Within its deadline the op is reported Failed rather than Installed,
        // and the write-ahead row stays durable so a later dump can settle it.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut fib = FakeFib {
            hang_next_apply: true,
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let rib_tx = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let installed = fib_route(v4(24), ip("192.0.2.1"));

        // An adoption has no kernel request to lose. The missing reply must
        // still affect the next real write, exercised by the pass below.
        apply_with_deadline(&mut fib, &FibOp::Adopt(installed.clone()))
            .await
            .unwrap();
        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            reconcile_once(
                &config,
                &rib_tx,
                &mut fib,
                &metrics,
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            ),
        )
        .await;
        assert!(
            pass.is_ok(),
            "a reconcile pass must finish when the kernel never answers"
        );

        let statuses = status_rx.borrow().as_ref().clone();
        let status = statuses
            .iter()
            .find(|status| status.prefix == installed.key.prefix)
            .unwrap_or_else(|| panic!("no status for the unanswered install: {statuses:?}"));
        assert_eq!(status.state, FibRuntimeState::Failed, "{status:?}");
        assert!(
            status.reason.contains("timeout"),
            "unexpected reason: {}",
            status.reason
        );
        // The request took effect in the fake kernel, so a restart must still
        // find the row through the durable write-ahead record.
        assert!(fib.kernel.routes.contains_key(&installed.key));
        let restarted = load_owned_state(&config);
        assert!(
            restarted.routes.contains_key(&installed.key),
            "{restarted:?}"
        );

        // The next pass dumps, sees the write-ahead row in the kernel, and
        // settles it as owned instead of re-installing or withdrawing it.
        reconcile_once(
            &config,
            &rib_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 1, "{statuses:?}");
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(statuses[0].reason, "owned");
        assert!(fib.kernel.routes.contains_key(&installed.key));
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_replace_keeps_both_owner_targets_until_dump_settles() {
        // A Replace whose reply never arrives may have retargeted the kernel
        // row. Both the old owned target and the write-ahead alternate must
        // survive, and the next dump must adopt whichever one the kernel
        // holds instead of reporting the op installed.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let old = fib_route(v4(24), ip("192.0.2.1"));
        let new = fib_route(v4(24), ip("192.0.2.2"));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let rib_tx = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        reconcile_once(
            &config,
            &rib_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);

        fib.hang_next_apply = true;
        let rib_tx = rib_with_routes(vec![route(v4(24), ip("192.0.2.2"))]);
        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            reconcile_once(
                &config,
                &rib_tx,
                &mut fib,
                &metrics,
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            ),
        )
        .await;
        assert!(
            pass.is_ok(),
            "an unanswered replace must not wedge the pass"
        );
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses[0].state, FibRuntimeState::Failed, "{statuses:?}");
        assert!(
            statuses[0].reason.contains("unknown"),
            "{}",
            statuses[0].reason
        );
        let restarted = load_owned_state(&config);
        assert_eq!(restarted.routes[&old.key].target, old.target);
        assert_eq!(restarted.in_flight[&new.key].target, new.target);

        // The dump on the next pass sees the alternate in the kernel and
        // adopts it, clearing the in-flight record.
        let rib_tx = rib_with_routes(vec![route(v4(24), ip("192.0.2.2"))]);
        reconcile_once(
            &config,
            &rib_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 1, "{statuses:?}");
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(statuses[0].reason, "owned");
        let restarted = load_owned_state(&config);
        assert_eq!(restarted.routes[&new.key].target, new.target);
        assert!(restarted.in_flight.is_empty(), "{restarted:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_remove_keeps_ownership_until_next_dump_settles() {
        // The kernel may have honoured the delete even though its reply never
        // arrived. Ownership must survive until the next dump proves the row
        // gone, then the idempotent remove releases it.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route.clone());
        persist_owned_state(&config, &owned, &metrics).unwrap();
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: route.target.clone(),
                protocol: route.protocol,
            },
        );
        fib.hang_next_apply = true;

        let rib_tx = rib_with_routes(Vec::new());
        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            reconcile_once(
                &config,
                &rib_tx,
                &mut fib,
                &metrics,
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            ),
        )
        .await;
        assert!(pass.is_ok(), "an unanswered remove must not wedge the pass");
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 1, "{statuses:?}");
        assert_eq!(statuses[0].state, FibRuntimeState::Failed);
        assert!(fib.kernel.routes.is_empty(), "{:?}", fib.kernel);
        assert!(load_owned_state(&config).routes.contains_key(&route.key));

        // The next dump proves the row is gone; the re-issued idempotent
        // remove releases ownership.
        reconcile_once(
            &config,
            &rib_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(owned.routes.is_empty(), "{owned:?}");
        assert!(load_owned_state(&config).routes.is_empty());
        assert!(fib.kernel.routes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_apply_stops_remaining_ops_in_the_same_pass() {
        // One lost reply ends this pass's kernel work: the second op is not
        // sent, so the pass cannot wait out another deadline. Only the
        // attempted op gains unknown ownership; the skipped op must not be
        // claimed, or a later pass could withdraw another writer's row.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let first = fib_route(v4(24), ip("192.0.2.1"));
        let second = fib_route(v4(25), ip("192.0.2.2"));
        let mut fib = FakeFib {
            hang_next_apply: true,
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let rib_tx = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(v4(25), ip("192.0.2.2")),
        ]);

        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            reconcile_once(
                &config,
                &rib_tx,
                &mut fib,
                &metrics,
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            ),
        )
        .await;
        assert!(pass.is_ok(), "an unanswered apply must not wedge the pass");
        assert_eq!(fib.applied.len(), 1, "{:?}", fib.applied);
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 2, "{statuses:?}");
        assert!(
            statuses
                .iter()
                .all(|status| status.state == FibRuntimeState::Failed),
            "{statuses:?}"
        );
        assert!(statuses[0].reason.contains("_unknown:"), "{statuses:?}");
        assert_eq!(statuses[1].reason, "install_not_attempted", "{statuses:?}");
        // Only the attempted op is owned, in memory and on disk.
        assert!(owned.routes.contains_key(&first.key), "{owned:?}");
        assert!(!owned.routes.contains_key(&second.key), "{owned:?}");
        let restarted = load_owned_state(&config);
        assert!(restarted.routes.contains_key(&first.key), "{restarted:?}");
        assert!(!restarted.routes.contains_key(&second.key), "{restarted:?}");

        // Another writer installs the skipped prefix. The next pass must drop
        // it as foreign instead of withdrawing a row this daemon never sent.
        fib.kernel.routes.insert(
            second.key,
            FibKernelRoute {
                target: second.target.clone(),
                protocol: 4,
            },
        );
        reconcile_once(
            &config,
            &rib_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            !fib.applied
                .iter()
                .any(|op| matches!(op, FibOp::Remove(route) if route.key == second.key)),
            "{:?}",
            fib.applied
        );
        assert!(fib.kernel.routes.contains_key(&second.key));
    }

    #[tokio::test(start_paused = true)]
    async fn skipped_retry_keeps_an_unchanged_unresolved_hold_single_status() {
        // A held unresolved route that this pass does not retry must keep its
        // single Unresolved row, not gain a second not-attempted failure.
        // Drive both passes through the explicit-holds entry point so the
        // second pass really retries the same held route.
        let metrics = metrics();
        let held = fib_route(v4(25), ip("192.0.2.9"));
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _event_rx) = broadcast::channel(16);
        reconcile_once_with_events(
            &config(),
            &rib_with_routes(vec![route(v4(25), ip("192.0.2.9"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            status_rx.borrow().as_ref()[0].state,
            FibRuntimeState::Unresolved
        );

        fib.hang_next_apply = true;
        reconcile_once_with_events(
            &config(),
            &rib_with_routes(vec![
                route(v4(24), ip("192.0.2.1")),
                route(v4(25), ip("192.0.2.9")),
            ]),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &CancellationToken::new(),
        )
        .await;
        let statuses = status_rx.borrow().as_ref().clone();
        let held_statuses: Vec<_> = statuses
            .iter()
            .filter(|status| status.prefix == held.key.prefix)
            .collect();
        assert_eq!(held_statuses.len(), 1, "{statuses:?}");
        assert_eq!(held_statuses[0].state, FibRuntimeState::Unresolved);
    }

    #[tokio::test]
    async fn unconfirmed_apply_reports_failed_and_stops_the_pass() {
        // A backend that lost its reply stream (closed or reset connection)
        // returns Unknown. The op must surface Failed, not Installed, and the
        // pass must not send the remaining queued ops to the same dependency.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let first = fib_route(v4(24), ip("192.0.2.1"));
        let second = fib_route(v4(25), ip("192.0.2.2"));
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unknown("connection closed".to_string())],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let rib_tx = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(v4(25), ip("192.0.2.2")),
        ]);

        reconcile_once(
            &config,
            &rib_tx,
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;

        assert_eq!(fib.applied.len(), 1, "{:?}", fib.applied);
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 2, "{statuses:?}");
        assert!(
            statuses
                .iter()
                .all(|status| status.state == FibRuntimeState::Failed),
            "{statuses:?}"
        );
        assert_eq!(
            statuses[0].reason, "install_unknown:connection closed",
            "{statuses:?}"
        );
        assert_eq!(statuses[1].reason, "install_not_attempted", "{statuses:?}");
        // The skipped op was never sent, so it owns nothing in memory or on
        // disk; only the unconfirmed attempt survives write-ahead.
        assert!(!owned.routes.contains_key(&second.key), "{owned:?}");
        let restarted = load_owned_state(&config);
        assert!(restarted.routes.contains_key(&first.key), "{restarted:?}");
        assert!(!restarted.routes.contains_key(&second.key), "{restarted:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drains_while_candidate_subscription_waits() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let owned = one_owned_route();
        let route = owned.routes.values().next().unwrap();
        persist_owned_state(&config, &owned, &metrics()).unwrap();
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: route.target.clone(),
                protocol: route.protocol,
            },
        );
        let (primary, mut requests) = mpsc::channel(1);
        let (events, mut changes) = broadcast::channel(1);
        let handle = spawn_with_fib(
            config.clone(),
            primary,
            rib_with_routes(Vec::new()),
            fib,
            metrics(),
            watch::channel(Arc::default()).0,
            events,
            CancellationToken::new(),
            None,
        );
        // Hold the admitted request, including its reply sender, until shutdown returns.
        let held = requests.recv().await.unwrap();
        assert!(matches!(
            held,
            RibUpdate::SubscribeFibCandidateChanges { .. }
        ));
        let start = tokio::time::Instant::now();
        handle.shutdown().await;
        let drained = changes
            .try_recv()
            .unwrap_or_else(|e| panic!("no confirmed withdrawal after {:?}: {e}", start.elapsed()));
        assert_eq!(drained.kind, FibRuntimeEventKind::Withdrawn);
        assert_eq!(drained.prefix, route.key.prefix);
        assert_eq!(drained.reason, "shutdown_drain");
        assert!(load_owned_state(&config).routes.is_empty());
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_timeout_reports_unconfirmed_and_unattempted_owned_rows() {
        use std::io::{Read, Seek};

        let mut log = tempfile::tempfile().unwrap();
        let writer = log.try_clone().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.try_clone().unwrap())
            .finish();
        let _guard = crate::test_support::capture_logs(subscriber);

        let (steps, mut ops) = mpsc::unbounded_channel();
        let fib = FakeFib {
            apply_step: Some(steps),
            ..FakeFib::default()
        };
        let routes = (24..30)
            .map(|len| route(v4(len), ip("192.0.2.1")))
            .collect();
        let (rib, _count, _candidates) = rib_with_events(routes);
        let (status, _rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (events, _) = broadcast::channel(16);
        let mut handle = spawn_with_fib(
            config(),
            rib.clone(),
            rib,
            fib,
            metrics(),
            status,
            events,
            CancellationToken::new(),
            None,
        );
        for _ in 0..6 {
            ops.recv().await.unwrap().send(()).unwrap();
        }
        handle
            .progress
            .wait_for(|state| state.initialized)
            .await
            .unwrap();

        // No individual request hits its 2 s deadline. At the 5 s cutoff
        // four deletes have succeeded, one is pending and one hasn't started.
        let budget_start = tokio::time::Instant::now() - Duration::from_secs(32 * 60 - 35);
        let ((), pending) = tokio::join!(handle.shutdown_with_budget(budget_start), async {
            for _ in 0..4 {
                let ack = ops.recv().await.unwrap();
                tokio::time::advance(Duration::from_secs(1)).await;
                ack.send(()).unwrap();
            }
            ops.recv().await.unwrap()
        });
        log.rewind().unwrap();
        let mut output = String::new();
        log.read_to_string(&mut output).unwrap();
        let timeout = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|entry| entry["fields"].get("timeout_ms").is_some())
            .unwrap_or_else(|| panic!("missing shutdown timeout: {output}"));
        let fields = &timeout["fields"];
        assert_eq!(fields["remaining_owned_rows"], 2, "{timeout}");
        assert!(fields["message"].as_str().unwrap().contains("next start"));

        // No detached worker can issue more deletes past the budget.
        assert!(ops.recv().await.is_none());
        assert!(pending.send(()).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drains_after_interrupting_a_multipart_dump() {
        let owned = one_owned_route();
        let installed = owned.routes.values().next().unwrap();
        let (started, pending) = oneshot::channel();
        let mut fib = FakeFib {
            hold_dump: Some(started),
            ..FakeFib::default()
        };
        fib.kernel.routes.insert(
            installed.key,
            FibKernelRoute {
                target: installed.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let (rib, _count, _candidates) = rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
        let (events, mut changes) = broadcast::channel(1);
        let handle = spawn_with_fib_state(
            config(),
            rib.clone(),
            rib,
            fib,
            metrics(),
            watch::channel(Arc::default()).0,
            events,
            CancellationToken::new(),
            None,
            Some(owned),
            false,
            None,
        );
        pending.await.unwrap();
        handle.shutdown().await;
        let withdrawn = changes
            .try_recv()
            .expect("the drain needs a clean socket while the old dump is active");
        assert_eq!(withdrawn.kind, FibRuntimeEventKind::Withdrawn);
        assert_eq!(withdrawn.prefix, v4(24));
        assert_eq!(withdrawn.reason, "shutdown_drain");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drain_deadline_keeps_unknown_remove_owned() {
        // One lost reply stops the drain. Keep both rows for the next boot.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let metrics = metrics();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let first = fib_route(v4(24), ip("192.0.2.1"));
        let second = fib_route(v4(25), ip("192.0.2.2"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(first.key, first.clone());
        owned.routes.insert(second.key, second.clone());
        persist_owned_state(&config, &owned, &metrics).unwrap();
        let mut fib = FakeFib::default();
        for route in [&first, &second] {
            fib.kernel.routes.insert(
                route.key,
                FibKernelRoute {
                    target: route.target.clone(),
                    protocol: route.protocol,
                },
            );
        }
        fib.hang_next_apply = true;

        let started = tokio::time::Instant::now();
        let drained = tokio::time::timeout(
            Duration::from_secs(10),
            drain_owned(&config, &mut fib, &metrics, &status_tx, &mut owned),
        )
        .await;
        assert!(drained.is_ok(), "the drain must not wait forever");
        assert_eq!(
            started.elapsed(),
            FIB_REQUEST_TIMEOUT,
            "one lost reply spends one request deadline, not one per owned row"
        );
        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route.key == first.key),
            "the second owner must not be sent after the first reply was lost: {:?}",
            fib.applied
        );
        assert!(
            !fib.kernel.routes.contains_key(&first.key),
            "the unanswered delete took effect despite the lost reply"
        );
        assert!(fib.kernel.routes.contains_key(&second.key));
        assert_eq!(owned.routes.len(), 2, "{owned:?}");
        let persisted = load_owned_state(&config);
        assert!(persisted.routes.contains_key(&first.key), "{persisted:?}");
        assert!(persisted.routes.contains_key(&second.key), "{persisted:?}");
    }

    #[tokio::test]
    async fn shutdown_during_an_unanswered_apply_keeps_its_write_ahead_record() {
        // Shutdown wins the race against a kernel Add whose request has
        // already taken effect but whose reply never arrived. The persisted
        // state must still name the row, and the drain must remove it.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        let mut fib = FakeFib {
            hang_next_apply: true,
            on_apply: Some(Box::new(move |_: &FibOp| cancel.cancel())),
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        reconcile_once(
            &config,
            &rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]),
            &mut fib,
            &metrics(),
            &status_tx,
            &mut owned,
            &shutdown,
        )
        .await;
        let installed = fib_route(v4(24), ip("192.0.2.1"));
        assert!(fib.kernel.routes.contains_key(&installed.key));

        // A crash here restarts from the file.
        let restarted = load_owned_state(&config);
        assert!(
            restarted.routes.contains_key(&installed.key),
            "{restarted:?}"
        );

        fib.on_apply = None;
        drain_owned(&config, &mut fib, &metrics(), &status_tx, &mut owned).await;
        assert!(fib.kernel.routes.is_empty(), "{:?}", fib.kernel);
        assert!(load_owned_state(&config).routes.is_empty());
    }

    #[tokio::test]
    async fn shutdown_drain_withdraws_rows_in_transition_only_tables() {
        // After a restart on the previous config, an owned row can sit in a
        // table only the unpublished table change declared. The drain must
        // check it against the kernel and remove it, not just forget it.
        let dir = tempfile::tempdir().unwrap();
        let mut config = config_with(vec![table("edge", 1000, 200, &["ipv4_unicast"])]);
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let candidate_only = table("edge2", 1001, 200, &["ipv4_unicast"]);
        let row = fib_route_in("edge2", 1001, 200, v4(24), ip("192.0.2.1"));
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(row.key, row.clone())]),
            transition_tables: vec![candidate_only],
            ..FibOwnedState::default()
        };
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            row.key,
            FibKernelRoute {
                target: row.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));

        drain_owned(&config, &mut fib, &metrics(), &status_tx, &mut owned).await;

        assert!(
            matches!(fib.applied.as_slice(), [FibOp::Remove(route)] if route.key == row.key),
            "{:?}",
            fib.applied
        );
        assert!(fib.kernel.routes.is_empty());
        assert!(owned.routes.is_empty());
    }

    #[tokio::test]
    async fn owned_replace_self_revert_is_typed_compensation_ambiguity() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let route = route(v4(24), ip("198.51.100.1"));
        let fail_apply = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fib = FakeFib {
            fail_apply_signal: Some(fail_apply.clone()),
            ..FakeFib::default()
        };

        let (rib_tx, _count, _candidates) = rib_with_events(vec![route]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let test_metrics = metrics();
        let handle = spawn_with_fib(
            config_with(tables.clone()),
            rib_tx.clone(),
            rib_tx,
            fib,
            test_metrics.clone(),
            status_tx,
            event_tx,
            shutdown,
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx.borrow().is_empty() {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        // Reaching the command arm proves the initial pass finished its
        // outcome accounting, so the seeded streak is not overwritten.
        let (reply, initialized) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::GetTables { reply })
            .await
            .unwrap();
        let _ = initialized.await.unwrap();
        fail_apply.store(true, Ordering::SeqCst);
        for _ in 0..3 {
            test_metrics.record_fib_planning_failure();
        }

        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: Vec::new(),
                reply,
            })
            .await
            .unwrap();
        assert!(matches!(
            outcome.await.unwrap(),
            OwnedFibReplaceOutcome::CompensationAmbiguous(_)
        ));
        assert_eq!(
            metric_value_bits(
                test_metrics.registry(),
                "bgp_fib_consecutive_planning_failures"
            ),
            3.0f64.to_bits(),
            "a rejected complete candidate must not reset the streak"
        );

        // The same candidate set accepted as a completed plan clears it.
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: tables.clone(),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(outcome.await.unwrap(), OwnedFibReplaceOutcome::Applied);
        assert_eq!(
            metric_value_bits(
                test_metrics.registry(),
                "bgp_fib_consecutive_planning_failures"
            ),
            0.0f64.to_bits(),
            "an accepted completed plan clears the streak"
        );

        let (reply, current) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::GetTables { reply })
            .await
            .unwrap();
        assert_eq!(current.await.unwrap(), tables);
        handle.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn route_event_wakes_actor_before_periodic_interval() {
        let (rib_tx, query_count, candidates_tx) =
            rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            FakeFib::default(),
            metrics(),
            status_tx,
            event_tx,
            shutdown.clone(),
            None,
        );

        crate::test_support::check_route_event_window(&candidates_tx, Some(v4(24)), &query_count)
            .await;
        handle.shutdown().await;
    }

    // --- Install-candidate wakes driven through a real RIB manager ---
    //
    // `route_event_wakes_actor_before_periodic_interval` injects the event
    // itself, so it cannot catch a change the RIB never publishes. These
    // tests feed a real `RibManager` and observe the actor's status
    // snapshot: any change that reaches the kernel only through the 30 s
    // periodic backstop fails the event-path budget.

    const PEER_A: &str = "198.51.100.1";
    const PEER_B: &str = "198.51.100.2";
    const NH_A: &str = "10.0.0.2";
    const NH_B: &str = "10.0.1.2";
    const NH_C: &str = "10.0.2.2";
    /// Budget for an event-path wake: debounce plus real-manager latency,
    /// far below `RECONCILE_INTERVAL` so a periodic-only pass fails.
    const EVENT_WAKE_BUDGET: Duration = Duration::from_secs(5);

    struct RealRibHarness {
        rib_tx: mpsc::Sender<RibUpdate>,
        status_rx: watch::Receiver<Arc<FibStatusRows>>,
        handle: FibRuntimeHandle,
        /// Kept open so distribution to the two peers never fails and
        /// marks them dirty.
        _outbound: Vec<mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>>,
    }

    /// Real `RibManager` plus the FIB actor at ECMP width 2, with two eBGP
    /// peers registered. Peer A wins the BGP-identifier and peer-address
    /// tie-breaks (no older-path step exists in the chain), so peer B's
    /// equal-cost route is always a non-best install candidate.
    async fn real_rib_harness() -> RealRibHarness {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let (query_tx, query_rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics())
            .with_eager_dataplane_prefix_index();
        tokio::spawn(manager.run());

        let mut config = config();
        config.tables[0].maximum_paths = Some(2);
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            config,
            rib_tx.clone(),
            query_tx,
            FakeFib::default(),
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );

        let mut outbound = Vec::new();
        for (peer, octet) in [(PEER_A, 1u8), (PEER_B, 2u8)] {
            let (out_tx, out_rx) = mpsc::channel(64);
            outbound.push(out_rx);
            rib_tx
                .send(RibUpdate::PeerUp {
                    supersedes: None,
                    peer: PeerId::from_addr(ip(peer)),
                    session_id: 0,
                    peer_asn: 65000 + u32::from(octet),
                    peer_router_id: Ipv4Addr::new(192, 0, 2, octet),
                    outbound_tx: out_tx,
                    export_policy: None,
                    sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                    is_ebgp: true,
                    route_reflector_client: false,
                    sole_neighbor: false,
                    orr_vantage: None,
                    per_client_best: false,
                    interpret_rfc1997: true,
                    add_path_send_families: Vec::new(),
                    negotiated_orf_recv: Vec::new(),
                    negotiated_llgr_families: Vec::new(),
                })
                .await
                .unwrap();
        }
        RealRibHarness {
            rib_tx,
            status_rx,
            handle,
            _outbound: outbound,
        }
    }

    impl RealRibHarness {
        /// Equal-cost route for `v4(32)` from `peer`: empty `AS_PATH`, IGP
        /// origin, no MED, eBGP — `multipath_equal` under the strict rule.
        fn member(peer: &str, octet: u8, next_hop: &str) -> Route {
            let mut route = route_from_peer(v4(32), ip(next_hop), RouteOrigin::Ebgp, 0, ip(peer));
            route.peer_router_id = Ipv4Addr::new(192, 0, 2, octet);
            route
        }

        async fn announce(&self, peer: &str, octet: u8, next_hop: &str) {
            self.routes_received(peer, vec![Self::member(peer, octet, next_hop)], Vec::new())
                .await;
        }

        async fn withdraw(&self, peer: &str) {
            self.routes_received(peer, Vec::new(), vec![(v4(32), 0)])
                .await;
        }

        async fn routes_received(
            &self,
            peer: &str,
            announced: Vec<Route>,
            withdrawn: Vec<(Prefix, u32)>,
        ) {
            self.rib_tx
                .send(RibUpdate::RoutesReceived {
                    peer: PeerId::from_addr(ip(peer)),
                    session_id: 0,
                    announced,
                    withdrawn,
                    flowspec_announced: Vec::new(),
                    flowspec_withdrawn: Vec::new(),
                    evpn_announced: Vec::new(),
                    evpn_withdrawn: Vec::new(),
                    validated_with: None,
                })
                .await
                .unwrap();
        }

        /// Wait for the actor's `v4(32)` row to report exactly `next_hops`
        /// (canonically sorted) within the event-path budget.
        async fn expect_next_hops(&mut self, next_hops: &[&str]) {
            let expected: Vec<IpAddr> = next_hops.iter().map(|hop| ip(hop)).collect();
            let started = tokio::time::Instant::now();
            let reached = tokio::time::timeout(EVENT_WAKE_BUDGET, async {
                loop {
                    let current = self
                        .status_rx
                        .borrow_and_update()
                        .iter()
                        .find(|status| status.prefix == v4(32))
                        .map(|status| status.next_hops.as_slice().to_vec());
                    if current.as_deref() == Some(expected.as_slice()) {
                        return;
                    }
                    self.status_rx.changed().await.expect("FIB actor alive");
                }
            })
            .await;
            assert!(
                reached.is_ok(),
                "FIB row did not reach next hops {expected:?} within {:?} (event path); \
                 last status: {:?}",
                started.elapsed(),
                *self.status_rx.borrow()
            );
        }
    }

    #[tokio::test]
    async fn multipath_member_add_and_remove_wake_actor_before_periodic_interval() {
        let mut harness = real_rib_harness().await;
        harness.announce(PEER_A, 1, NH_A).await;
        harness.expect_next_hops(&[NH_A]).await;

        // Second equal-cost member: the Loc-RIB best stays on peer A, so no
        // route event is published; only the candidate signal wakes the actor.
        harness.announce(PEER_B, 2, NH_B).await;
        harness.expect_next_hops(&[NH_A, NH_B]).await;

        harness.withdraw(PEER_B).await;
        harness.expect_next_hops(&[NH_A]).await;
        harness.handle.shutdown().await;
    }

    #[tokio::test]
    async fn multipath_member_next_hop_change_wakes_actor_before_periodic_interval() {
        let mut harness = real_rib_harness().await;
        harness.announce(PEER_A, 1, NH_A).await;
        harness.announce(PEER_B, 2, NH_B).await;
        harness.expect_next_hops(&[NH_A, NH_B]).await;

        // Non-best member re-advertised with a new next hop: same best,
        // different candidate set.
        harness.announce(PEER_B, 2, NH_C).await;
        harness.expect_next_hops(&[NH_A, NH_C]).await;
        harness.handle.shutdown().await;
    }

    #[tokio::test]
    async fn multipath_member_peer_down_wakes_actor_before_periodic_interval() {
        let mut harness = real_rib_harness().await;
        harness.announce(PEER_A, 1, NH_A).await;
        harness.announce(PEER_B, 2, NH_B).await;
        harness.expect_next_hops(&[NH_A, NH_B]).await;

        harness
            .rib_tx
            .send(RibUpdate::PeerDown {
                peer: PeerId::from_addr(ip(PEER_B)),
                session_id: 0,
            })
            .await
            .unwrap();
        harness.expect_next_hops(&[NH_A]).await;
        harness.handle.shutdown().await;
    }

    /// Guard for the shape the route-event path already covers: the best
    /// path re-advertised by the same peer with a new next hop is a Loc-RIB
    /// payload change and publishes `BestChanged`.
    #[tokio::test]
    async fn best_next_hop_change_from_same_peer_wakes_actor_before_periodic_interval() {
        let mut harness = real_rib_harness().await;
        harness.announce(PEER_A, 1, NH_A).await;
        harness.expect_next_hops(&[NH_A]).await;

        harness.announce(PEER_A, 1, NH_C).await;
        harness.expect_next_hops(&[NH_C]).await;
        harness.handle.shutdown().await;
    }

    // --- Kernel route-drift classifier (`kernel_route_drift_wakes`) ---

    fn drift_event(
        kind: KernelRouteEventKind,
        table_id: u32,
        metric: u32,
        prefix: Option<Prefix>,
        protocol_is_bgp: bool,
    ) -> KernelRouteEvent {
        drift_event_typed(
            kind,
            table_id,
            metric,
            prefix,
            protocol_is_bgp,
            KernelRouteType::Unicast,
        )
    }

    fn drift_event_typed(
        kind: KernelRouteEventKind,
        table_id: u32,
        metric: u32,
        prefix: Option<Prefix>,
        protocol_is_bgp: bool,
        route_type: KernelRouteType,
    ) -> KernelRouteEvent {
        KernelRouteEvent {
            kind,
            table_id,
            metric,
            prefix,
            oif: None,
            on_link: false,
            protocol: if protocol_is_bgp {
                DEFAULT_FIB_PROTOCOL
            } else {
                4
            },
            route_type,
        }
    }

    fn owned_with(prefix: Prefix) -> FibOwnedState {
        let route = fib_route(prefix, ip("192.0.2.1"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(route.key, route);
        owned
    }

    fn unresolved_with(route: FibRoute) -> UnresolvedHolds {
        UnresolvedHolds {
            resolution: resolution::Resolution::default(),
            kept_out: BTreeMap::new(),
            contested: BTreeSet::new(),
            routes: BTreeMap::from([(
                route.key,
                UnresolvedHold {
                    route,
                    op_kind: UnresolvedOpKind::Add,
                },
            )]),
        }
    }

    #[test]
    fn peer_group_churn_always_defers_exact_restored_add_and_replace() {
        let old = fib_route(v4(24), ip("192.0.2.1"));
        let desired = fib_route(v4(24), ip("192.0.2.2"));
        let table_key = desired.key.table_key();
        let tables = BTreeSet::from([table_key]);
        let owned = BTreeMap::from([(old.key, old.clone())]);
        let exact = BTreeSet::from([desired.key]);
        for op in [
            FibOp::Add(desired.clone()),
            FibOp::Replace {
                previous: old.clone(),
                desired: desired.clone(),
            },
        ] {
            assert!(!keep_churn_op(
                &op, true, true, &tables, &tables, &owned, &exact
            ));
            assert!(keep_churn_op(
                &op,
                true,
                false,
                &tables,
                &BTreeSet::new(),
                &owned,
                &exact,
            ));
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "scripted actor keeps the full reconcile proof local"
    )]
    async fn reconcile_peer_group_churn_defers_exact_add_replace_but_unaffected_table_runs() {
        let add_prefix = v4(24);
        let replace_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24));
        let add_route = route(add_prefix, ip("192.0.2.2"));
        let replace_route = route(replace_prefix, ip("192.0.2.3"));
        let routes = vec![add_route.clone(), replace_route.clone()];
        let peer = add_route.peer;
        let version_one = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 1,
        };
        let version_two = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 2,
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryPeerGroupsVersioned { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::VersionedPeerGroups {
                            groups: [(peer, "edge".to_string())].into(),
                            observed_version: version_one,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: Vec::new(),
                            next_cursor: None,
                            observed_version: version_one,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let all = routes_to_candidates(&routes, max_paths);
                        let candidates = prefixes
                            .iter()
                            .map(|prefix| all.iter().find(|c| c.best.prefix == *prefix).cloned())
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
                            observed_version: version_one,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version_one,
                            peer_groups: version_two,
                        }));
                    }
                    _ => {}
                }
            }
        });

        let mut group_table = table("group", 1000, 200, &["ipv4_unicast"]);
        group_table.allowed_peer_groups = vec!["edge".to_string()];
        group_table.max_routes = Some(100);
        let unaffected = table("plain", 1001, 201, &["ipv4_unicast"]);
        let config = config_with(vec![group_table, unaffected]);
        let group_add = fib_route_in("group", 1000, 200, add_prefix, ip("192.0.2.2"));
        let group_old = fib_route_in("group", 1000, 200, replace_prefix, ip("192.0.2.4"));
        let group_desired = fib_route_in("group", 1000, 200, replace_prefix, ip("192.0.2.3"));
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([
                (group_add.key, group_add.clone()),
                (group_old.key, group_old.clone()),
            ]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            group_old.key,
            FibKernelRoute {
                target: group_old.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, mut event_rx) = broadcast::channel(16);
        let mut unresolved = UnresolvedHolds {
            resolution: resolution::Resolution::default(),
            kept_out: BTreeMap::new(),
            contested: BTreeSet::new(),
            routes: BTreeMap::from([
                (
                    group_add.key,
                    UnresolvedHold {
                        route: group_add.clone(),
                        op_kind: UnresolvedOpKind::Add,
                    },
                ),
                (
                    group_desired.key,
                    UnresolvedHold {
                        route: group_desired,
                        op_kind: UnresolvedOpKind::Replace,
                    },
                ),
            ]),
        };
        let test_metrics = metrics();
        assert!(
            reconcile_once_with_events(
                &config,
                &rib_tx,
                &mut fib,
                &test_metrics,
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );

        assert!(
            fib.applied
                .iter()
                .all(|op| op_route(op).key.table_id != 1000)
        );
        assert_eq!(
            fib.applied
                .iter()
                .filter(|op| matches!(op, FibOp::Add(route) if route.key.table_id == 1001))
                .count(),
            2
        );
        assert_eq!(unresolved.routes.len(), 2);
        assert_eq!(
            status_rx
                .borrow()
                .iter()
                .filter(|status| status.reason == "next_hop_unresolved")
                .count(),
            2
        );
        assert_eq!(
            metric_value_bits(test_metrics.registry(), "bgp_fib_routes_unresolved"),
            2.0f64.to_bits()
        );
        while let Ok(event) = event_rx.try_recv() {
            assert_ne!(event.table_id, 1000);
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven failure fixture keeps every no-effect assertion identical"
    )]
    async fn rib_planning_failures_leave_fib_state_unpublished_and_untouched() {
        #[derive(Clone, Copy)]
        enum Failure {
            Groups,
            Page,
            Exact,
            Seal,
        }
        for failure in [
            Failure::Groups,
            Failure::Page,
            Failure::Exact,
            Failure::Seal,
        ] {
            let prefix = v4(24);
            let desired = route(prefix, ip("192.0.2.2"));
            let peer = desired.peer;
            let cursor_route = route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                ip("192.0.2.9"),
            );
            let cursor = cursor_route.prefix;
            let version = rustbgpd_rib::RoutePageVersion::default();
            let (rib_tx, mut rib_rx) = mpsc::channel(8);
            tokio::spawn(async move {
                if matches!(failure, Failure::Groups) {
                    drop(rib_rx);
                    return;
                }
                let mut page_calls = 0usize;
                while let Some(update) = rib_rx.recv().await {
                    match update {
                        RibUpdate::QueryPeerGroupsVersioned { reply, .. } => {
                            if matches!(failure, Failure::Groups) {
                                drop(reply);
                            } else {
                                let _ = reply.send(Ok(rustbgpd_rib::VersionedPeerGroups {
                                    groups: [(peer, "edge".to_string())].into(),
                                    observed_version: version,
                                }));
                            }
                        }
                        RibUpdate::QueryFibInstallCandidatesPage {
                            max_paths, reply, ..
                        } => {
                            page_calls += 1;
                            if matches!(failure, Failure::Page) && page_calls == 2 {
                                drop(reply);
                            } else {
                                let (routes, next_cursor) = if matches!(failure, Failure::Page) {
                                    (vec![cursor_route.clone()], Some(cursor))
                                } else if matches!(failure, Failure::Seal) {
                                    (vec![desired.clone()], None)
                                } else {
                                    (Vec::new(), None)
                                };
                                let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                                    candidates: routes_to_candidates(&routes, max_paths),
                                    next_cursor,
                                    observed_version: version,
                                }));
                            }
                        }
                        RibUpdate::QueryFibInstallCandidatesExact { reply, .. } => {
                            if matches!(failure, Failure::Exact) {
                                let _ = reply.send(Err(
                                    rustbgpd_rib::DataplaneExactQueryError::BudgetExceeded,
                                ));
                            }
                        }
                        RibUpdate::QueryDataplaneVersions { reply, .. } => {
                            if matches!(failure, Failure::Seal) {
                                tokio::time::sleep(RIB_QUERY_TIMEOUT + Duration::from_millis(10))
                                    .await;
                                drop(reply);
                            }
                        }
                        _ => {}
                    }
                }
            });
            if matches!(failure, Failure::Groups) {
                rib_tx.closed().await;
            }
            let mut group_table = table("edge", 1000, 200, &["ipv4_unicast"]);
            group_table.allowed_peer_groups = vec!["edge".to_string()];
            let config = config_with(vec![group_table]);
            let owned_route = fib_route(prefix, ip("192.0.2.2"));
            let mut owned = FibOwnedState {
                routes: BTreeMap::from([(owned_route.key, owned_route.clone())]),
                ..Default::default()
            };
            let mut unresolved = unresolved_with(owned_route.clone());
            let owned_before = owned.clone();
            let unresolved_before = unresolved.clone();
            let sentinel = FibStatusRows::from(vec![status_for_route(
                &owned_route,
                FibRuntimeState::Installed,
                "last_good".to_string(),
            )]);
            let (status_tx, status_rx) = watch::channel(Arc::new(sentinel.clone()));
            let (event_tx, mut event_rx) = broadcast::channel(16);
            let mut fib = FakeFib::default();
            let test_metrics = metrics();
            fib.kernel.routes.insert(
                owned_route.key,
                FibKernelRoute {
                    target: owned_route.target.clone(),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            );

            assert!(
                !reconcile_once_with_events(
                    &config,
                    &rib_tx,
                    &mut fib,
                    &test_metrics,
                    &status_tx,
                    &event_tx,
                    &mut owned,
                    &mut unresolved,
                    HeldRetry::All,
                    &CancellationToken::new(),
                )
                .await
            );
            assert_eq!(fib.dump_calls, 0);
            assert_eq!(fib.applied.len(), 0);
            assert_eq!(owned, owned_before);
            assert_eq!(unresolved, unresolved_before);
            assert_eq!(status_rx.borrow().as_ref(), &sentinel);
            assert!(event_rx.try_recv().is_err());
            let reason = match failure {
                Failure::Groups => "send_failed",
                Failure::Page => "reply_dropped",
                Failure::Exact => "query_failed",
                Failure::Seal => "timeout",
            };
            assert_planning_failure_value(&test_metrics, "general_fib", reason, 1.0);
        }
    }

    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "one stateful fixture walks install, saturation, cancellation, dump failure, and recovery"
    )]
    async fn consecutive_planning_failures_track_planning_outcome() {
        let prefix = v4(24);
        let desired = route(prefix, ip("192.0.2.2"));
        let installed = fib_route(prefix, ip("192.0.2.2"));
        let test_metrics = metrics();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let alarm = || {
            metric_value_bits(
                test_metrics.registry(),
                "bgp_fib_consecutive_planning_failures",
            )
        };

        // A real RIB reply installs the route and leaves no alarm.
        let install_tx = rib_with_routes(vec![desired]);
        reconcile_once(
            &config(),
            &install_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(alarm(), 0.0f64.to_bits());
        assert!(owned.routes.contains_key(&installed.key));
        assert!(fib.kernel.routes.contains_key(&installed.key));

        // A live but undrained request channel never answers, so each paused
        // planning walk times out. Withdrawal stays skipped while planning
        // fails, and the alarm saturates at three.
        let (stalled_tx, _stalled_rx) = mpsc::channel(8);
        for expected in [1.0f64, 2.0, 3.0, 3.0] {
            reconcile_once(
                &config(),
                &stalled_tx,
                &mut fib,
                &test_metrics,
                &status_tx,
                &mut owned,
                &CancellationToken::new(),
            )
            .await;
            assert_eq!(alarm(), expected.to_bits());
            assert!(owned.routes.contains_key(&installed.key));
            assert!(fib.kernel.routes.contains_key(&installed.key));
            assert!(
                fib.applied.iter().all(|op| !matches!(op, FibOp::Remove(_))),
                "a planning timeout skips the withdrawal"
            );
        }

        // Cancellation is neutral while the alarm is nonzero.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        reconcile_once(
            &config(),
            &stalled_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut owned,
            &cancelled,
        )
        .await;
        assert_eq!(alarm(), 3.0f64.to_bits());

        // A kernel dump failure after a complete active RIB plan is a kernel
        // failure, not a planning failure: the complete plan clears the alarm.
        let empty_tx = rib_with_routes(Vec::new());
        fib.fail_dump = Some("simulated dump failure".to_string());
        reconcile_once(
            &config(),
            &empty_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(alarm(), 0.0f64.to_bits());
        assert!(owned.routes.contains_key(&installed.key));
        assert!(fib.applied.iter().all(|op| !matches!(op, FibOp::Remove(_))));

        // The next complete pass removes the withdrawn route and stays clear.
        fib.fail_dump = None;
        reconcile_once(
            &config(),
            &empty_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(alarm(), 0.0f64.to_bits());
        assert!(owned.routes.is_empty());
        assert!(!fib.kernel.routes.contains_key(&installed.key));
        assert!(fib.applied.iter().any(|op| matches!(op, FibOp::Remove(_))));

        // A genuinely idle empty worker also clears the streak.
        reconcile_once(
            &config(),
            &stalled_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(alarm(), 1.0f64.to_bits());
        reconcile_once(
            &config_with(Vec::new()),
            &empty_tx,
            &mut fib,
            &test_metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            alarm(),
            0.0f64.to_bits(),
            "a genuinely idle empty pass clears the streak"
        );
    }

    #[tokio::test]
    async fn shutdown_cancellation_is_not_a_planning_failure() {
        #[derive(Clone, Copy)]
        enum Stage {
            Entry,
            Exact,
            Seal,
        }
        for stage in [Stage::Entry, Stage::Exact, Stage::Seal] {
            let prefix = v4(24);
            let owned_route = fib_route(prefix, ip("192.0.2.2"));
            let config = config();
            let shutdown = CancellationToken::new();
            let cancel = shutdown.clone();
            let (rib_tx, mut rib_rx) = mpsc::channel(4);
            tokio::spawn(async move {
                while let Some(update) = rib_rx.recv().await {
                    match update {
                        RibUpdate::QueryFibInstallCandidatesPage { reply, .. } => {
                            let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                                candidates: Vec::new(),
                                next_cursor: None,
                                observed_version: rustbgpd_rib::RoutePageVersion::default(),
                            }));
                        }
                        RibUpdate::QueryFibInstallCandidatesExact { reply, .. }
                            if matches!(stage, Stage::Exact) =>
                        {
                            cancel.cancel();
                            std::future::pending::<()>().await;
                            drop(reply);
                        }
                        RibUpdate::QueryFibInstallCandidatesExact {
                            prefixes, reply, ..
                        } => {
                            let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                                best_routes: [0; 2],
                                candidates: vec![None; prefixes.len()],
                                observed_version: rustbgpd_rib::RoutePageVersion::default(),
                            }));
                        }
                        RibUpdate::QueryDataplaneVersions { reply, .. }
                            if matches!(stage, Stage::Seal) =>
                        {
                            cancel.cancel();
                            std::future::pending::<()>().await;
                            drop(reply);
                        }
                        _ => {}
                    }
                }
            });
            if matches!(stage, Stage::Entry) {
                shutdown.cancel();
            }
            let mut fib = FakeFib::default();
            let mut owned = FibOwnedState {
                routes: BTreeMap::from([(owned_route.key, owned_route.clone())]),
                ..Default::default()
            };
            let mut unresolved = unresolved_with(owned_route.clone());
            let owned_before = owned.clone();
            let unresolved_before = unresolved.clone();
            let sentinel = FibStatusRows::from(vec![status_for_route(
                &owned_route,
                FibRuntimeState::Installed,
                "last_good".to_string(),
            )]);
            let (status_tx, status_rx) = watch::channel(Arc::new(sentinel.clone()));
            let (event_tx, _) = broadcast::channel(1);
            let metrics = metrics();

            assert!(
                !reconcile_once_with_events(
                    &config,
                    &rib_tx,
                    &mut fib,
                    &metrics,
                    &status_tx,
                    &event_tx,
                    &mut owned,
                    &mut unresolved,
                    HeldRetry::All,
                    &shutdown,
                )
                .await
            );
            assert_eq!(fib.dump_calls, 0);
            assert_eq!(fib.applied.len(), 0);
            assert_eq!(owned, owned_before);
            assert_eq!(unresolved, unresolved_before);
            assert_eq!(status_rx.borrow().as_ref(), &sentinel);
            for reason in ["send_failed", "reply_dropped", "query_failed", "timeout"] {
                assert_planning_failure_value(&metrics, "general_fib", reason, 0.0);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_after_seal_stops_before_fib_dump_and_publication() {
        let prefix = v4(24);
        let desired = route(prefix, ip("192.0.2.2"));
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(
                                std::slice::from_ref(&desired),
                                max_paths,
                            ),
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
        let desired_fib = fib_route(prefix, ip("192.0.2.2"));
        let sentinel = FibStatusRows::from(vec![status_for_route(
            &desired_fib,
            FibRuntimeState::Installed,
            "last_good".to_string(),
        )]);
        let (status_tx, status_rx) = watch::channel(Arc::new(sentinel.clone()));
        let (event_tx, mut event_rx) = broadcast::channel(16);
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let test_metrics = metrics();

        assert!(
            !reconcile_once_with_events(
                &config(),
                &rib_tx,
                &mut fib,
                &test_metrics,
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );
        assert_eq!(fib.dump_calls, 0);
        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty() && unresolved.routes.is_empty());
        assert_eq!(status_rx.borrow().as_ref(), &sentinel);
        assert!(event_rx.try_recv().is_err());
        assert_planning_failure_value(&test_metrics, "general_fib", "timeout", 1.0);
    }

    #[tokio::test]
    async fn capped_route_churn_allows_exact_repair_and_exact_absence_removal() {
        let repair_prefix = v4(24);
        let remove_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24));
        let desired = route(repair_prefix, ip("192.0.2.2"));
        let version_one = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 1,
        };
        let version_two = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 2,
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: Vec::new(),
                            next_cursor: None,
                            observed_version: version_one,
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let candidate =
                            routes_to_candidates(std::slice::from_ref(&desired), max_paths)
                                .pop()
                                .unwrap();
                        let candidates = prefixes
                            .iter()
                            .map(|prefix| (*prefix == repair_prefix).then(|| candidate.clone()))
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
                            observed_version: version_two,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version_two,
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        let mut capped = table("edge", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(100);
        let config = config_with(vec![capped]);
        let old_repair = fib_route(repair_prefix, ip("192.0.2.1"));
        let old_remove = fib_route(remove_prefix, ip("192.0.2.3"));
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([
                (old_repair.key, old_repair.clone()),
                (old_remove.key, old_remove.clone()),
            ]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        for route in [&old_repair, &old_remove] {
            fib.kernel.routes.insert(
                route.key,
                FibKernelRoute {
                    target: route.target.clone(),
                    protocol: route.protocol,
                },
            );
        }
        let (status_tx, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let mut unresolved = UnresolvedHolds::default();
        assert!(
            reconcile_once_with_events(
                &config,
                &rib_tx,
                &mut fib,
                &metrics(),
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );
        assert!(fib.applied.iter().any(|op| {
            matches!(op, FibOp::Replace { desired, .. } if desired.key.prefix == repair_prefix)
        }));
        assert!(
            fib.applied.iter().any(|op| {
                matches!(op, FibOp::Remove(route) if route.key.prefix == remove_prefix)
            })
        );
    }

    #[tokio::test]
    async fn route_churn_freezes_capped_add_while_uncapped_table_converges() {
        let prefix = v4(24);
        let desired = route(prefix, ip("192.0.2.2"));
        let version_one = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 1,
        };
        let version_two = rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation: 2,
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(
                                std::slice::from_ref(&desired),
                                max_paths,
                            ),
                            next_cursor: None,
                            observed_version: version_one,
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version_two,
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        let mut capped = table("capped", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(100);
        let uncapped = table("uncapped", 1001, 201, &["ipv4_unicast"]);
        let config = config_with(vec![capped, uncapped]);
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let (status_tx, _) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let mut unresolved = UnresolvedHolds::default();
        assert!(
            reconcile_once_with_events(
                &config,
                &rib_tx,
                &mut fib,
                &metrics(),
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );
        assert!(
            fib.applied
                .iter()
                .all(|op| op_route(op).key.table_id != 1000)
        );
        assert!(
            fib.applied
                .iter()
                .any(|op| { matches!(op, FibOp::Add(route) if route.key.table_id == 1001) })
        );
    }

    #[test]
    fn churn_deferred_unresolved_hold_requires_same_kind_and_target() {
        let old = fib_route(v4(24), ip("192.0.2.1"));
        let desired = fib_route(v4(24), ip("192.0.2.2"));
        for kind in [UnresolvedOpKind::Add, UnresolvedOpKind::Replace] {
            let mut unresolved = UnresolvedHolds::default();
            unresolved.routes.insert(
                desired.key,
                UnresolvedHold {
                    route: desired.clone(),
                    op_kind: kind,
                },
            );
            let deferred = BTreeMap::from([(desired.key, (desired.clone(), kind))]);
            refresh_unresolved_holds(
                &mut unresolved,
                &FibPlan::default(),
                &FibIntent::default(),
                &FibOwnedState::default(),
                &deferred,
            );
            assert!(unresolved.routes.contains_key(&desired.key));

            let changed = fib_route(v4(24), ip("192.0.2.3"));
            let deferred = BTreeMap::from([(changed.key, (changed, kind))]);
            refresh_unresolved_holds(
                &mut unresolved,
                &FibPlan::default(),
                &FibIntent::default(),
                &FibOwnedState::default(),
                &deferred,
            );
            assert!(unresolved.routes.is_empty());
        }

        let mut unresolved = unresolved_with(old);
        refresh_unresolved_holds(
            &mut unresolved,
            &FibPlan::default(),
            &FibIntent::default(),
            &FibOwnedState::default(),
            &BTreeMap::new(),
        );
        assert!(unresolved.routes.is_empty(), "withdrawal clears the hold");
    }

    #[test]
    fn unresolved_wake_accepts_new_and_del_containment_but_not_unrelated_or_missing_prefix() {
        let held = unresolved_with(fib_route(v4(24), ip("192.0.2.129")));
        for kind in [KernelRouteEventKind::New, KernelRouteEventKind::Del] {
            let event = drift_event_typed(
                kind,
                9999,
                17,
                Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24))),
                false,
                KernelRouteType::Other,
            );
            assert_eq!(
                matching_unresolved_holds(&event, &held),
                BTreeSet::from([key(v4(24))])
            );
        }

        for prefix in [
            Some(Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, 0),
                24,
            ))),
            Some(v6(64)),
            None,
        ] {
            let event = drift_event(KernelRouteEventKind::New, 1000, 200, prefix, true);
            assert!(matching_unresolved_holds(&event, &held).is_empty());
        }
    }

    #[test]
    fn scoped_link_local_hold_wakes_only_for_matching_oif_or_link_up() {
        let mut route = fib_route(v6(64), ip("fe80::2"));
        route.target = FibRouteTarget::from_set_with_best_hop(
            FibNextHop::scoped(ip("fe80::2"), 7),
            [FibNextHop::scoped(ip("fe80::2"), 7)],
        );
        let held = unresolved_with(route);
        let fe80 = Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            64,
        ));

        // Matching fe80::/64 RTM_NEWROUTE on ifindex 7 wakes the hold.
        let mut matching_route =
            drift_event(KernelRouteEventKind::New, 254, 256, Some(fe80), false);
        matching_route.oif = Some(7);
        assert_eq!(
            matching_unresolved_holds(&matching_route, &held),
            BTreeSet::from([key(v6(64))])
        );

        // fe80::/64 on another interface (ifindex 8) or without oif wakes nothing.
        let mut other_if = matching_route;
        other_if.oif = Some(8);
        assert!(matching_unresolved_holds(&other_if, &held).is_empty());
        let mut missing_oif = matching_route;
        missing_oif.oif = None;
        assert!(matching_unresolved_holds(&missing_oif, &held).is_empty());

        // RTM_DELROUTE on the same interface must not wake a scoped hold on link-down.
        let mut del_same_if = matching_route;
        del_same_if.kind = KernelRouteEventKind::Del;
        assert!(matching_unresolved_holds(&del_same_if, &held).is_empty());

        // LinkUp wakes only for the matching interface, never another interface.
        let link_up_7 = KernelRouteEvent {
            kind: KernelRouteEventKind::LinkUp,
            table_id: 0,
            metric: 0,
            prefix: None,
            oif: Some(7),
            on_link: false,
            protocol: 0,
            route_type: KernelRouteType::Other,
        };
        assert_eq!(
            matching_unresolved_holds(&link_up_7, &held),
            BTreeSet::from([key(v6(64))])
        );
        let link_up_8 = KernelRouteEvent {
            oif: Some(8),
            ..link_up_7
        };
        assert!(matching_unresolved_holds(&link_up_8, &held).is_empty());
    }

    #[test]
    fn drift_del_of_bgp_route_in_configured_table_wakes() {
        let event = drift_event(KernelRouteEventKind::Del, 1000, 200, Some(v4(24)), true);
        assert!(kernel_route_drift_wakes(
            &event,
            &config().tables,
            &FibOwnedState::default(),
        ));
    }

    #[test]
    fn drift_del_outside_configured_and_owned_tables_does_not_wake() {
        // Wrong table id and wrong metric each miss the owned surface.
        for (table_id, metric) in [(999, 200), (1000, 100)] {
            let event = drift_event(KernelRouteEventKind::Del, table_id, metric, None, true);
            assert!(!kernel_route_drift_wakes(
                &event,
                &config().tables,
                &FibOwnedState::default(),
            ));
        }
    }

    #[test]
    fn drift_del_of_foreign_protocol_route_does_not_wake() {
        // Host churn in a configured table: not our protocol, not drift.
        let event = drift_event(KernelRouteEventKind::Del, 1000, 200, Some(v4(24)), false);
        assert!(!kernel_route_drift_wakes(
            &event,
            &config().tables,
            &owned_with(v4(24)),
        ));
    }

    #[test]
    fn drift_del_of_non_unicast_bgp_route_does_not_wake() {
        // This actor only installs `RTN_UNICAST`. A proto-bgp delete of a
        // blackhole or unreachable row in an owned/configured table is not
        // our drift, so neither type may wake the reconciler.
        for route_type in [KernelRouteType::BlackHole, KernelRouteType::Other] {
            let event = drift_event_typed(
                KernelRouteEventKind::Del,
                1000,
                200,
                Some(v4(24)),
                true,
                route_type,
            );
            assert!(!kernel_route_drift_wakes(
                &event,
                &config().tables,
                &owned_with(v4(24)),
            ));
        }
    }

    #[test]
    fn drift_del_in_owned_but_no_longer_configured_table_wakes() {
        // A table removed from config whose withdraw failed stays owned;
        // kernel deletes there must still wake the flush retry.
        let event = drift_event(KernelRouteEventKind::Del, 1000, 200, Some(v4(24)), true);
        assert!(kernel_route_drift_wakes(&event, &[], &owned_with(v4(24))));
    }

    #[test]
    fn drift_new_foreign_route_on_owned_identity_wakes() {
        // `ip route replace` clobbering our row: NEWROUTE, foreign proto,
        // exact owned (table, metric, prefix).
        let event = drift_event(KernelRouteEventKind::New, 1000, 200, Some(v4(24)), false);
        assert!(kernel_route_drift_wakes(
            &event,
            &config().tables,
            &owned_with(v4(24)),
        ));
    }

    #[test]
    fn drift_new_foreign_route_off_owned_identity_does_not_wake() {
        let owned = owned_with(v4(24));
        // Different prefix, different metric, and a missing prefix all
        // miss the owned identity.
        for event in [
            drift_event(KernelRouteEventKind::New, 1000, 200, Some(v4(25)), false),
            drift_event(KernelRouteEventKind::New, 1000, 100, Some(v4(24)), false),
            drift_event(KernelRouteEventKind::New, 1000, 200, None, false),
        ] {
            assert!(!kernel_route_drift_wakes(&event, &config().tables, &owned));
        }
    }

    #[test]
    fn drift_new_own_protocol_route_does_not_wake() {
        // Our own install echo: waking here would re-reconcile after
        // every programming pass.
        let event = drift_event(KernelRouteEventKind::New, 1000, 200, Some(v4(24)), true);
        assert!(!kernel_route_drift_wakes(
            &event,
            &config().tables,
            &owned_with(v4(24)),
        ));
    }

    #[test]
    fn drift_new_on_link_route_wakes_only_for_an_owned_next_hop_in_it() {
        let owned = owned_with(v4(24)); // via 192.0.2.1
        let nothing_owned = FibOwnedState::default();
        let subnet =
            |a, b, c, len| Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, 0), len)));
        let event = |prefix| KernelRouteEvent {
            oif: Some(7),
            on_link: true,
            ..drift_event(KernelRouteEventKind::New, 254, 0, prefix, false)
        };
        let back = event(subnet(192, 0, 2, 24));
        let wakes = |event, owned| kernel_route_drift_wakes(&event, &config().tables, owned);
        assert!(wakes(back, &owned));
        assert!(!wakes(back, &nothing_owned));
        for (link, expected) in [(7, true), (8, false)] {
            let mut bound = fib_route(v4(24), ip("10.255.0.9"));
            bound.set_target(FibRouteTarget::from_next_hops([FibNextHop::scoped(
                ip("10.255.0.9"),
                link,
            )]));
            let mut owned = FibOwnedState::default();
            owned.routes.insert(bound.key, bound);
            assert_eq!(
                kernel_route_drift_wakes(&back, &config().tables, &owned),
                expected
            );
        }
        // A container bridge, an IPv6 subnet and a message without a prefix.
        for prefix in [subnet(172, 17, 0, 16), Some(v6(64)), None] {
            assert!(!wakes(event(prefix), &owned));
        }
        for other in [
            // An IGP route that covers the next hop cannot resolve it.
            KernelRouteEvent {
                on_link: false,
                ..back
            },
            // The address and broadcast routes of the same interface.
            KernelRouteEvent {
                route_type: KernelRouteType::Other,
                ..back
            },
            KernelRouteEvent {
                kind: KernelRouteEventKind::Del,
                ..back
            },
        ] {
            assert!(!wakes(other, &owned));
        }
    }

    #[test]
    fn drift_link_up_wakes_only_for_matching_scoped_link_local_route() {
        let mut scoped = fib_route(v4(24), ip("fe80::2"));
        scoped.target = FibRouteTarget::from_set_with_best_hop(
            FibNextHop::scoped(ip("fe80::2"), 7),
            [FibNextHop::scoped(ip("fe80::2"), 7)],
        );
        let mut owned_scoped = FibOwnedState::default();
        owned_scoped.routes.insert(scoped.key, scoped);

        let link_up = |oif| KernelRouteEvent {
            kind: KernelRouteEventKind::LinkUp,
            table_id: 0,
            metric: 0,
            prefix: None,
            oif,
            on_link: false,
            protocol: 0,
            route_type: KernelRouteType::Other,
        };

        assert!(kernel_route_drift_wakes(
            &link_up(Some(7)),
            &config().tables,
            &owned_scoped,
        ));
        assert!(!kernel_route_drift_wakes(
            &link_up(Some(8)),
            &config().tables,
            &owned_scoped,
        ));
        assert!(!kernel_route_drift_wakes(
            &link_up(None),
            &config().tables,
            &owned_scoped,
        ));
        assert!(!kernel_route_drift_wakes(
            &link_up(Some(7)),
            &config().tables,
            &owned_with(v4(24)),
        ));
    }

    /// Linux can have the new row of a write without an answer, so the next hop
    /// of that row counts as well as the recorded one.
    #[test]
    fn drift_wakes_for_the_next_hop_of_an_unconfirmed_replacement() {
        let event = |kind, prefix| KernelRouteEvent {
            oif: Some(7),
            on_link: kind == KernelRouteEventKind::New,
            ..drift_event(kind, 254, 0, prefix, false)
        };
        let subnet = Some(Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(198, 51, 100, 0),
            24,
        )));
        let scoped = FibNextHop::scoped(ip("fe80::2"), 7);
        for (event, target) in [
            (
                event(KernelRouteEventKind::New, subnet),
                fib_route(v4(24), ip("198.51.100.1")).target.clone(),
            ),
            (
                event(KernelRouteEventKind::LinkUp, None),
                FibRouteTarget::from_set_with_best_hop(scoped, [scoped]),
            ),
        ] {
            let mut owned = owned_with(v4(24)); // via 192.0.2.1
            assert!(!kernel_route_drift_wakes(&event, &config().tables, &owned));
            let mut replacement = owned.routes.values().next().unwrap().clone();
            replacement.target = target;
            owned.in_flight.insert(replacement.key, replacement);
            assert!(
                kernel_route_drift_wakes(&event, &config().tables, &owned),
                "{event:?}"
            );
        }
    }

    #[tokio::test]
    async fn kernel_drift_event_wakes_actor_before_periodic_interval() {
        let (rib_tx, query_count, _candidates_tx) =
            rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let (drift_tx, drift_rx) = mpsc::channel(64);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            FakeFib {
                kernel_events: Some(drift_rx),
                ..FakeFib::default()
            },
            metrics(),
            status_tx,
            event_tx,
            shutdown.clone(),
            None,
        );

        tokio::task::yield_now().await;
        for _ in 0..20 {
            if query_count.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(query_count.load(Ordering::SeqCst), 1);

        // A burst of qualifying kernel deletes coalesces into one
        // reconcile after the debounce window — no 30 s wait.
        for _ in 0..5 {
            drift_tx
                .send(drift_event(
                    KernelRouteEventKind::Del,
                    1000,
                    200,
                    Some(v4(24)),
                    true,
                ))
                .await
                .unwrap();
        }
        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE + Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(query_count.load(Ordering::SeqCst), 2);

        // A non-qualifying event (foreign protocol delete) does not wake.
        drift_tx
            .send(drift_event(
                KernelRouteEventKind::Del,
                1000,
                200,
                Some(v4(24)),
                false,
            ))
            .await
            .unwrap();
        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE + Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(query_count.load(Ordering::SeqCst), 2);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn route_event_debounce_waits_after_idle() {
        let (rib_tx, query_count, candidates_tx) =
            rib_with_events(vec![route(v4(24), ip("192.0.2.1"))]);
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            FakeFib::default(),
            metrics(),
            status_tx,
            event_tx,
            shutdown.clone(),
            None,
        );

        tokio::task::yield_now().await;
        for _ in 0..20 {
            if candidates_tx.receiver_count() > 0 && query_count.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(query_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            candidates_tx.receiver_count(),
            1,
            "FIB actor subscribed to install-candidate changes"
        );

        tokio::time::sleep(ROUTE_EVENT_DEBOUNCE + Duration::from_millis(50)).await;
        candidates_tx.send(Some(v4(24))).unwrap();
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
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn foreign_kernel_row_prevents_install() {
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            key(v4(24)),
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.99")),
                protocol: 4,
            },
        );
        let mut owned = FibOwnedState::default();
        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
    }

    #[tokio::test]
    async fn preexisting_bgp_kernel_row_is_foreign_without_owned_state() {
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            key(v4(24)),
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.1")),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState::default();

        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
    }

    #[tokio::test]
    async fn failed_install_is_visible_in_status() {
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Other("permission denied".to_string())],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();

        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Failed);
        assert!(statuses[0].reason.contains("install_failed"));
    }

    #[tokio::test]
    async fn unresolved_add_is_held_skipped_until_retry_and_recovers() {
        let registry = Registry::new();
        let metrics = BgpMetrics::with_registry(registry.clone());
        let prefix = v4(24);
        let desired = route(prefix, ip("192.0.2.1"));
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();

        let (statuses, events) = reconcile_for_test_with_holds(
            vec![desired],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert_eq!(fib.applied.len(), 1);
        assert!(owned.routes.is_empty());
        assert_eq!(unresolved.routes.len(), 1);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Unresolved);
        assert_eq!(statuses[0].reason, "next_hop_unresolved");
        assert_eq!(events.len(), 0);
        assert_eq!(
            metric_value_bits(&registry, "bgp_fib_routes_unresolved"),
            1.0_f64.to_bits()
        );

        let metadata_update = route_from_peer(
            prefix,
            ip("192.0.2.1"),
            RouteOrigin::Ibgp,
            42,
            ip("198.51.100.9"),
        );
        let (statuses, events) = reconcile_for_test_with_holds(
            vec![metadata_update.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert_eq!(fib.applied.len(), 1, "ordinary RIB pass must skip hold");
        assert_eq!(statuses[0].state, FibRuntimeState::Unresolved);
        assert_eq!(statuses[0].peer, Some(ip("198.51.100.9")));
        assert_eq!(events.len(), 0);

        fib.fail_apply.push(FibApplyError::Unresolved);
        let (statuses, events) = reconcile_for_test_with_holds(
            vec![metadata_update.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &metrics,
        )
        .await;
        assert_eq!(fib.applied.len(), 2);
        assert_eq!(statuses[0].state, FibRuntimeState::Unresolved);
        assert!(
            events.is_empty(),
            "repeated unresolved must not emit Failed"
        );
        assert_eq!(
            metric_value_bits(&registry, "bgp_fib_routes_unresolved"),
            1.0_f64.to_bits()
        );

        let (statuses, events) = reconcile_for_test_with_holds(
            vec![metadata_update],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &metrics,
        )
        .await;
        assert_eq!(fib.applied.len(), 3);
        assert!(unresolved.routes.is_empty());
        assert_eq!(owned.routes.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FibRuntimeEventKind::Installed);
        assert_eq!(
            metric_value_bits(&registry, "bgp_fib_routes_unresolved"),
            0.0_f64.to_bits()
        );
    }

    #[tokio::test]
    async fn shutdown_clears_unresolved_gauge() {
        let registry = Registry::new();
        let metrics = BgpMetrics::with_registry(registry.clone());
        let desired = route(v4(24), ip("192.0.2.1"));
        let (rib_tx, _count, _candidates) = rib_with_events(vec![desired]);
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            FakeFib {
                fail_apply: vec![FibApplyError::Unresolved],
                ..FakeFib::default()
            },
            metrics,
            status_tx,
            event_tx,
            shutdown,
            None,
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx
                .borrow()
                .iter()
                .all(|status| status.state != FibRuntimeState::Unresolved)
            {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(
            metric_value_bits(&registry, "bgp_fib_routes_unresolved"),
            1.0_f64.to_bits()
        );

        handle.shutdown().await;

        assert_eq!(
            metric_value_bits(&registry, "bgp_fib_routes_unresolved"),
            0.0_f64.to_bits()
        );
    }

    #[tokio::test]
    async fn unresolved_hold_clears_on_target_change_and_withdrawal() {
        let metrics = metrics();
        let prefix = v4(24);
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();

        reconcile_for_test_with_holds(
            vec![route(prefix, ip("192.0.2.1"))],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        let (statuses, _) = reconcile_for_test_with_holds(
            vec![route(prefix, ip("192.0.2.2"))],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert_eq!(
            fib.applied.len(),
            2,
            "changed target must apply immediately"
        );
        assert!(unresolved.routes.is_empty());
        assert_eq!(statuses[0].next_hop, Some(ip("192.0.2.2")));

        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        reconcile_for_test_with_holds(
            vec![route(prefix, ip("192.0.2.1"))],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        let (statuses, _) = reconcile_for_test_with_holds(
            Vec::new(),
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert!(unresolved.routes.is_empty());
        assert_eq!(statuses.len(), 0);
        assert_eq!(fib.applied.len(), 1, "withdrawal needs no kernel delete");
    }

    #[tokio::test]
    async fn unresolved_replace_surfaces_desired_only_and_preserves_owned_until_recovery() {
        let metrics = metrics();
        let prefix = v4(24);
        let old = route(prefix, ip("192.0.2.1"));
        let desired = route(prefix, ip("192.0.2.2"));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();

        reconcile_for_test_with_holds(
            vec![old],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        fib.fail_apply.push(FibApplyError::Unresolved);
        let (statuses, events) = reconcile_for_test_with_holds(
            vec![desired.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert_eq!(owned.routes[&key(prefix)].target.primary(), ip("192.0.2.1"));
        assert_eq!(
            fib.kernel.routes[&key(prefix)].target.primary(),
            ip("192.0.2.1")
        );
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Unresolved);
        assert_eq!(statuses[0].next_hop, Some(ip("192.0.2.2")));
        assert_eq!(events.len(), 0);

        let (statuses, events) = reconcile_for_test_with_holds(
            vec![desired],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &metrics,
        )
        .await;
        assert_eq!(owned.routes[&key(prefix)].target.primary(), ip("192.0.2.2"));
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(events.len(), 1);
    }

    #[tokio::test]
    async fn unresolved_retry_becoming_ordinary_failure_drops_hold_and_reports_failed() {
        let metrics = metrics();
        let desired = route(v4(24), ip("192.0.2.1"));
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        reconcile_for_test_with_holds(
            vec![desired.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;

        fib.fail_apply
            .push(FibApplyError::Other("permission denied".to_string()));
        let (statuses, events) = reconcile_for_test_with_holds(
            vec![desired],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &metrics,
        )
        .await;

        assert!(unresolved.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Failed);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FibRuntimeEventKind::Failed);
    }

    #[tokio::test]
    async fn unresolved_replace_to_add_transition_retries_without_waiting() {
        let metrics = metrics();
        let prefix = v4(24);
        let old = route(prefix, ip("192.0.2.1"));
        let desired = route(prefix, ip("192.0.2.2"));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        reconcile_for_test_with_holds(
            vec![old],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        fib.fail_apply.push(FibApplyError::Unresolved);
        reconcile_for_test_with_holds(
            vec![desired.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert_eq!(
            unresolved.routes[&key(prefix)].op_kind,
            UnresolvedOpKind::Replace
        );

        fib.kernel.routes.remove(&key(prefix));
        let (statuses, _) = reconcile_for_test_with_holds(
            vec![desired],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert!(unresolved.routes.is_empty());
        assert_eq!(statuses[0].state, FibRuntimeState::Installed);
        assert_eq!(owned.routes[&key(prefix)].target.primary(), ip("192.0.2.2"));
    }

    #[tokio::test]
    async fn foreign_row_appearance_clears_unresolved_add_hold() {
        let metrics = metrics();
        let prefix = v4(24);
        let desired = route(prefix, ip("192.0.2.1"));
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        reconcile_for_test_with_holds(
            vec![desired.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        fib.kernel.routes.insert(
            key(prefix),
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.99")),
                protocol: 4,
            },
        );
        let (statuses, _) = reconcile_for_test_with_holds(
            vec![desired],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        assert!(unresolved.routes.is_empty());
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
    }

    #[tokio::test]
    async fn empty_table_set_clears_nonpersisted_unresolved_holds() {
        let metrics = metrics();
        let route = fib_route(v4(24), ip("192.0.2.1"));
        let mut unresolved = unresolved_with(route);
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let (status_tx, status_rx) =
            watch::channel(Arc::new(FibStatusRows::from(vec![status_for_route(
                &unresolved.routes[&key(v4(24))].route,
                FibRuntimeState::Unresolved,
                "next_hop_unresolved".to_string(),
            )])));
        let (event_tx, _) = broadcast::channel(16);

        let reached_apply = reconcile_once_with_events(
            &config_with(Vec::new()),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &CancellationToken::new(),
        )
        .await;

        assert!(reached_apply);
        assert!(unresolved.routes.is_empty());
        assert!(status_rx.borrow().is_empty());
        assert_eq!(fib.applied.len(), 0);
    }

    #[tokio::test]
    async fn preplan_dump_failure_retains_unresolved_hold() {
        let metrics = metrics();
        let desired = route(v4(24), ip("192.0.2.1"));
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Unresolved],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        reconcile_for_test_with_holds(
            vec![desired.clone()],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &metrics,
        )
        .await;
        let held = unresolved.clone();
        fib.fail_dump = Some("netlink unavailable".to_string());

        reconcile_for_test_with_holds(
            vec![desired],
            &mut fib,
            &mut owned,
            &mut unresolved,
            HeldRetry::All,
            &metrics,
        )
        .await;

        assert_eq!(unresolved, held);
        assert_eq!(fib.applied.len(), 1);
    }

    #[test]
    fn a_missing_capability_is_found_without_a_route() {
        let status = |caps: &str| format!("Name:\tx\nCapPrm:\t0000000000001000\nCapEff:\t{caps}\n");
        assert!(lacks_net_admin(&status("0000000000000400")));
        assert!(!lacks_net_admin(&status("0000000000001400")));
        assert!(!lacks_net_admin("Name:\tx\n"));
    }

    /// Without a table there is nothing that cannot be installed.
    #[tokio::test]
    async fn the_startup_error_is_shown_only_while_tables_are_configured() {
        let accepted = |tables: &str| {
            let global = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                          [global.telemetry]\nprometheus_addr = \"127.0.0.1:9179\"\n\
                          log_format = \"json\"\n";
            AcceptedConfigSnapshot::from_config_for_test(
                toml::from_str(&format!("{global}{tables}")).unwrap(),
            )
        };
        let table = "[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n";
        let gate = DaemonGate::new();
        let (config, seen) = watch::channel(accepted(table));
        let task = tokio::spawn(watch_tables_error(gate.clone(), "why".to_string(), seen));
        for (tables, expected) in [(table, Some("why")), ("", None), (table, Some("why"))] {
            config.send_replace(accepted(tables));
            tokio::time::timeout(Duration::from_secs(5), async {
                while gate.fib_tables_error().as_deref() != expected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        drop(config);
        task.await.unwrap();
    }

    /// The row another program changed is named once, with both next hops.
    #[tokio::test]
    async fn a_changed_row_warns_once_with_both_next_hops() {
        let (log, _guard) = crate::test_support::capture_json_log();
        let mut owned = one_owned_route();
        let key = *owned.routes.keys().next().unwrap();
        let ours = owned.routes[&key].target.primary();
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            key,
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.99")),
                protocol: 186,
            },
        );
        let mut unresolved = UnresolvedHolds::default();
        for _ in 0..2 {
            reconcile_for_test_with_holds(
                vec![route(key.prefix, ours)],
                &mut fib,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &metrics(),
            )
            .await;
        }
        let warned: Vec<_> = crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| row["level"] == "WARN")
            .collect();
        assert_eq!(warned.len(), 1, "{warned:?}");
        let fields = &warned[0]["fields"];
        assert_eq!(fields["our_next_hop"], ours.to_string());
        assert_eq!(fields["kernel_next_hop"], "192.0.2.99");
        assert_eq!(fields["routes"], 1);
    }

    /// One cause fails a whole plan: one line for each action, while the
    /// route states and the metric name every route.
    #[tokio::test]
    async fn failed_plan_warns_once_per_action() {
        let (log, _guard) = crate::test_support::capture_json_log();
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Other("permission denied".to_string()); 5],
            ..FakeFib::default()
        };
        let routes = (24..29)
            .map(|len| route(v4(len), ip("192.0.2.1")))
            .collect();
        let statuses = reconcile_for_test(routes, &mut fib, &mut FibOwnedState::default()).await;
        assert_eq!(statuses.len(), 5);
        let warned: Vec<_> = crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| row["fields"]["message"] == "failed to apply general FIB route op")
            .map(|row| row["fields"]["routes"].as_u64())
            .collect();
        assert_eq!(warned, [Some(5)]);
    }

    /// A full table must not write a line per route: the journal drops what
    /// comes after its limit, also from other parts of the daemon.
    #[tokio::test]
    async fn a_pass_writes_one_info_line_for_thousands_of_routes() {
        let routes = |count: u32, next_hop: &str| {
            let prefix = |n| {
                Prefix::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::from(0x0a00_0000_u32 + (n << 8)),
                    24,
                ))
            };
            (0..count)
                .map(|n| route(prefix(n), ip(next_hop)))
                .collect::<Vec<_>>()
        };
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let event = || HeldRetry::Keys(BTreeSet::new());
        for (bests, retry, name, changed) in [
            (
                routes(3_000, "192.0.2.1"),
                HeldRetry::None,
                "installed",
                3_000,
            ),
            (routes(3_000, "192.0.2.2"), event(), "replaced", 3_000),
            (routes(2_990, "192.0.2.2"), event(), "", 0),
            (routes(2_980, "192.0.2.2"), HeldRetry::All, "removed", 10),
            (routes(2_980, "192.0.2.2"), HeldRetry::All, "", 0),
            (Vec::new(), HeldRetry::All, "removed", 2_980),
        ] {
            let (log, _guard) = crate::test_support::capture_json_log();
            reconcile_for_test_with_holds(
                bests,
                &mut fib,
                &mut owned,
                &mut UnresolvedHolds::default(),
                retry,
                &metrics(),
            )
            .await;
            let rows = crate::test_support::json_log_rows(&log);
            assert_eq!(rows.len(), usize::from(changed != 0), "{:?}", rows.first());
            for row in rows {
                let fields = &row["fields"];
                assert_eq!(row["level"], "INFO");
                assert_eq!(fields["message"], "changed general FIB routes");
                assert_eq!(
                    (&fields["table_id"], &fields["family"]),
                    (&1000.into(), &"ipv4".into())
                );
                for kind in ["installed", "replaced", "removed", "released", "refreshed"] {
                    let expected = if kind == name { changed } else { 0 };
                    assert_eq!(fields[kind], expected, "{kind}");
                }
            }
        }
    }

    /// One cause can keep every route at a stop or exclude every saved one.
    #[tokio::test]
    async fn drain_and_load_warn_once_for_all_routes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut cfg = config();
        cfg.owned_state_path = Some(path.clone());
        let mut owned = one_owned_route();
        for len in 25..29 {
            let row = fib_route(v4(len), ip("192.0.2.1"));
            owned.routes.insert(row.key, row);
        }
        write_owned_state(&path, &cfg.tables, &owned).unwrap();
        let mut fib = installed_fib(&owned);
        fib.fail_apply = vec![FibApplyError::Other("permission denied".into()); 5];
        let (log, _guard) = crate::test_support::capture_json_log();
        let (status_tx, _status) = watch::channel(Arc::new(FibStatusRows::default()));
        let mut draining = owned.clone();
        let unsaved = config();
        drain_owned(&unsaved, &mut fib, &metrics(), &status_tx, &mut draining).await;
        assert_eq!(draining.routes.len(), 5);
        cfg.tables[0].table_id += 1;
        assert!(load_owned_state(&cfg).routes.is_empty());
        let rows = crate::test_support::json_log_rows(&log);
        for message in [
            "failed to drain general FIB route",
            "skipping general FIB owned-state routes outside the signature-matched table set",
        ] {
            let counts: Vec<_> = rows
                .iter()
                .filter(|row| row["fields"]["message"] == message)
                .map(|row| row["fields"]["routes"].as_u64())
                .collect();
            assert_eq!(counts, [Some(5)], "{message}");
        }
    }

    /// The delete without an answer ends the drain. Its cause must not hide
    /// behind the first refusal.
    #[tokio::test]
    async fn drain_reports_the_unconfirmed_removal_on_its_own() {
        let mut owned = one_owned_route();
        for len in 25..27 {
            let row = fib_route(v4(len), ip("192.0.2.1"));
            owned.routes.insert(row.key, row);
        }
        let mut fib = installed_fib(&owned);
        // Taken from the end.
        fib.fail_apply = vec![
            FibApplyError::Unknown("lost reply".into()),
            FibApplyError::Other("refused".into()),
        ];
        let (log, _guard) = crate::test_support::capture_json_log();
        let (status_tx, _status) = watch::channel(Arc::new(FibStatusRows::default()));
        drain_owned(&config(), &mut fib, &metrics(), &status_tx, &mut owned).await;
        assert_eq!((owned.routes.len(), fib.applied.len()), (3, 2));
        let rows = crate::test_support::json_log_rows(&log);
        for (message, len, routes, cause) in [
            ("failed to drain general FIB route", 24, Some(1), "refused"),
            (
                "general FIB route removal was not confirmed; stopping the shutdown drain",
                25,
                None,
                "lost reply",
            ),
        ] {
            let lines: Vec<_> = rows
                .iter()
                .map(|row| &row["fields"])
                .filter(|fields| fields["message"] == message)
                .collect();
            assert_eq!(lines.len(), 1, "{message}");
            assert_eq!(lines[0]["prefix"], v4(len).to_string());
            assert_eq!(lines[0]["routes"].as_u64(), routes);
            assert!(lines[0]["error"].as_str().unwrap().contains(cause));
        }
    }

    #[tokio::test]
    async fn failed_install_publishes_dataplane_route_event() {
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Other("permission denied".to_string())],
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();

        let (_statuses, events) = reconcile_for_test_with_events(
            vec![route(v4(24), ip("192.0.2.1"))],
            &mut fib,
            &mut owned,
        )
        .await;

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FibRuntimeEventKind::Failed);
        assert_eq!(events[0].prefix, v4(24));
        assert_eq!(events[0].reason, "install_failed:permission denied");
    }

    #[tokio::test]
    async fn dump_failure_reports_failed_status_for_desired_routes_with_empty_owned() {
        // First reconcile: owned is empty. A dump failure must still
        // surface the promised `dump_failed:*` per-route status for the
        // desired route rather than leaving `ListFibRoutes` empty.
        let mut fib = FakeFib {
            fail_dump: Some("netlink unavailable".to_string()),
            ..FakeFib::default()
        };
        let mut owned = FibOwnedState::default();

        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Failed);
        assert!(statuses[0].reason.starts_with("dump_failed:"));
        assert!(owned.routes.is_empty());
    }

    #[tokio::test]
    async fn rib_query_failure_preserves_last_good_status() {
        let (rib_tx, rib_rx) = mpsc::channel(1);
        drop(rib_rx);
        let mut fib = FakeFib::default();
        let existing = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let existing_key = existing.key;
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(existing_key, existing)]),
            ..Default::default()
        };
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));

        reconcile_once(
            &config(),
            &rib_tx,
            &mut fib,
            &metrics(),
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;

        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 0);
        assert!(fib.applied.is_empty(), "failed query must not reach apply");
        assert!(owned.routes.contains_key(&existing_key));
    }

    #[tokio::test]
    async fn failed_replace_does_not_emit_duplicate_installed_status() {
        let prefix = v4(24);
        let previous = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib {
            fail_apply: vec![FibApplyError::Other("replace rejected".to_string())],
            ..FakeFib::default()
        };
        fib.kernel.routes.insert(
            previous.key,
            FibKernelRoute {
                target: previous.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(previous.key, previous)]),
            ..Default::default()
        };

        let statuses =
            reconcile_for_test(vec![route(prefix, ip("192.0.2.2"))], &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Failed);
        assert!(statuses[0].reason.contains("replace_failed"));
    }

    #[tokio::test]
    async fn drifted_owned_route_does_not_emit_duplicate_installed_status() {
        let prefix = v4(24);
        let owned_route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            owned_route.key,
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.99")),
                protocol: 4,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(owned_route.key, owned_route)]),
            ..Default::default()
        };

        let statuses =
            reconcile_for_test(vec![route(prefix, ip("192.0.2.1"))], &mut fib, &mut owned).await;

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "owned_route_drifted");
        assert!(owned.routes.is_empty());
    }

    #[tokio::test]
    async fn owned_route_missing_from_desired_is_removed() {
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: route.target.clone(),
                protocol: route.protocol,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route)]),
            ..Default::default()
        };

        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;

        assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(_)]));
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 0);
    }

    #[tokio::test]
    async fn successful_withdraw_publishes_dataplane_route_event() {
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: route.target.clone(),
                protocol: route.protocol,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route)]),
            ..Default::default()
        };

        let (_statuses, events) =
            reconcile_for_test_with_events(Vec::new(), &mut fib, &mut owned).await;

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, FibRuntimeEventKind::Withdrawn);
        assert_eq!(events[0].prefix, prefix);
        assert_eq!(events[0].reason, "withdrawn");
    }

    #[tokio::test]
    async fn drifted_owned_route_missing_from_desired_is_preserved_and_forgotten() {
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.99")),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route)]),
            ..Default::default()
        };

        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "owned_route_drifted");
    }

    #[tokio::test(start_paused = true)]
    async fn withdrawal_retry_failure_keeps_the_receipt() {
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        fib.omit_once.insert(key(v4(24)));
        fib.fail_retry = Some("interrupted");
        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert_eq!(statuses[0].reason.as_str(), "dump_failed:interrupted");
        assert!(owned.routes.contains_key(&key(v4(24))));
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert!(owned.routes.is_empty() && fib.kernel.routes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn missing_withdrawals_share_reads_without_delaying_healthy_changes() {
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        for index in 0..10_000u32 {
            let prefix = Prefix::V4(Ipv4Prefix::new(
                std::net::Ipv4Addr::from(0x0a00_0000 + index),
                32,
            ));
            let row = fib_route(prefix, ip("192.0.2.1"));
            owned.routes.insert(row.key, row);
        }
        let start = tokio::time::Instant::now();
        fib.on_apply = Some(Box::new(move |_| {
            assert!(start.elapsed() < MISSED_READ_PAUSE);
        }));
        reconcile_for_test(vec![route(v4(25), ip("192.0.2.2"))], &mut fib, &mut owned).await;
        assert_eq!(fib.dump_calls, MAX_MISSED_READS);
        assert!(matches!(
            fib.applied.as_slice(),
            [FibOp::Remove(_), FibOp::Add(_)]
        ));
        assert_eq!(
            owned.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(25))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn withdrawal_rechecks_a_skipped_owned_row() {
        let mut owned = one_owned_route();
        let mut fib = installed_fib(&owned);
        fib.omit_once.insert(key(v4(24)));
        reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;
        assert_eq!(fib.dump_calls, 2);
        assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(_)]));
        assert!(owned.routes.is_empty() && fib.kernel.routes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn missing_kernel_route_on_remove_still_advances_owned_state() {
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route)]),
            ..Default::default()
        };

        let statuses = reconcile_for_test(Vec::new(), &mut fib, &mut owned).await;

        assert_eq!(fib.applied, [] as [FibOp; 0]);
        assert_eq!(fib.dump_calls, MAX_MISSED_READS);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 0);
    }

    #[tokio::test]
    async fn shutdown_drain_removes_owned_rows_and_clears_status() {
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: route.target.clone(),
                protocol: route.protocol,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route)]),
            ..Default::default()
        };
        let (status_tx, status_rx) =
            watch::channel(Arc::new(FibStatusRows::from(vec![FibRuntimeStatus::new(
                prefix,
                FibStatusValue {
                    table_name: "edge".into(),
                    protocol: DEFAULT_FIB_PROTOCOL,
                    table_id: 1000,
                    metric: 200,
                    next_hop: Some(ip("192.0.2.1")),
                    next_hops: FibNextHops::Single(ip("192.0.2.1")),
                    peer: Some(ip("198.51.100.1")),
                    peer_scope: AspaContextId::DEFAULT,
                    state: FibRuntimeState::Installed,
                    reason: "owned".into(),
                    sampling: None,
                    detail: None,
                },
            )])));

        drain_owned(&config(), &mut fib, &metrics(), &status_tx, &mut owned).await;

        assert!(owned.routes.is_empty());
        assert!(status_rx.borrow().is_empty());
    }

    /// A dump can leave out a live row. At shutdown that row must be deleted
    /// anyway or stay in the receipt, or no later start can remove it.
    #[tokio::test]
    async fn shutdown_dump_that_leaves_out_a_route_does_not_strand_it() {
        let owned_route = fib_route(v4(24), ip("192.0.2.1"));
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            owned_route.key,
            FibKernelRoute {
                target: owned_route.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        fib.omit_once.insert(owned_route.key);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(owned_route.key, owned_route.clone())]),
            ..Default::default()
        };
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));

        drain_owned(&config(), &mut fib, &metrics(), &status_tx, &mut owned).await;

        assert!(
            fib.kernel.routes.is_empty() || owned.routes.contains_key(&owned_route.key),
            "the route stays in the kernel and the next start has no record of it"
        );
    }

    /// A crash left a change without an answer. The kernel has the new value,
    /// but the first read leaves it out. Ownership of the new value must not
    /// end on that read.
    #[tokio::test]
    async fn unanswered_change_left_out_of_one_dump_is_read_again() {
        let old = fib_route(v4(24), ip("192.0.2.1"));
        let new = fib_route(v4(24), ip("192.0.2.2"));
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            new.key,
            FibKernelRoute {
                target: new.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        fib.omit_once.insert(new.key);
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(old.key, old)]),
            in_flight: BTreeMap::from([(new.key, new.clone())]),
            ..Default::default()
        };
        let config = config();
        let (snapshot, _) =
            dump_until_settled(&mut fib, &config.tables, &owned, &FibIntent::default())
                .await
                .unwrap();
        assert!(snapshot.contains_owned(&snapshot.routes[&new.key], &new));

        fib.omit_once.insert(new.key);
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        drain_owned(&config, &mut fib, &metrics(), &status_tx, &mut owned).await;
        assert!(fib.kernel.routes.is_empty());
        assert!(owned.routes.is_empty() && owned.in_flight.is_empty());
    }

    /// Another program deletes the row of a capped table while the RIB
    /// changes, so the repair waits for the next pass. Until then the row is
    /// not installed, and the dump of this pass shows it.
    #[tokio::test]
    async fn missing_route_with_a_deferred_repair_is_not_reported_installed() {
        let prefix = v4(24);
        let desired = route(prefix, ip("192.0.2.1"));
        let version = |generation| rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation,
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(
                                std::slice::from_ref(&desired),
                                max_paths,
                            ),
                            next_cursor: None,
                            observed_version: version(1),
                        }));
                    }
                    RibUpdate::QueryDataplaneVersions { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::DataplaneVersions {
                            routes: version(2),
                            peer_groups: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    _ => {}
                }
            }
        });
        let mut capped = table("edge", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(100);
        let owned_route = fib_route(prefix, ip("192.0.2.1"));
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(owned_route.key, owned_route)]),
            ..Default::default()
        };
        let mut fib = FakeFib::default();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        reconcile_once(
            &config_with(vec![capped]),
            &rib_tx,
            &mut fib,
            &metrics(),
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;

        assert!(fib.applied.is_empty(), "the repair is deferred");
        assert!(fib.kernel.routes.is_empty());
        let statuses = status_rx.borrow().clone();
        assert!(
            statuses
                .iter()
                .all(|status| status.state != FibRuntimeState::Installed),
            "{statuses:?}"
        );
    }

    #[tokio::test]
    async fn shutdown_drain_keeps_the_record_of_a_missing_kernel_route() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route)]),
            ..Default::default()
        };
        persist_owned_state(&config, &owned, &metrics()).unwrap();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));

        drain_owned(&config, &mut fib, &metrics(), &status_tx, &mut owned).await;

        assert_eq!(fib.dump_calls, MAX_MISSED_READS);
        // Protocol, metric and gateway do not name one row: Linux would also
        // take another program's nexthop-object or multipath route.
        assert!(
            fib.applied.is_empty(),
            "a row no read showed is not deleted"
        );
        assert_eq!(owned.routes.len(), 1);
        // The next start confirms absence and drops the record without a delete.
        let mut restarted = load_owned_state(&config);
        assert_eq!(restarted.routes, owned.routes);
        reconcile_config_for_test(
            config,
            rib_with_routes(Vec::new()),
            &mut fib,
            &mut restarted,
        )
        .await;
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        assert_eq!(fib.dump_calls, 2 * MAX_MISSED_READS);
        assert!(restarted.routes.is_empty());
    }

    #[tokio::test]
    async fn shutdown_drain_writes_an_owed_record_without_other_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut owned = one_owned_route();
        owned.receipt_pending = true;
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        drain_owned(
            &config,
            &mut FakeFib::default(),
            &metrics(),
            &status_tx,
            &mut owned,
        )
        .await;
        assert!(!owned.receipt_pending);
        assert_eq!(load_owned_state(&config).routes, owned.routes);
    }

    /// The last withdrawal was confirmed, but its record was not saved. A
    /// failed read at the stop must not leave the old claim on disk.
    #[tokio::test]
    async fn shutdown_drain_writes_an_owed_record_when_its_read_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut config = config();
        config.owned_state_path = Some(path.clone());
        write_owned_state(&path, &config.tables, &one_owned_route()).unwrap();
        let mut owned = FibOwnedState {
            receipt_pending: true,
            ..Default::default()
        };
        let mut fib = FakeFib {
            fail_dump: Some("netlink unavailable".into()),
            ..FakeFib::default()
        };
        let (status_tx, _status) = watch::channel(Arc::new(FibStatusRows::default()));
        drain_owned(&config, &mut fib, &metrics(), &status_tx, &mut owned).await;
        assert!(load_owned_state(&config).routes.is_empty());
        assert!(!owned.receipt_pending);
    }

    #[tokio::test]
    async fn shutdown_drain_preserves_drifted_bgp_route() {
        let prefix = v4(24);
        let route = FibRoute::new(
            key(prefix),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            route.key,
            FibKernelRoute {
                target: FibRouteTarget::single(ip("192.0.2.99")),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let (status_tx, status_rx) =
            watch::channel(Arc::new(FibStatusRows::from(vec![FibRuntimeStatus::new(
                prefix,
                FibStatusValue {
                    table_name: "edge".into(),
                    protocol: DEFAULT_FIB_PROTOCOL,
                    table_id: 1000,
                    metric: 200,
                    next_hop: Some(ip("192.0.2.1")),
                    next_hops: FibNextHops::Single(ip("192.0.2.1")),
                    peer: Some(ip("198.51.100.1")),
                    peer_scope: AspaContextId::DEFAULT,
                    state: FibRuntimeState::Installed,
                    reason: "owned".into(),
                    sampling: None,
                    detail: None,
                },
            )])));

        drain_owned(&config(), &mut fib, &metrics(), &status_tx, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert_eq!(owned.routes.len(), 1, "a stop does not decide");
        assert!(status_rx.borrow().is_empty());
        assert_eq!(
            fib.kernel
                .routes
                .get(&route.key)
                .map(|route| route.target.clone()),
            Some(FibRouteTarget::single(ip("192.0.2.99")))
        );
    }

    #[tokio::test]
    async fn unsupported_next_hop_family_is_rejected() {
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let statuses =
            reconcile_for_test(vec![route(v4(24), ip("2001:db8::1"))], &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "next_hop_family_unsupported");
    }

    #[tokio::test]
    async fn peer_group_allow_list_rejects_non_matching_best_route_before_apply() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.allowed_peer_groups = vec!["transit".to_string()];
        let config = FibRuntimeConfig {
            tables: vec![table],
            owned_state_path: None,
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        };
        let rib_tx = rib_with_routes_and_peer_groups(
            vec![route(v4(24), ip("192.0.2.1"))],
            BTreeMap::from([(ip("198.51.100.1"), "ix".to_string())]),
        );
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let statuses = reconcile_config_for_test(config, rib_tx, &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "peer_not_allowed");
    }

    #[tokio::test]
    async fn max_routes_rejects_table_before_kernel_apply() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let config = FibRuntimeConfig {
            tables: vec![table],
            owned_state_path: None,
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        };
        let rib_tx = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24)),
                ip("192.0.2.2"),
            ),
        ]);
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();

        let statuses = reconcile_config_for_test(config, rib_tx, &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(statuses.len(), 2);
        assert!(statuses.iter().all(|status| {
            status.state == FibRuntimeState::Rejected && status.reason == "route_limit_exceeded"
        }));
        let sampling = statuses[0]
            .sampling
            .as_ref()
            .expect("route_limit_exceeded status should carry sampling metadata");
        assert_eq!(sampling.sampled_rows, 2);
        assert_eq!(sampling.suppressed_rows, 0);
        assert_eq!(sampling.total_rows, 2);
        assert_eq!(sampling.max_routes, 1);
    }

    fn shared_table_routes() -> Vec<Route> {
        (0..32)
            .map(|index| {
                let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, index, 0), 24));
                let gateway = if index < 16 {
                    ip("192.0.2.1")
                } else {
                    ip("192.0.2.2")
                };
                route(prefix, gateway)
            })
            .collect()
    }

    fn distinct_table_values<'a>(
        owned: &FibOwnedState,
        rows: impl Iterator<Item = &'a FibRuntimeStatus>,
    ) -> (usize, usize) {
        let receipts = owned
            .routes
            .values()
            .chain(owned.in_flight.values())
            .map(|route| std::ptr::from_ref(&**route))
            .collect::<BTreeSet<_>>();
        let installed = rows
            .filter(|row| row.state == FibRuntimeState::Installed)
            .map(|row| Arc::as_ptr(row.shared_value()))
            .collect::<BTreeSet<_>>();
        (receipts.len(), installed.len())
    }

    #[tokio::test]
    async fn frozen_table_rename_preserves_shared_values() {
        let mut cfg = config();
        cfg.tables[0].max_routes = Some(32);
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let mut routes = shared_table_routes();
        let first = reconcile_config_for_test(
            cfg.clone(),
            rib_with_routes(routes.clone()),
            &mut fib,
            &mut owned,
        )
        .await;
        let before = distinct_table_values(&owned, first.iter());
        assert_eq!(before, (2, 2));
        cfg.tables[0].name = "renamed".into();
        routes.push(route(v4(24), ip("192.0.2.9")));
        let renamed =
            reconcile_config_for_test(cfg, rib_with_routes(routes), &mut fib, &mut owned).await;
        assert_eq!(owned.routes.len(), 32);
        assert!(
            owned
                .routes
                .values()
                .all(|route| route.table_name == "renamed")
        );
        assert!(renamed.iter().all(|row| row.table_name == "renamed"));
        assert_eq!(fib.applied.len(), 32);
        assert_eq!(distinct_table_values(&owned, renamed.iter()), before);
    }

    #[tokio::test]
    async fn frozen_table_rename_rollback_preserves_shared_values() {
        let mut candidate = config();
        candidate.tables[0].name = "renamed".into();
        let mut owned = FibOwnedState::default();
        let rows = reconcile_config_for_test(
            candidate,
            rib_with_routes(shared_table_routes()),
            &mut FakeFib::default(),
            &mut owned,
        )
        .await;
        let first = owned.routes.values().next().unwrap().clone();
        owned.in_flight.insert(first.key, first.clone());
        let mut unresolved = UnresolvedHolds::default();
        unresolved.routes.insert(
            first.key,
            UnresolvedHold {
                route: first.clone(),
                op_kind: UnresolvedOpKind::Add,
            },
        );
        let before = distinct_table_values(&owned, rows.iter());
        assert_eq!(before, (2, 2));
        let pinned = Arc::new(FibStatusRows::from(rows));
        let (tx, rx) = watch::channel(Arc::clone(&pinned));
        restore_rolled_back_table_names(&config(), &mut owned, &mut unresolved, &tx);
        let restored = rx.borrow();
        assert!(pinned.iter().all(|row| row.table_name == "renamed"));
        assert!(restored.iter().all(|row| row.table_name == "edge"));
        assert_eq!(distinct_table_values(&owned, restored.iter()), before);
        assert!(std::ptr::eq(
            std::ptr::from_ref(&*unresolved.routes[&first.key].route),
            std::ptr::from_ref(&*owned.routes[&first.key])
        ));
    }

    #[tokio::test]
    async fn frozen_table_rename_updates_status_without_changing_forwarding() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config_with(vec![table]);
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let prefix = v4(24);
        let old = ip("192.0.2.1");
        let route_key = FibRouteKey {
            table_id: 1000,
            metric: 200,
            prefix,
        };
        reconcile_config_for_test(
            cfg.clone(),
            rib_with_routes(vec![route(prefix, old)]),
            &mut fib,
            &mut owned,
        )
        .await;
        let overflow = rib_with_routes(vec![
            route(prefix, ip("192.0.2.2")),
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24)),
                old,
            ),
        ]);
        for name in ["edge", "new", "new"] {
            cfg.tables[0].name = name.to_string();
            let statuses =
                reconcile_config_for_test(cfg.clone(), overflow.clone(), &mut fib, &mut owned)
                    .await;
            let installed = statuses
                .iter()
                .find(|s| s.state == FibRuntimeState::Installed)
                .unwrap();
            assert_eq!(installed.table_name, name);
            assert_eq!(installed.next_hop, Some(old));
            assert_eq!(fib.applied.len(), 1);
            let restored = load_owned_state(&cfg);
            assert_eq!(restored.routes[&route_key].table_name, name);
        }
        reconcile_config_for_test(cfg, rib_with_routes(vec![]), &mut fib, &mut owned).await;
        assert!(
            matches!(fib.applied.last(), Some(FibOp::Remove(row)) if row.table_name == "new" && row.target.primary() == old)
        );
    }

    #[tokio::test]
    async fn frozen_table_rename_rollback_restores_old_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut edge = table("edge", 1000, 200, &["ipv4_unicast"]);
        edge.max_routes = Some(1);
        let blue = table("blue", 1001, 200, &["ipv4_unicast"]);
        let mut cfg = config_with(vec![edge.clone(), blue.clone()]);
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));

        let edge_prefix = v4(24);
        let edge_overflow = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24));
        let blue_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let edge_route = fib_route_in("edge", 1000, 200, edge_prefix, ip("192.0.2.1"));
        let blue_route = fib_route_in("blue", 1001, 200, blue_prefix, ip("192.0.2.2"));
        let edge_key = edge_route.key;
        let owned = FibOwnedState {
            routes: BTreeMap::from([(edge_key, edge_route), (blue_route.key, blue_route)]),
            ..Default::default()
        };
        persist_owned_state(&cfg, &owned, &metrics()).unwrap();

        let (rib_tx, _count, _candidates) = rib_with_events(vec![
            route(edge_prefix, ip("192.0.2.1")),
            route(edge_overflow, ip("192.0.2.3")),
            route(blue_prefix, ip("192.0.2.2")),
        ]);
        let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fib = FakeFib {
            fail_apply_signal: Some(fail_flag.clone()),
            ..FakeFib::default()
        };
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg.clone(),
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while status_rx
                .borrow()
                .iter()
                .filter(|status| status.state == FibRuntimeState::Installed)
                .count()
                < 2
            {
                status_rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        fail_flag.store(true, Ordering::SeqCst);
        let mut renamed = edge.clone();
        renamed.name = "renamed".to_string();
        let (reply, outcome) = oneshot::channel();
        handle
            .command_sender()
            .send(FibRuntimeCommand::OwnedReplaceTables {
                tables: vec![renamed],
                reply,
            })
            .await
            .unwrap();
        assert!(matches!(
            outcome.await.unwrap(),
            OwnedFibReplaceOutcome::CompensationAmbiguous(_)
        ));
        let statuses = status_rx.borrow().clone();
        let edge_status = statuses
            .iter()
            .find(|status| status.prefix == edge_prefix)
            .expect("edge route status");
        assert_eq!(edge_status.table_name, "edge");
        let loaded = load_owned_state(&cfg);
        assert_eq!(loaded.routes[&edge_key].table_name, "edge");
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn max_routes_over_cap_freezes_owned_rows_instead_of_draining_table() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let config = FibRuntimeConfig {
            tables: vec![table],
            owned_state_path: None,
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        };
        let existing = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            existing.key,
            FibKernelRoute {
                target: existing.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(existing.key, existing)]),
            ..Default::default()
        };
        let rib_tx = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24)),
                ip("192.0.2.2"),
            ),
        ]);

        let statuses = reconcile_config_for_test(config, rib_tx, &mut fib, &mut owned).await;

        assert_eq!(fib.applied.len(), 0);
        assert_eq!(owned.routes.len(), 1);
        assert_eq!(statuses.len(), 2);
        assert!(statuses.iter().any(|status| {
            status.state == FibRuntimeState::Installed && status.reason == "owned"
        }));
        assert!(statuses.iter().any(|status| {
            status.state == FibRuntimeState::Rejected && status.reason == "route_limit_exceeded"
        }));
    }

    #[tokio::test]
    async fn exact_limit_owned_fallback_cannot_fill_the_rejection_sample() {
        // All 128 owned rows are absent from the page and reappear by exact lookup.
        check_exact_limit_sample(127, 128, 0).await;
    }

    #[tokio::test]
    async fn exact_limit_newly_frozen_table_excludes_owned_page_rows() {
        // The walk fits the cap. Exact lookup freezes the table, moving both
        // an owned and an unowned page row into its eligible set.
        check_exact_limit_sample(2, 4, 1).await;
    }

    async fn check_exact_limit_sample(limit: u32, installed: u8, on_page: u8) {
        let mut edge = table("edge", 1000, 200, &["ipv4_unicast"]);
        let candidate = |i| {
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, i, 0), 24)),
                ip("192.0.2.1"),
            )
        };
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        reconcile_config_for_test(
            config_with(vec![edge.clone()]),
            rib_with_routes((0..installed).map(candidate).collect()),
            &mut fib,
            &mut owned,
        )
        .await;
        assert_eq!(owned.routes.len(), usize::from(installed));

        edge.max_routes = Some(limit);
        let overflow = candidate(installed);
        let mut page: Vec<_> = (0..on_page).map(candidate).collect();
        page.push(overflow.clone());
        let rib = rib_with_page_and_exact_routes(
            page,
            (on_page..installed).map(candidate).collect(),
            rustbgpd_rib::RoutePageVersion::default(),
            rustbgpd_rib::RoutePageVersion {
                epoch: 0,
                generation: 1,
            },
        );
        let statuses =
            reconcile_config_for_test(config_with(vec![edge]), rib, &mut fib, &mut owned).await;
        let mut rejected = statuses
            .iter()
            .filter(|s| s.reason == "route_limit_exceeded");
        let row = rejected.next().expect("unowned page row must be reported");
        assert_eq!(row.prefix, overflow.prefix);
        let sample = row.sampling.as_ref().unwrap();
        assert_eq!(sample.max_routes, limit);
        assert_eq!(
            (
                sample.sampled_rows,
                sample.total_rows,
                sample.suppressed_rows
            ),
            (1, 1, 0)
        );
        assert!(rejected.next().is_none());
        assert_eq!(fib.applied.len(), usize::from(installed));
        assert_eq!(owned.routes.len(), usize::from(installed));
    }

    #[tokio::test]
    async fn max_routes_over_cap_samples_only_unowned_routes() {
        for cap in [1_u8, 128] {
            let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
            table.max_routes = Some(u32::from(cap));
            let mut fib = FakeFib::default();
            let mut owned = FibOwnedState::default();
            let routes = |last| {
                (0..=last)
                    .map(|i| {
                        route(
                            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, i, 0), 24)),
                            ip("192.0.2.1"),
                        )
                    })
                    .collect()
            };
            reconcile_config_for_test(
                config_with(vec![table.clone()]),
                rib_with_routes(routes(cap - 1)),
                &mut fib,
                &mut owned,
            )
            .await;
            assert_eq!(owned.routes.len(), usize::from(cap));
            let rib = rib_with_routes(routes(cap));
            for _ in 0..2 {
                let statuses = reconcile_config_for_test(
                    config_with(vec![table.clone()]),
                    rib.clone(),
                    &mut fib,
                    &mut owned,
                )
                .await;
                let mut rejected = statuses
                    .iter()
                    .filter(|s| s.reason == "route_limit_exceeded");
                let row = rejected.next().expect("overflow route must be visible");
                assert_eq!(
                    row.prefix,
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, cap, 0), 24))
                );
                let sample = row.sampling.as_ref().unwrap();
                assert_eq!(
                    (
                        sample.sampled_rows,
                        sample.total_rows,
                        sample.suppressed_rows
                    ),
                    (1, 1, 0)
                );
                assert!(rejected.next().is_none());
                assert_eq!(fib.applied.len(), usize::from(cap));
            }
        }
    }

    fn make_sixteen_peer_tables() -> Vec<FibTableConfig> {
        (0u32..16)
            .map(|idx| {
                let mut t = table(&format!("t{idx}"), 1000 + idx, 200, &["ipv4_unicast"]);
                t.allowed_neighbors = vec![format!("198.51.100.{}", idx + 1)];
                t
            })
            .collect()
    }

    fn make_sixteen_peer_routes(count: usize, disallowed_all: bool) -> Vec<Route> {
        (0..count)
            .map(|i| {
                let prefix = Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(
                        10,
                        u8::try_from((i >> 8) & 0xff).unwrap(),
                        u8::try_from(i & 0xff).unwrap(),
                        0,
                    ),
                    24,
                ));
                let peer_ip = if disallowed_all {
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250))
                } else {
                    IpAddr::V4(Ipv4Addr::new(
                        198,
                        51,
                        100,
                        u8::try_from((i % 16) + 1).unwrap(),
                    ))
                };
                route_from_peer(prefix, ip("192.0.2.1"), RouteOrigin::Ebgp, 0, peer_ip)
            })
            .collect()
    }

    fn rejected_metric_value(registry: &Registry, reason: &str) -> f64 {
        registry
            .gather()
            .into_iter()
            .find(|mf| mf.name() == "bgp_fib_routes_rejected_total")
            .and_then(|mf| {
                mf.get_metric().iter().find_map(|m| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == "reason" && l.value() == reason)
                        .then(|| m.get_counter().get_value())
                })
            })
            .unwrap_or(0.0)
    }

    async fn run_two_pass_sixteen_table_case(
        tables: &[FibTableConfig],
        count: usize,
        move_all_to_disallowed_on_pass2: bool,
    ) -> (usize, usize, f64, f64, Vec<FibRuntimeStatus>) {
        let cfg = config_with(tables.to_vec());
        let registry = Registry::new();
        let metrics = BgpMetrics::with_registry(registry.clone());
        let mut fib = FakeFib::default();
        let mut owned = FibOwnedState::default();
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(4096);
        let mut unresolved = UnresolvedHolds::default();
        let rib_pass1 = rib_with_routes(make_sixteen_peer_routes(count, false));

        crate::fib::test_probes::reset();
        assert!(
            reconcile_once_with_events(
                &cfg,
                &rib_pass1,
                &mut fib,
                &metrics,
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );
        let _ = status_rx.borrow_and_update();
        assert_eq!(owned.routes.len(), count);
        let metric_pass1 = rejected_metric_value(&registry, "peer_not_allowed");

        let rib_pass2 = if move_all_to_disallowed_on_pass2 {
            rib_with_routes(make_sixteen_peer_routes(count, true))
        } else {
            rib_pass1
        };
        assert!(
            reconcile_once_with_events(
                &cfg,
                &rib_pass2,
                &mut fib,
                &metrics,
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );
        assert_eq!(
            status_rx.has_changed().unwrap(),
            move_all_to_disallowed_on_pass2,
            "publish only when the rejection sample or installed statuses change"
        );
        let pass2_statuses: Vec<FibRuntimeStatus> =
            status_rx.borrow_and_update().iter().cloned().collect();
        let metric_pass2 = rejected_metric_value(&registry, "peer_not_allowed");
        if move_all_to_disallowed_on_pass2 {
            assert!(
                owned.routes.is_empty(),
                "every owned route rejected by exact lookup must be removed"
            );
            assert_eq!(
                crate::fib::test_probes::peak_exact_present(),
                count,
                "exact lookup state must grow by one entry per prefix, not per prefix x table"
            );
        }
        let peak = crate::fib::test_probes::peak_held();
        (
            peak,
            pass2_statuses
                .iter()
                .filter(|s| s.reason == "peer_not_allowed")
                .count(),
            metric_pass1,
            metric_pass2,
            pass2_statuses,
        )
    }

    #[tokio::test]
    async fn sixteen_table_two_pass_peak_rejections_stay_flat_from_500_to_2000_routes() {
        let tables = make_sixteen_peer_tables();
        let (peak_500, rows_500, m1_500, m2_500, _) =
            run_two_pass_sixteen_table_case(&tables, 500, false).await;
        let (peak_2000, rows_2000, m1_2000, m2_2000, statuses_2000) =
            run_two_pass_sixteen_table_case(&tables, 2000, false).await;

        assert_eq!(peak_500, 16 * 128);
        assert_eq!(
            peak_2000, peak_500,
            "peak held rejection records across two passes must stay flat from 500 to 2000"
        );
        assert_eq!(rows_500, 16 * 128);
        assert_eq!(rows_2000, 16 * 128);
        assert!((m1_500 - 7_500.0).abs() < f64::EPSILON, "got {m1_500}");
        assert!((m2_500 - 15_000.0).abs() < f64::EPSILON, "got {m2_500}");
        assert!((m1_2000 - 30_000.0).abs() < f64::EPSILON, "got {m1_2000}");
        assert!((m2_2000 - 60_000.0).abs() < f64::EPSILON, "got {m2_2000}");
        let sample = statuses_2000
            .iter()
            .find(|s| s.reason == "peer_not_allowed")
            .and_then(|s| s.sampling.as_ref())
            .expect("omitted peer_not_allowed rows must carry sampling metadata");
        assert_eq!(sample.sampled_rows, 128);
        assert_eq!(sample.suppressed_rows, 1_875 - 128);
        assert_eq!(sample.total_rows, 1_875);
        assert_eq!(sample.sample_limit, 128);
        assert_eq!(sample.max_routes, 0);
    }

    #[tokio::test]
    async fn sixteen_table_exact_lookup_for_all_disallowed_owned_prefixes_stays_flat() {
        let tables = make_sixteen_peer_tables();
        let (peak_500, rows_500, _, m2_500, _) =
            run_two_pass_sixteen_table_case(&tables, 500, true).await;
        let (peak_2000, rows_2000, _, m2_2000, _) =
            run_two_pass_sixteen_table_case(&tables, 2000, true).await;

        assert_eq!(peak_500, 16 * 128);
        assert_eq!(
            peak_2000, peak_500,
            "peak held rejection records when exact lookup runs for all owned prefixes must stay flat"
        );
        assert_eq!(rows_500, 16 * 128);
        assert_eq!(rows_2000, 16 * 128);
        assert!(
            (m2_500 - (7_500.0 + 8_000.0)).abs() < f64::EPSILON,
            "got {m2_500}"
        );
        assert!(
            (m2_2000 - (30_000.0 + 32_000.0)).abs() < f64::EPSILON,
            "got {m2_2000}"
        );
    }

    fn rib_with_split_page_and_exact(
        page_routes: Vec<Route>,
        exact_routes: Vec<Route>,
    ) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryFibInstallCandidatesPage {
                        max_paths, reply, ..
                    } => {
                        let _ = reply.send(Ok(rustbgpd_rib::FibInstallCandidatesPage {
                            candidates: routes_to_candidates(&page_routes, max_paths),
                            next_cursor: None,
                            observed_version: rustbgpd_rib::RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryFibInstallCandidatesExact {
                        prefixes,
                        max_paths,
                        reply,
                        ..
                    } => {
                        let all = routes_to_candidates(&exact_routes, max_paths);
                        let candidates = prefixes
                            .iter()
                            .map(|pref| all.iter().find(|c| c.best.prefix == *pref).cloned())
                            .collect();
                        let _ = reply.send(Ok(rustbgpd_rib::ExactFibInstallCandidates {
                            best_routes: [0; 2],
                            candidates,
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

    #[tokio::test]
    async fn exact_accepted_example_disappears_from_status_and_lowers_metric_by_one() {
        let allowed = ip("198.51.100.1");
        let disallowed = ip("198.51.100.2");
        let mut table_a = table("edge", 1000, 200, &["ipv4_unicast"]);
        table_a.allowed_neighbors = vec![allowed.to_string()];
        let cfg = config_with(vec![table_a]);
        let p = |i: u16| {
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 0),
                24,
            ))
        };
        let target_prefix = p(5);
        let target_key = FibRouteKey {
            table_id: 1000,
            metric: 200,
            prefix: target_prefix,
        };
        let existing = FibRoute::new(
            target_key,
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            allowed,
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut fib = FakeFib::default();
        fib.kernel.routes.insert(
            target_key,
            FibKernelRoute {
                target: existing.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState {
            routes: BTreeMap::from([(target_key, existing)]),
            ..Default::default()
        };
        let page_routes: Vec<_> = (0u16..200)
            .map(|i| route_from_peer(p(i), ip("192.0.2.1"), RouteOrigin::Ebgp, 0, disallowed))
            .collect();
        let rib_tx = rib_with_split_page_and_exact(
            page_routes,
            vec![route_from_peer(
                target_prefix,
                ip("192.0.2.1"),
                RouteOrigin::Ebgp,
                0,
                allowed,
            )],
        );
        let registry = Registry::new();
        let metrics = BgpMetrics::with_registry(registry.clone());
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(64);
        let mut unresolved = UnresolvedHolds::default();
        assert!(
            reconcile_once_with_events(
                &cfg,
                &rib_tx,
                &mut fib,
                &metrics,
                &status_tx,
                &event_tx,
                &mut owned,
                &mut unresolved,
                HeldRetry::All,
                &CancellationToken::new(),
            )
            .await
        );
        let statuses = status_rx.borrow().as_ref().clone();
        let rejected: Vec<_> = statuses
            .iter()
            .filter(|s| s.reason == "peer_not_allowed")
            .collect();
        assert_eq!(rejected.len(), 127);
        assert!(
            !rejected.iter().any(|s| s.prefix == target_prefix),
            "exact-accepted example must disappear from rejected status"
        );
        let sampling = rejected[0]
            .sampling
            .as_ref()
            .expect("omitted peer_not_allowed rows must carry sampling metadata");
        assert_eq!(sampling.sampled_rows, 127);
        assert_eq!(sampling.suppressed_rows, 72);
        assert_eq!(sampling.total_rows, 199);
        assert!(
            (rejected_metric_value(&registry, "peer_not_allowed") - 199.0).abs() < f64::EPSILON
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unresolved_classifier_requires_structural_netlink_error_and_exact_op_family_errno() {
        let v4_route = fib_route(v4(24), ip("192.0.2.1"));
        let v6_route = fib_route(v6(64), ip("2001:db8::1"));
        let v4_add = FibOp::Add(v4_route.clone());
        let v6_add = FibOp::Add(v6_route.clone());

        assert!(is_next_hop_unresolved(
            &v4_add,
            &netlink_error(-libc::ENETUNREACH)
        ));
        assert!(is_next_hop_unresolved(
            &v6_add,
            &netlink_error(-libc::EHOSTUNREACH)
        ));
        assert!(is_next_hop_unresolved(
            &FibOp::Replace {
                previous: v4_route.clone(),
                desired: v4_route.clone(),
            },
            &netlink_error(-libc::ENETUNREACH)
        ));
        assert!(!is_next_hop_unresolved(
            &v4_add,
            &netlink_error(-libc::EHOSTUNREACH)
        ));
        assert!(!next_hop_unresolved_for_raw_errno(
            &v4_route,
            libc::ENETUNREACH
        ));
        assert!(!is_next_hop_unresolved(
            &v6_add,
            &netlink_error(-libc::ENETUNREACH)
        ));
        assert!(!is_next_hop_unresolved(
            &v4_add,
            &rtnetlink::Error::RequestFailed
        ));
        assert!(!is_next_hop_unresolved(
            &FibOp::Remove(v4_route),
            &netlink_error(-libc::ENETUNREACH)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unresolved_classifier_holds_complete_unscoped_ecmp_only() {
        let mut ecmp = fib_route(v4(24), ip("192.0.2.1"));
        ecmp.target = FibRouteTarget::from_set_with_best(
            ip("192.0.2.1"),
            [
                FibNextHop::equal(ip("192.0.2.1")),
                FibNextHop::equal(ip("192.0.2.2")),
            ],
        );
        assert!(next_hop_unresolved_for_raw_errno(&ecmp, -libc::ENETUNREACH));

        let mut mixed = ecmp.clone();
        mixed.target = FibRouteTarget::from_set_with_best(
            ip("192.0.2.1"),
            [
                FibNextHop::equal(ip("192.0.2.1")),
                FibNextHop::equal(ip("2001:db8::1")),
            ],
        );
        assert!(!next_hop_unresolved_for_raw_errno(
            &mixed,
            -libc::ENETUNREACH
        ));

        let mut scoped = fib_route(v6(64), ip("2001:db8::1"));
        scoped.target = FibRouteTarget::from_set_with_best_hop(
            FibNextHop::scoped(ip("fe80::1"), 7),
            [FibNextHop::scoped(ip("fe80::1"), 7)],
        );
        assert!(!next_hop_unresolved_for_raw_errno(
            &scoped,
            -libc::EHOSTUNREACH
        ));

        let link_local = fib_route(v4(24), ip("169.254.1.1"));
        assert!(!next_hop_unresolved_for_raw_errno(
            &link_local,
            -libc::ENETUNREACH
        ));
        let link_local = fib_route(v6(64), ip("fe80::1"));
        assert!(!next_hop_unresolved_for_raw_errno(
            &link_local,
            -libc::EHOSTUNREACH
        ));
        assert!(!next_hop_unresolved_for_raw_errno(
            &link_local,
            -libc::ENETDOWN
        ));

        // Scoped IPv6 link-local routes (both IPv6 and RFC 8950 IPv4-via-link-local)
        // are Unresolved on ENETDOWN (device down), but stay Failed on ENODEV
        // (deleted interface) or unreachable errnos.
        for prefix in [v6(64), v4(24)] {
            let mut scoped_ll = fib_route(prefix, ip("fe80::2"));
            scoped_ll.target = FibRouteTarget::from_set_with_best_hop(
                FibNextHop::scoped(ip("fe80::2"), 7),
                [FibNextHop::scoped(ip("fe80::2"), 7)],
            );
            assert!(next_hop_unresolved_for_raw_errno(
                &scoped_ll,
                -libc::ENETDOWN
            ));
            assert!(!next_hop_unresolved_for_raw_errno(
                &scoped_ll,
                -libc::ENODEV
            ));
            assert!(!next_hop_unresolved_for_raw_errno(
                &scoped_ll,
                -libc::EHOSTUNREACH
            ));
            assert!(!next_hop_unresolved_for_raw_errno(
                &scoped_ll,
                -libc::ENETUNREACH
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn route_dump_plan_uses_filtered_deduplicated_tables_only_when_capable() {
        let tables = vec![
            table("later", 1001, 200, &["ipv4_unicast"]),
            table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]),
            table("duplicate", 1001, 300, &["ipv6_unicast"]),
        ];

        assert_eq!(
            route_dump_plan(&tables, RouteDumpCapability::GlobalOnly),
            RouteDumpPlan::GlobalFamilies,
            "strict-unavailable fallback preserves the two global family dumps"
        );
        assert_eq!(
            route_dump_plan(&tables, RouteDumpCapability::KernelTableFiltered),
            RouteDumpPlan::KernelTables(vec![1000, 1001]),
            "strict mode makes one deterministic request per unique table"
        );
        assert_eq!(
            route_dump_plan(&[], RouteDumpCapability::KernelTableFiltered),
            RouteDumpPlan::KernelTables(Vec::new()),
            "an empty configured set performs no filtered dump"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn filtered_route_query_pins_kernel_table_filter_shape() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{RouteAttribute, RouteProtocol, RouteScope, RouteType};

        let query = kernel_table_filtered_route_query(1000);

        assert_eq!(query.header.address_family, AddressFamily::Unspec);
        assert_eq!(query.header.destination_prefix_length, 0);
        assert_eq!(query.header.protocol, RouteProtocol::Unspec);
        assert_eq!(query.header.scope, RouteScope::Universe);
        assert_eq!(query.header.kind, RouteType::Unspec);
        assert!(
            query
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, RouteAttribute::Table(1000)))
        );
        assert!(
            query.attributes.iter().all(|attribute| !matches!(
                attribute,
                RouteAttribute::Destination(_) | RouteAttribute::Source(_)
            )),
            "a dump request must not accidentally become a prefix lookup"
        );
    }

    #[test]
    fn build_route_message_uses_configured_table_metric_gateway_and_no_onlink() {
        use netlink_packet_route::route::{
            RouteAddress, RouteAttribute, RouteFlags, RouteProtocol,
        };
        let route = FibRoute::new(
            key(v6(64)),
            "edge".to_string(),
            FibRouteTarget::single(ip("2001:db8:ffff::1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        assert_eq!(msg.header.table, 0);
        assert_eq!(msg.header.protocol, RouteProtocol::Bgp);
        assert!(!msg.header.flags.contains(RouteFlags::Onlink));
        assert!(
            msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Table(1000)))
        );
        assert!(
            msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Priority(200)))
        );
        assert!(msg.attributes.iter().any(|attr| {
            matches!(attr, RouteAttribute::Gateway(RouteAddress::Inet6(addr)) if *addr == "2001:db8:ffff::1".parse::<Ipv6Addr>().unwrap())
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_route_message_single_next_hop_uses_gateway_not_multipath() {
        use netlink_packet_route::route::{RouteAddress, RouteAttribute};
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        assert!(msg.attributes.iter().any(|attr| matches!(
            attr,
            RouteAttribute::Gateway(RouteAddress::Inet(addr))
                if *addr == "192.0.2.1".parse::<Ipv4Addr>().unwrap()
        )));
        assert!(
            !msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::MultiPath(_))),
            "a single next-hop must stay RTA_GATEWAY, never RTA_MULTIPATH"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_route_message_scoped_link_local_uses_via_and_oif() {
        use netlink_packet_route::route::{RouteAttribute, RouteVia};
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::2"), 7)]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        assert!(msg.attributes.iter().any(|attr| matches!(
            attr,
            RouteAttribute::Via(RouteVia::Inet6(addr))
                if *addr == "fe80::2".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(
            msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Oif(7)))
        );
        assert!(
            !msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Gateway(_))),
            "cross-family link-local route must use RTA_VIA, not RTA_GATEWAY"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_route_message_binds_a_resolved_gateway_to_its_link() {
        use netlink_packet_route::route::{RouteAttribute, RouteFlags};
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([FibNextHop {
                addr: ip("192.0.2.1"),
                scope: Some(FibNextHopScope { ifindex: 7 }),
                weight: 1,
            }]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        assert!(
            msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Oif(7)))
        );
        assert!(msg.header.flags.contains(RouteFlags::Onlink));
        assert_eq!(extract_gateway(&msg).as_ref(), Some(&route.target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_route_message_multi_next_hop_emits_equal_weight_multipath() {
        use netlink_packet_route::route::RouteAttribute;
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops(
                [ip("192.0.2.1"), ip("192.0.2.2")].map(FibNextHop::equal),
            ),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        let hops = msg
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::MultiPath(hops) => Some(hops),
                _ => None,
            })
            .expect("expected RTA_MULTIPATH");
        let gateways: Vec<IpAddr> = hops
            .iter()
            .filter_map(next_hop_gateway)
            .map(|nh| nh.addr)
            .collect();
        assert_eq!(gateways, vec![ip("192.0.2.1"), ip("192.0.2.2")]);
        // hops == 0 ⇒ equal weight; no explicit oif for via-only ECMP.
        assert!(
            hops.iter()
                .all(|hop| hop.hops == 0 && hop.interface_index == 0)
        );
        assert!(
            !msg.attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Gateway(_))),
            "a multipath route must not also carry a plain RTA_GATEWAY"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_route_message_scoped_multipath_sets_per_hop_ifindex_and_weights() {
        use netlink_packet_route::route::{RouteAttribute, RouteVia};
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([
                FibNextHop {
                    addr: ip("fe80::2"),
                    scope: Some(FibNextHopScope { ifindex: 7 }),
                    weight: 256,
                },
                FibNextHop {
                    addr: ip("fe80::3"),
                    scope: Some(FibNextHopScope { ifindex: 9 }),
                    weight: 64,
                },
            ]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        let hops = msg
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::MultiPath(hops) => Some(hops),
                _ => None,
            })
            .expect("expected RTA_MULTIPATH");
        assert_eq!(hops[0].interface_index, 7);
        assert_eq!(hops[0].hops, 255);
        assert!(hops[0].attributes.iter().any(|attr| matches!(
            attr,
            RouteAttribute::Via(RouteVia::Inet6(addr))
                if *addr == "fe80::2".parse::<Ipv6Addr>().unwrap()
        )));
        assert_eq!(hops[1].interface_index, 9);
        assert_eq!(hops[1].hops, 63);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_route_message_mixed_family_multipath_emits_per_hop_gateway_and_via() {
        use netlink_packet_route::route::{RouteAttribute, RouteVia};
        // An IPv4 prefix reachable both same-family (IPv4-via-IPv4) and over an
        // unnumbered link (IPv4-via-IPv6-link-local, RFC 8950) lands as one
        // equal-cost set. The multipath mixes RTA_GATEWAY (same-family) with
        // RTA_VIA + per-hop ifindex (cross-family); the kernel accepts this.
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([
                FibNextHop::equal(ip("192.0.2.1")),
                FibNextHop {
                    addr: ip("fe80::2"),
                    scope: Some(FibNextHopScope { ifindex: 7 }),
                    weight: 1,
                },
            ]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        let hops = msg
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::MultiPath(hops) => Some(hops),
                _ => None,
            })
            .expect("expected RTA_MULTIPATH");
        assert_eq!(hops.len(), 2);
        // `IpAddr` orders V4 before V6, so the same-family gateway sorts first.
        assert_eq!(hops[0].interface_index, 0);
        assert!(
            hops[0]
                .attributes
                .iter()
                .any(|attr| matches!(attr, RouteAttribute::Gateway(_))),
            "same-family hop must carry RTA_GATEWAY with no per-hop ifindex"
        );
        assert_eq!(hops[1].interface_index, 7);
        assert!(
            hops[1].attributes.iter().any(|attr| matches!(
                attr,
                RouteAttribute::Via(RouteVia::Inet6(addr))
                    if *addr == "fe80::2".parse::<Ipv6Addr>().unwrap()
            )),
            "cross-family link-local hop must carry RTA_VIA + ifindex"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_then_extract_round_trips_multipath_set() {
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops(
                [ip("192.0.2.2"), ip("192.0.2.1")].map(FibNextHop::equal),
            ),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        assert_eq!(extract_gateway(&msg).as_ref(), Some(&route.target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_then_extract_round_trips_scoped_link_local() {
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::2"), 7)]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        assert_eq!(extract_gateway(&msg).as_ref(), Some(&route.target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn vrf_next_hops_name_their_interface_and_global_ones_stay_as_they_were() {
        use netlink_packet_route::route::RouteAttribute;
        let route = |hops: &[&str]| {
            let hops = hops.iter().map(|hop| FibNextHop::equal(ip(hop)));
            FibRoute::new(
                key(v4(24)),
                "blue".to_string(),
                FibRouteTarget::from_next_hops(hops),
                ip("198.51.100.1"),
                AspaContextId::DEFAULT,
                RouteOrigin::Ebgp,
                0,
            )
        };
        let single = build_route_message(&route(&["192.0.2.1"])).unwrap();
        let multipath = build_route_message(&route(&["192.0.2.1", "192.0.2.2"])).unwrap();
        for message in [&single, &multipath] {
            let mut global = message.clone();
            pin_next_hop_interfaces(&mut global, &[]);
            assert_eq!(&global, message);
        }

        let mut pinned = single;
        pin_next_hop_interfaces(&mut pinned, &[7]);
        assert!(pinned.attributes.contains(&RouteAttribute::Oif(7)));
        let mut pinned = multipath;
        pin_next_hop_interfaces(&mut pinned, &[7, 8]);
        let interfaces = pinned.attributes.iter().find_map(|attribute| {
            let RouteAttribute::MultiPath(hops) = attribute else {
                return None;
            };
            Some(
                hops.iter()
                    .map(|hop| hop.interface_index)
                    .collect::<Vec<_>>(),
            )
        });
        assert_eq!(interfaces, Some(vec![7, 8]));
    }

    /// A gateway that only the main table connects must not carry a VRF's
    /// routes: the same address can belong to another customer there.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netns_vrf_route_waits_for_a_gateway_inside_the_vrf() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("vrf-gateway");
            // The gateways' subnets are on fib0, in the main table.
            setup_ipv6_unicast_netns(&ns);
            for line in [
                "link add vrf-blue type vrf table 1000",
                "link set vrf-blue up",
                "link add vrf-red type vrf table 1002",
                "link set vrf-red up",
                "link add blue0 type veth peer name blue1",
                "link set blue0 master vrf-blue",
                "link set blue0 up",
                "link set blue1 up",
            ] {
                ns.exec("ip", &line.split(' ').collect::<Vec<_>>());
            }
            run_inner_netns(&ns, "netns_vrf_route_waits_for_a_gateway_inside_the_vrf");
            return;
        }

        let route = |prefix, hops: &[&str]| {
            let hops = hops.iter().map(|hop| FibNextHop::equal(ip(hop)));
            FibRoute::new(
                key(prefix),
                "blue".to_string(),
                FibRouteTarget::from_next_hops(hops),
                ip("198.51.100.1"),
                AspaContextId::DEFAULT,
                RouteOrigin::Ebgp,
                0,
            )
        };
        let routes = [
            route(v4(24), &["192.0.2.9"]),
            route(v6(64), &["2001:db8::9"]),
            route(v4(25), &["192.0.2.9", "192.0.2.10"]),
        ];
        let installed = || {
            ["-4", "-6"]
                .map(|family| {
                    let out = run(
                        "ip",
                        &[family, "route", "show", "table", "1000", "proto", "bgp"],
                    );
                    String::from_utf8_lossy(&out.stdout).into_owned()
                })
                .concat()
        };
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();

        // What the kernel does when nobody names the interface.
        fib.apply(&FibOp::Add(routes[0].clone())).await.unwrap();
        assert!(installed().contains("dev fib0"), "{}", installed());
        fib.apply(&FibOp::Remove(routes[0].clone())).await.unwrap();

        fib.vrf_device = Some("vrf-blue".to_string());
        for route in &routes {
            let error = fib.apply(&FibOp::Add(route.clone())).await.unwrap_err();
            assert!(matches!(error, FibApplyError::Unresolved), "{error}");
        }
        assert_eq!(installed(), "");

        run("ip", &["addr", "add", "192.0.2.3/24", "dev", "blue0"]);
        run(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "2001:db8::3/64",
                "dev",
                "blue0",
                "nodad",
            ],
        );
        for route in &routes {
            fib.apply(&FibOp::Add(route.clone())).await.unwrap();
        }
        let table = installed();
        assert_eq!(table.matches("dev blue0").count(), 4, "{table}");
        assert!(!table.contains("fib0"), "{table}");
        for route in &routes {
            fib.apply(&FibOp::Remove(route.clone())).await.unwrap();
        }
        assert_eq!(installed(), "");

        // A link-local gateway is asked on its own interface, and only while
        // that one is in the VRF: every interface can have the same address.
        let index = nix::net::if_::if_nametoindex("blue0").unwrap();
        let mut link_local = route(v6(64), &["2001:db8::9"]);
        link_local.target =
            FibRouteTarget::from_next_hops([FibNextHop::scoped(ip("fe80::9"), index)]);
        fib.apply(&FibOp::Add(link_local.clone())).await.unwrap();
        assert!(installed().contains("via fe80::9 dev blue0"));
        fib.apply(&FibOp::Remove(link_local.clone())).await.unwrap();
        for moved in ["nomaster", "master vrf-red"] {
            let moved = format!("link set blue0 {moved}");
            run("ip", &moved.split(' ').collect::<Vec<_>>());
            let error = (fib.apply(&FibOp::Add(link_local.clone())).await).unwrap_err();
            assert!(matches!(error, FibApplyError::Unresolved), "{error}");
            assert_eq!(installed(), "");
        }

        // A VRF without its device has no gateway either.
        run("ip", &["link", "del", "vrf-blue"]);
        let error = fib.apply(&FibOp::Add(routes[0].clone())).await.unwrap_err();
        assert!(matches!(error, FibApplyError::Unresolved), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_then_extract_round_trips_weights() {
        use netlink_packet_route::route::RouteAttribute;
        // ADR-0068: a weight encodes as rtnh_hops = weight - 1 and decodes back as
        // hops + 1, so a dumped route reconstructs the exact weighted target and
        // the reconcile diff is weight-stable.
        let route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::from_next_hops([
                FibNextHop {
                    addr: ip("192.0.2.1"),
                    scope: None,
                    weight: 256,
                },
                FibNextHop {
                    addr: ip("192.0.2.2"),
                    scope: None,
                    weight: 64,
                },
            ]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );

        let msg = build_route_message(&route).unwrap();

        // Canonical order is by address (.1 then .2); hops = weight - 1.
        let hops: Vec<u8> = msg
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::MultiPath(hops) => Some(hops),
                _ => None,
            })
            .expect("expected RTA_MULTIPATH")
            .iter()
            .map(|hop| hop.hops)
            .collect();
        assert_eq!(hops, vec![255, 63]);

        // Decode reconstructs the exact weighted target.
        assert_eq!(extract_gateway(&msg).as_ref(), Some(&route.target));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gateway_and_singleton_multipath_canonicalize_equal() {
        use netlink_packet_route::route::{RouteAttribute, RouteNextHop};
        // A one-hop RTA_MULTIPATH and a plain RTA_GATEWAY for the same address
        // must extract to the same canonical target, so the kernel echoing one
        // form when we emitted the other never flaps the diff.
        let gateway_route = FibRoute::new(
            key(v4(24)),
            "edge".to_string(),
            FibRouteTarget::single(ip("192.0.2.1")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let gateway_msg = build_route_message(&gateway_route).unwrap();

        let mut multipath_msg = gateway_msg.clone();
        multipath_msg
            .attributes
            .retain(|attr| !matches!(attr, RouteAttribute::Gateway(_)));
        let mut hop = RouteNextHop::default();
        hop.attributes
            .push(RouteAttribute::Gateway(ip_to_route_address(ip(
                "192.0.2.1",
            ))));
        multipath_msg
            .attributes
            .push(RouteAttribute::MultiPath(vec![hop]));

        assert_eq!(
            extract_gateway(&gateway_msg),
            extract_gateway(&multipath_msg)
        );
        assert_eq!(
            extract_gateway(&multipath_msg),
            Some(FibRouteTarget::single(ip("192.0.2.1")))
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_unresolved_retry_on_covering_route_event() {
        if !netns_gate() {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged unresolved FIB test");
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("unresolved");
            setup_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_unresolved_retry_on_covering_route_event",
            );
            return;
        }

        let prefix = v4(24);
        let prefix_text = "203.0.113.0/24";
        let desired = route(prefix, ip("198.18.0.1"));
        let metrics = metrics();
        let mut fib = LinuxUnicastFib::connect(metrics.clone()).expect("LinuxUnicastFib::connect");
        let mut kernel_events = fib.take_kernel_route_events();
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, mut event_rx) = broadcast::channel(16);

        assert_raw_unresolved_errno(
            &fib,
            fib_route(prefix, ip("198.18.0.1")),
            -libc::ENETUNREACH,
        )
        .await;

        reconcile_once_with_events(
            &config(),
            &rib_with_routes(vec![desired.clone()]),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(route_show(1000, prefix_text).trim().len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(unresolved.routes.len(), 1);
        assert_eq!(status_rx.borrow()[0].state, FibRuntimeState::Unresolved);
        assert_eq!(status_rx.borrow()[0].reason, "next_hop_unresolved");
        assert!(event_rx.try_recv().is_err());

        run("ip", &["route", "add", "198.18.0.0/24", "dev", "fib0"]);
        let coverage = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24));
        let event = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let event = recv_kernel_route_event(&mut kernel_events)
                    .await
                    .expect("route event stream closed");
                if event.prefix == Some(coverage) {
                    break event;
                }
            }
        })
        .await
        .expect("covering route notification");
        let retry_keys = matching_unresolved_holds(&event, &unresolved);
        assert_eq!(retry_keys, BTreeSet::from([key(prefix)]));

        reconcile_once_with_events(
            &config(),
            &rib_with_routes(vec![desired]),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::Keys(retry_keys),
            &CancellationToken::new(),
        )
        .await;
        let installed = route_show(1000, prefix_text);
        assert!(
            installed.contains("via 198.18.0.1"),
            "route missing: {installed}"
        );
        assert!(unresolved.routes.is_empty());
        assert_eq!(status_rx.borrow()[0].state, FibRuntimeState::Installed);

        reconcile_once(
            &config(),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        run("ip", &["route", "del", "198.18.0.0/24", "dev", "fib0"]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the IPv6 netns scenario keeps errno proof, hold, event retry, and cleanup together"
    )]
    async fn netns_general_unicast_fib_ipv6_unresolved_retry_on_covering_route_event() {
        if !netns_gate() {
            eprintln!(
                "skipping: set EVPN_LINUX_NETNS=1 to run privileged IPv6 unresolved FIB test"
            );
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("unresolved-v6");
            setup_ipv6_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_ipv6_unresolved_retry_on_covering_route_event",
            );
            return;
        }

        let prefix = Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 0),
            64,
        ));
        let prefix_text = "2001:db8:ffff::/64";
        let gateway = ip("2001:db8:1::1");
        let desired = route(prefix, gateway);
        let metrics = metrics();
        let mut fib = LinuxUnicastFib::connect(metrics.clone()).expect("LinuxUnicastFib::connect");
        let mut kernel_events = fib.take_kernel_route_events();
        let mut owned = FibOwnedState::default();
        let mut unresolved = UnresolvedHolds::default();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, mut event_rx) = broadcast::channel(16);

        assert_raw_unresolved_errno(&fib, fib_route(prefix, gateway), -libc::EHOSTUNREACH).await;
        reconcile_once_with_events(
            &config(),
            &rib_with_routes(vec![desired.clone()]),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::None,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(route_show_v6(1000, prefix_text).trim().len(), 0);
        assert!(owned.routes.is_empty());
        assert_eq!(unresolved.routes.len(), 1);
        assert_eq!(status_rx.borrow()[0].state, FibRuntimeState::Unresolved);
        assert_eq!(status_rx.borrow()[0].reason, "next_hop_unresolved");
        assert!(event_rx.try_recv().is_err());

        run(
            "ip",
            &["-6", "route", "add", "2001:db8:1::/64", "dev", "fib0"],
        );
        let coverage = Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            64,
        ));
        let event = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let event = recv_kernel_route_event(&mut kernel_events)
                    .await
                    .expect("route event stream closed");
                if event.prefix == Some(coverage) {
                    break event;
                }
            }
        })
        .await
        .expect("IPv6 covering route notification");
        let retry_keys = matching_unresolved_holds(&event, &unresolved);
        assert_eq!(retry_keys, BTreeSet::from([key(prefix)]));

        reconcile_once_with_events(
            &config(),
            &rib_with_routes(vec![desired]),
            &mut fib,
            &metrics,
            &status_tx,
            &event_tx,
            &mut owned,
            &mut unresolved,
            HeldRetry::Keys(retry_keys),
            &CancellationToken::new(),
        )
        .await;
        let installed = route_show_v6(1000, prefix_text);
        assert!(
            installed.contains("via 2001:db8:1::1"),
            "route missing: {installed}"
        );
        assert!(unresolved.routes.is_empty());
        assert_eq!(status_rx.borrow()[0].state, FibRuntimeState::Installed);

        reconcile_once(
            &config(),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        run(
            "ip",
            &["-6", "route", "del", "2001:db8:1::/64", "dev", "fib0"],
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_prefsrc_alias() {
        if !netns_gate() {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged alias test");
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("prefsrc");
            setup_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_prefsrc_alias");
            return;
        }
        let prefix = "203.0.113.0/24";
        let mut fib = LinuxUnicastFib::connect(BgpMetrics::new()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut config = config();
        config.owned_state_path = Some(dir.path().join("fib-owned.json"));
        let (status, rx) = watch::channel(Arc::default());
        let mut owned = one_owned_route();
        let installed = owned.routes[&key(v4(24))].clone();
        fib.apply(&FibOp::Add(installed.clone())).await.unwrap();
        run(
            "ip",
            &[
                "route",
                "prepend",
                "table",
                "1000",
                prefix,
                "via",
                "192.0.2.1",
                "src",
                "192.0.2.2",
                "metric",
                "200",
                "proto",
                "bgp",
            ],
        );
        let before = route_show(1000, prefix);
        assert_eq!(before.lines().count(), 2, "{before}");
        assert!(
            before.lines().next().unwrap().contains("src 192.0.2.2"),
            "{before}"
        );
        // End replay with two indistinguishable kernel rows. Neither a
        // completed pass nor a same-boot restart should grant a new hold.
        let (sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &config, &metrics());
        sender.send_modify(|state| state.waiting[0] = false);
        owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
        owned.receipt_pending = true;
        reconcile_once(
            &config,
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics(),
            &status,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            route_show(1000, prefix),
            before,
            "withdrawal changed a route"
        );
        assert_eq!(owned.routes[&installed.key], installed);
        assert_eq!(rx.borrow()[0].reason, "foreign_route_exists");
        owned = load_owned_state(&config);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut owned, &config, &metrics());
        let blocked = &owned.routes[&installed.key];
        assert_eq!(blocked.replay, Replay::Ended);
        assert!(!owned.awaits_best(blocked), "blocked route waits again");
        drain_owned(&config, &mut fib, &metrics(), &status, &mut owned).await;
        assert_eq!(route_show(1000, prefix), before, "drain changed a route");
        assert_eq!(owned.routes[&installed.key], installed);

        // Once the operator removes the prepended alias, the receipt still
        // authorizes cleanup of the original route.
        delete_route_any(1000, prefix);
        let remaining = route_show(1000, prefix);
        assert_eq!(remaining.lines().count(), 1);
        assert!(!remaining.contains("src 192.0.2.2"));
        drain_owned(&config, &mut fib, &metrics(), &status, &mut owned).await;
        assert!(owned.routes.is_empty());
        assert_eq!(route_show(1000, prefix), "");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_ipv4_aliases() {
        if !netns_gate() {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged alias test");
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("aliases");
            setup_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_ipv4_aliases");
            return;
        }
        let prefix = "203.0.113.0/24";
        let mut fib = LinuxUnicastFib::connect(BgpMetrics::new()).unwrap();
        let config = config();
        let (status, rx) = watch::channel(Arc::default());
        for protocol in ["static", "bgp"] {
            for placement in ["prepend", "append"] {
                let mut owned = one_owned_route();
                let installed = owned.routes[&key(v4(24))].clone();
                fib.apply(&FibOp::Add(installed.clone())).await.unwrap();
                run(
                    "ip",
                    &[
                        "route",
                        placement,
                        "table",
                        "1000",
                        prefix,
                        "via",
                        "192.0.2.9",
                        "metric",
                        "200",
                        "proto",
                        protocol,
                    ],
                );
                let before = route_show(1000, prefix);
                assert_eq!(before.lines().count(), 2, "{before}");
                let foreign = before
                    .lines()
                    .find(|line| line.contains("via 192.0.2.9 "))
                    .unwrap();
                let first = placement == "prepend";
                assert_eq!(before.lines().next().unwrap() == foreign, first);
                reconcile_once(
                    &config,
                    &rib_with_routes(vec![route(v4(24), ip("192.0.2.3"))]),
                    &mut fib,
                    &metrics(),
                    &status,
                    &mut owned,
                    &CancellationToken::new(),
                )
                .await;
                let after = route_show(1000, prefix);
                assert!(after.lines().any(|line| line == foreign), "{after}");
                if first {
                    assert_eq!(before, after);
                    assert_eq!(rx.borrow()[0].reason, "foreign_route_exists");
                    assert_eq!(owned.routes[&installed.key], installed);
                } else {
                    assert!(after.contains("via 192.0.2.3 "), "{after}");
                }
                if protocol == "bgp" {
                    drain_owned(&config, &mut fib, &metrics(), &status, &mut owned).await;
                } else {
                    reconcile_once(
                        &config,
                        &rib_with_routes(Vec::new()),
                        &mut fib,
                        &metrics(),
                        &status,
                        &mut owned,
                        &CancellationToken::new(),
                    )
                    .await;
                }
                assert_eq!(
                    route_show(1000, prefix).lines().collect::<Vec<_>>(),
                    [foreign]
                );
                assert!(owned.routes.is_empty());
                delete_route_any(1000, prefix);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the netns scenario keeps setup, convergence, and cleanup in one receipt"
    )]
    async fn netns_general_unicast_fib_runtime_round_trip() {
        if !netns_gate() {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged general FIB netns test");
            return;
        }

        if !is_inner_netns() {
            let ns = NetnsFixture::create("general");
            setup_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_runtime_round_trip");
            return;
        }

        let prefix = v4(24);
        let prefix_text = "203.0.113.0/24";
        let foreign_prefix = "198.51.100.0/24";
        let mut fib =
            LinuxUnicastFib::connect(BgpMetrics::new()).expect("LinuxUnicastFib::connect");
        let mut owned = FibOwnedState::default();
        let metrics = metrics();
        let (status_tx, status_rx) = watch::channel(Arc::new(FibStatusRows::default()));

        // Empty [[fib_tables]] means no kernel install even when the
        // RIB has a best route.
        reconcile_once(
            &FibRuntimeConfig {
                tables: vec![],
                owned_state_path: None,
                policies: Policies::default(),
                accepted: None,
                owned_state_directory: None,
                multipath_relax: false,
                link_bandwidth_weighted: false,
            },
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "disabled config should not install {prefix_text}"
        );

        // A foreign route at the target key is preserved and surfaced
        // as a rejected row instead of being overwritten.
        add_static_route(1000, prefix_text);
        reconcile_once(
            &config(),
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let foreign = route_show(1000, prefix_text);
        assert!(
            foreign.contains("proto static"),
            "foreign route changed: {foreign}"
        );
        assert!(owned.routes.is_empty());
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "foreign_route_exists");
        delete_route(1000, prefix_text);
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "foreign setup route was not removed before install phase"
        );

        // Configured table receives the BGP-selected best route with
        // table id, metric, prefix, gateway, and proto bgp.
        reconcile_once(
            &config(),
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let installed = route_show(1000, prefix_text);
        assert!(
            installed.contains(prefix_text),
            "route missing: {installed}"
        );
        assert!(
            installed.contains("via 192.0.2.1"),
            "gateway missing: {installed}"
        );
        assert!(
            installed.contains("proto bgp"),
            "proto bgp missing: {installed}"
        );
        assert!(
            installed.contains("metric 200"),
            "metric missing: {installed}"
        );
        let dumped = dump_configured_routes(
            fib.test_request_handle(),
            &config().tables,
            fib.route_dump_capability,
            DumpScope::Full,
        )
        .await
        .expect("dump_configured_routes");
        let installed_key = key(prefix);
        assert_eq!(
            dumped
                .routes
                .get(&installed_key)
                .map(|r| r.target.primary()),
            Some(ip("192.0.2.1"))
        );
        assert_eq!(
            dumped.routes.get(&installed_key).map(|r| r.protocol),
            Some(crate::config::DEFAULT_FIB_PROTOCOL)
        );

        // Withdraw removes owned rows only; unrelated foreign rows survive.
        add_static_route(1000, foreign_prefix);

        // The strict AF_UNSPEC table request retains both address families and
        // both owned/foreign protocols inside a managed table, while excluding
        // an identically shaped row from an unrelated table. Compare it with a
        // separate legacy (non-strict) socket's userspace-filtered snapshot so
        // the optimized path proves identical final semantics.
        let bgp_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64));
        let static_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:200::".parse().unwrap(), 64));
        run(
            "ip",
            &[
                "-6",
                "route",
                "add",
                "table",
                "1000",
                "2001:db8:100::/64",
                "dev",
                "fib0",
                "metric",
                "200",
                "proto",
                "bgp",
            ],
        );
        run(
            "ip",
            &[
                "-6",
                "route",
                "add",
                "table",
                "1000",
                "2001:db8:200::/64",
                "dev",
                "fib0",
                "metric",
                "200",
                "proto",
                "static",
            ],
        );
        add_static_route(2000, "192.0.2.128/25");

        let filtered = dump_configured_routes(
            fib.test_request_handle(),
            &config().tables,
            fib.route_dump_capability,
            DumpScope::Full,
        )
        .await
        .expect("filtered dump");
        assert_eq!(
            fib.route_dump_capability,
            RouteDumpCapability::KernelTableFiltered,
            "the netns receipt requires strict kernel table filtering"
        );
        let (mut legacy_connection, legacy_handle, _) =
            rtnetlink::new_connection().expect("legacy NETLINK_ROUTE socket");
        // Explicit NLMSG_DONE is how a complete dump is distinguished from a
        // connection that died mid-stream.
        legacy_connection.set_forward_done(true);
        let legacy_task = tokio::spawn(legacy_connection);
        let legacy = dump_configured_routes(
            &legacy_handle,
            &config().tables,
            RouteDumpCapability::GlobalOnly,
            DumpScope::Full,
        )
        .await
        .expect("legacy global dump");
        drop(legacy_handle);
        legacy_task.abort();

        assert_eq!(filtered, legacy);
        assert_eq!(filtered.routes.len(), 4);
        assert_eq!(
            filtered
                .routes
                .get(&key(bgp_v6))
                .map(|route| route.protocol),
            Some(crate::config::DEFAULT_FIB_PROTOCOL)
        );
        assert_eq!(
            filtered
                .routes
                .get(&key(static_v6))
                .map(|route| route.protocol),
            Some(4)
        );
        assert!(!filtered.routes.contains_key(&FibRouteKey {
            table_id: 2000,
            metric: 200,
            prefix: Prefix::V4(Ipv4Prefix::new("192.0.2.128".parse().unwrap(), 25)),
        }));
        assert!(
            dump_configured_routes(
                fib.test_request_handle(),
                &[],
                RouteDumpCapability::KernelTableFiltered,
                DumpScope::Full,
            )
            .await
            .expect("empty filtered dump")
            .routes
            .is_empty()
        );

        try_run(
            "ip",
            &["-6", "route", "del", "table", "1000", "2001:db8:100::/64"],
        );
        try_run(
            "ip",
            &["-6", "route", "del", "table", "1000", "2001:db8:200::/64"],
        );
        delete_route(2000, "192.0.2.128/25");
        reconcile_once(
            &config(),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "withdraw left owned route installed"
        );
        let foreign_still_present = route_show(1000, foreign_prefix);
        assert!(
            foreign_still_present.contains("proto static"),
            "foreign route was not preserved: {foreign_still_present}"
        );

        // Missing external delete is idempotent and must not wedge owned state.
        reconcile_once(
            &config(),
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        delete_route(1000, prefix_text);
        reconcile_once(
            &config(),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(owned.routes.is_empty());

        // External replacement of an owned row releases rustbgpd ownership
        // without deleting the replacement, and a later BGP withdraw must
        // leave that foreign route untouched.
        reconcile_once(
            &config(),
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        replace_static_route(1000, prefix_text, "192.0.2.99");
        reconcile_once(
            &config(),
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(owned.routes.is_empty());
        let drifted = route_show(1000, prefix_text);
        assert!(
            drifted.contains("via 192.0.2.99") && drifted.contains("proto static"),
            "drifted route was not preserved: {drifted}"
        );
        let statuses = status_rx.borrow().as_ref().clone();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FibRuntimeState::Rejected);
        assert_eq!(statuses[0].reason, "owned_route_drifted");
        reconcile_once(
            &config(),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let drifted_after_withdraw = route_show(1000, prefix_text);
        assert!(
            drifted_after_withdraw.contains("via 192.0.2.99")
                && drifted_after_withdraw.contains("proto static"),
            "withdraw deleted drifted foreign route: {drifted_after_withdraw}"
        );
        delete_route_any(1000, prefix_text);
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "drift cleanup route remained installed"
        );

        // Shutdown drain removes daemon-owned routes and clears status.
        reconcile_once(
            &config(),
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        drain_owned(&config(), &mut fib, &metrics, &status_tx, &mut owned).await;
        assert!(owned.routes.is_empty());
        assert!(status_rx.borrow().is_empty());
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "shutdown drain left owned route installed"
        );
        let foreign_after_drain = route_show(1000, foreign_prefix);
        assert!(
            foreign_after_drain.contains("proto static"),
            "shutdown drain removed foreign route: {foreign_after_drain}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_ipv4_via_ipv6_link_local_round_trip() {
        if !netns_gate() {
            eprintln!(
                "skipping: set EVPN_LINUX_NETNS=1 to run privileged link-local FIB netns test"
            );
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("llfib");
            setup_link_local_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_ipv4_via_ipv6_link_local_round_trip",
            );
            return;
        }

        let prefix = v4(24);
        let prefix_text = "203.0.113.0/24";
        let scope_ifindex = ifindex("fib0");
        let mut fib =
            LinuxUnicastFib::connect(BgpMetrics::new()).expect("LinuxUnicastFib::connect");
        let mut owned = FibOwnedState::default();
        let metrics = metrics();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let route = scoped_route(prefix, ip("fe80::2"), scope_ifindex);

        reconcile_once(
            &config(),
            &rib_with_routes(vec![route]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let installed = route_show(1000, prefix_text);
        assert!(
            installed.contains("via inet6 fe80::2"),
            "link-local gateway missing: {installed}"
        );
        assert!(
            installed.contains("dev fib0"),
            "egress device missing: {installed}"
        );
        assert!(
            installed.contains("proto bgp"),
            "proto bgp missing: {installed}"
        );
        assert!(
            installed.contains("metric 200"),
            "metric missing: {installed}"
        );
        let dumped = dump_configured_routes(
            fib.test_request_handle(),
            &config().tables,
            fib.route_dump_capability,
            DumpScope::Full,
        )
        .await
        .expect("dump_configured_routes");
        let dumped_target = &dumped
            .routes
            .get(&key(prefix))
            .expect("dumped route")
            .target;
        assert_eq!(
            dumped_target.next_hops.as_slice(),
            &[FibNextHop::scoped(ip("fe80::2"), scope_ifindex)]
        );

        reconcile_once(
            &config(),
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "withdraw left link-local route installed"
        );
        assert!(owned.routes.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the link-local netns scenario keeps initial install, link down/up recovery, and shutdown drain together"
    )]
    async fn netns_general_unicast_fib_link_local_recovers_after_link_down_up() {
        async fn wait_state(
            rx: &mut watch::Receiver<Arc<FibStatusRows>>,
            prefix: Prefix,
            want: FibRuntimeState,
        ) {
            tokio::time::timeout(EVENT_WAKE_BUDGET, async {
                loop {
                    if rx
                        .borrow()
                        .iter()
                        .any(|row| row.prefix == prefix && row.state == want)
                    {
                        return;
                    }
                    rx.changed().await.expect("status watch closed");
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "timed out waiting for {prefix} to reach {want:?}; current={:?}",
                    rx.borrow()
                )
            });
        }

        if !netns_gate() {
            eprintln!(
                "skipping: set EVPN_LINUX_NETNS=1 to run privileged link-local link-up FIB test"
            );
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("ll-linkup");
            setup_link_local_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_link_local_recovers_after_link_down_up",
            );
            return;
        }

        let v6_prefix = Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 0),
            64,
        ));
        let v6_text = "2001:db8:ffff::/64";
        let v4_prefix = v4(24);
        let v4_text = "203.0.113.0/24";
        let scope_ifindex = ifindex("fib0");
        let mut v6_route = scoped_route(v6_prefix, ip("fe80::2"), scope_ifindex);
        v6_route.origin_type = RouteOrigin::Ibgp;
        let mut v4_route = scoped_route(v4_prefix, ip("fe80::2"), scope_ifindex);
        v4_route.origin_type = RouteOrigin::Ibgp;

        // Static RIB serving the two iBGP link-local routes: no RIB events are
        // ever emitted after startup, proving recovery comes solely from kernel
        // notifications rather than RIB activity or the 30 s periodic backstop.
        let rib_tx = rib_with_routes(vec![v6_route, v4_route]);
        let metrics = metrics();
        let fib = LinuxUnicastFib::connect(metrics.clone()).expect("LinuxUnicastFib::connect");
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _event_rx) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics,
            status_tx,
            event_tx,
            shutdown.clone(),
            None,
        );

        // 1. Both routes install initially.
        wait_state(&mut status_rx, v6_prefix, FibRuntimeState::Installed).await;
        wait_state(&mut status_rx, v4_prefix, FibRuntimeState::Installed).await;
        assert!(route_show_v6(1000, v6_text).contains("via fe80::2"));
        assert!(route_show(1000, v4_text).contains("via inet6 fe80::2"));

        // 2. Link down while iBGP session stays up (no RIB withdrawal): kernel
        // deletes the routes; the actor reacts to RTM_DELROUTE, hits ENETDOWN,
        // and holds both scoped link-local routes as Unresolved (not Failed).
        run("ip", &["link", "set", "fib0", "down"]);
        wait_state(&mut status_rx, v6_prefix, FibRuntimeState::Unresolved).await;
        wait_state(&mut status_rx, v4_prefix, FibRuntimeState::Unresolved).await;
        assert_eq!(route_show_v6(1000, v6_text).trim(), "");
        assert_eq!(route_show(1000, v4_text).trim(), "");

        // 3. Link back up (no RIB event): both IPv6 and IPv4-via-link-local
        // routes must be reinstalled well within EVENT_WAKE_BUDGET (5 s),
        // ahead of the 30 s periodic pass.
        run("ip", &["link", "set", "fib0", "up"]);
        wait_state(&mut status_rx, v6_prefix, FibRuntimeState::Installed).await;
        wait_state(&mut status_rx, v4_prefix, FibRuntimeState::Installed).await;
        let v6_back = route_show_v6(1000, v6_text);
        assert!(
            v6_back.contains("via fe80::2") && v6_back.contains("dev fib0"),
            "IPv6 link-local route missing after link-up: {v6_back}"
        );
        let v4_back = route_show(1000, v4_text);
        assert!(
            v4_back.contains("via inet6 fe80::2") && v4_back.contains("dev fib0"),
            "IPv4-via-link-local route missing after link-up: {v4_back}"
        );

        // 4. Repeat with addrgenmode none so link-up emits no fe80::/64 route
        // notification — RTNLGRP_LINK must still wake the holds within budget.
        run("ip", &["link", "set", "fib0", "addrgenmode", "none"]);
        run("ip", &["link", "set", "fib0", "down"]);
        wait_state(&mut status_rx, v6_prefix, FibRuntimeState::Unresolved).await;
        wait_state(&mut status_rx, v4_prefix, FibRuntimeState::Unresolved).await;
        run("ip", &["link", "set", "fib0", "up"]);
        wait_state(&mut status_rx, v6_prefix, FibRuntimeState::Installed).await;
        wait_state(&mut status_rx, v4_prefix, FibRuntimeState::Installed).await;
        assert!(route_show_v6(1000, v6_text).contains("via fe80::2"));
        assert!(route_show(1000, v4_text).contains("via inet6 fe80::2"));

        shutdown.cancel();
        handle.shutdown().await;
        assert_eq!(route_show_v6(1000, v6_text).trim(), "");
        assert_eq!(route_show(1000, v4_text).trim(), "");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "netns test covers initial install, silent link-down deletion, and link-up recovery under both default and addrgenmode none"
    )]
    async fn netns_general_unicast_fib_ipv4_link_local_recovers_after_silent_link_down_up() {
        async fn wait_installed_in_kernel(
            query_count: &AtomicUsize,
            min_passes: usize,
            prefix_text: &str,
        ) {
            tokio::time::timeout(EVENT_WAKE_BUDGET, async {
                loop {
                    if query_count.load(Ordering::SeqCst) > min_passes {
                        let shown = route_show(1000, prefix_text);
                        if shown.contains("via inet6 fe80::2") && shown.contains("dev fib0") {
                            return;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "timed out waiting for IPv4-via-link-local route {prefix_text} to recover \
                     (passes={}, route_show={:?})",
                    query_count.load(Ordering::SeqCst),
                    route_show(1000, prefix_text),
                )
            });
        }

        async fn wait_reconciler_idle(query_count: &AtomicUsize) -> usize {
            let quiet_for = Duration::from_millis(1500);
            tokio::time::timeout(Duration::from_secs(10), async {
                let mut observed = query_count.load(Ordering::SeqCst);
                let mut quiet_since = tokio::time::Instant::now();
                loop {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let current = query_count.load(Ordering::SeqCst);
                    if current != observed {
                        observed = current;
                        quiet_since = tokio::time::Instant::now();
                    } else if quiet_since.elapsed() >= quiet_for {
                        return observed;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "reconciler did not become idle within 10s (passes={})",
                    query_count.load(Ordering::SeqCst),
                )
            })
        }

        if !netns_gate() {
            eprintln!(
                "skipping: set EVPN_LINUX_NETNS=1 to run privileged IPv4-only link-local link-up FIB test"
            );
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("ll-v4-linkup");
            setup_link_local_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_ipv4_link_local_recovers_after_silent_link_down_up",
            );
            return;
        }

        let v4_prefix = v4(24);
        let v4_text = "203.0.113.0/24";
        let scope_ifindex = ifindex("fib0");
        let mut v4_route = scoped_route(v4_prefix, ip("fe80::2"), scope_ifindex);
        v4_route.origin_type = RouteOrigin::Ibgp;

        // Only the IPv4-via-IPv6-link-local route is present (no IPv6 route).
        // On link-down Linux deletes it silently without emitting RTM_DELROUTE,
        // so no pass runs and the route stays in `owned.routes` (never held as
        // Unresolved). Recovery on link-up depends solely on the LinkUp drift
        // wake in `kernel_route_drift_wakes`.
        let (rib_tx, query_count, _candidates_tx) = rib_with_events(vec![v4_route]);
        let metrics = metrics();
        let fib = LinuxUnicastFib::connect(metrics.clone()).expect("LinuxUnicastFib::connect");
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _event_rx) = broadcast::channel(16);
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics,
            status_tx,
            event_tx,
            shutdown.clone(),
            None,
        );

        // 1. Initial install.
        tokio::time::timeout(EVENT_WAKE_BUDGET, async {
            loop {
                if status_rx
                    .borrow()
                    .iter()
                    .any(|row| row.prefix == v4_prefix && row.state == FibRuntimeState::Installed)
                {
                    return;
                }
                status_rx.changed().await.expect("status watch closed");
            }
        })
        .await
        .expect("initial IPv4-via-link-local install timed out");
        assert!(route_show(1000, v4_text).contains("via inet6 fe80::2"));

        // 2. Default addrgenmode: link-down deletes the route silently without
        // waking a reconcile pass; link-up wakes via RTNLGRP_LINK and reinstalls
        // within EVENT_WAKE_BUDGET.
        for addrgenmode_none in [false, true] {
            if addrgenmode_none {
                run("ip", &["link", "set", "fib0", "addrgenmode", "none"]);
            }
            // Wait until no reconcile passes have fired for 1.5 s (covering
            // delayed linkwatch operstate RTM_NEWLINK events after link-up as
            // well as the RTM_NEWLINK emitted by `addrgenmode none`).
            let passes_before_down = wait_reconciler_idle(&query_count).await;
            run("ip", &["link", "set", "fib0", "down"]);
            assert_eq!(
                route_show(1000, v4_text).trim(),
                "",
                "kernel should silently delete IPv4-via-link-local route on link-down \
                 (addrgenmode_none={addrgenmode_none})"
            );
            // Wait past the drift debounce window to prove link-down caused no
            // reconcile pass (so the route was never placed into unresolved holds).
            tokio::time::sleep(Duration::from_millis(600)).await;
            assert_eq!(
                query_count.load(Ordering::SeqCst),
                passes_before_down,
                "no pass should run on silent IPv4-via-link-local link-down \
                 (addrgenmode_none={addrgenmode_none})"
            );

            run("ip", &["link", "set", "fib0", "up"]);
            wait_installed_in_kernel(&query_count, passes_before_down, v4_text).await;
        }

        shutdown.cancel();
        handle.shutdown().await;
        assert_eq!(route_show(1000, v4_text).trim(), "");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the scenario takes one running actor through each way an interface leaves and returns"
    )]
    async fn netns_general_unicast_fib_ipv4_recovers_after_silent_link_loss() {
        // Next hops on the interface, on a VLAN of it, and behind a static
        // on-link route.
        const ROUTES: [(&str, &str); 3] = [
            ("203.0.113.0/24", "192.0.2.1"),
            ("203.0.113.0/25", "198.51.100.1"),
            ("203.0.113.0/26", "198.18.0.1"),
        ];

        fn installed(&(prefix, via): &(&str, &str)) -> bool {
            route_show(1000, prefix).contains(&format!("via {via} "))
        }

        async fn wait_installed(routes: &[(&str, &str)], after: &str) {
            tokio::time::timeout(EVENT_WAKE_BUDGET, async {
                while !routes.iter().all(installed) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                let shown = ROUTES.map(|(prefix, _)| route_show(1000, prefix));
                panic!("no recovery after {after}: {shown:?}")
            });
        }

        async fn wait_idle(passes: &AtomicUsize) -> usize {
            loop {
                let seen = passes.load(Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(800)).await;
                if passes.load(Ordering::SeqCst) == seen {
                    return seen;
                }
            }
        }

        fn set_up_links() {
            for args in [
                "link set fib0 up",
                "link set fib-peer up",
                "link add link fib0 name fib0.10 type vlan id 10",
                "addr add 198.51.100.2/24 dev fib0.10",
                "link set fib0.10 up",
                "route add 198.18.0.0/24 dev fib0",
            ] {
                run("ip", &args.split(' ').collect::<Vec<_>>());
            }
        }

        fn flap(down: Duration) {
            run("ip", &["link", "set", "fib0", "down"]);
            assert!(!ROUTES.iter().any(installed), "the routes left");
            std::thread::sleep(down);
            run("ip", &["link", "set", "fib0", "up"]);
        }

        if !netns_gate() {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the privileged link loss FIB test");
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("v4-link-loss");
            setup_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_ipv4_recovers_after_silent_link_loss",
            );
            return;
        }

        set_up_links();
        let routes = ROUTES.iter().zip(24..);
        let routes = routes.map(|((_, via), len)| route(v4(len), ip(via)));
        let (rib_tx, passes, _candidates_tx) = rib_with_events(routes.collect());
        let fib = LinuxUnicastFib::connect(metrics()).expect("LinuxUnicastFib::connect");
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let shutdown = CancellationToken::new();
        let handle = spawn_with_fib(
            config(),
            rib_tx.clone(),
            rib_tx,
            fib,
            metrics(),
            status_tx,
            broadcast::channel(16).0,
            shutdown.clone(),
            None,
        );
        wait_installed(&ROUTES, "the start").await;

        // Shorter and longer than the wait before a pass. The static route
        // leaves too, and returns when something adds it again.
        for down in [Duration::ZERO, Duration::from_millis(600)] {
            wait_idle(&passes).await;
            flap(down);
            wait_installed(&ROUTES[..2], "a flap").await;
            wait_idle(&passes).await;
            assert!(!installed(&ROUTES[2]));
            run("ip", &["route", "add", "198.18.0.0/24", "dev", "fib0"]);
            wait_installed(&ROUTES, "the return of the static route").await;
        }

        // The same name with another interface index.
        wait_idle(&passes).await;
        run("ip", &["link", "del", "fib0"]);
        assert!(!ROUTES.iter().any(installed), "the routes left");
        for args in [
            "link add fib0 type veth peer name fib-peer",
            "addr add 192.0.2.2/24 dev fib0",
        ] {
            run("ip", &args.split(' ').collect::<Vec<_>>());
        }
        set_up_links();
        wait_installed(&ROUTES, "the interface was created again").await;

        // Repeated flaps cost at most one pass per wait and don't postpone it.
        let before = wait_idle(&passes).await;
        let started = tokio::time::Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            flap(Duration::ZERO);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let during = passes.load(Ordering::SeqCst) - before;
        assert!(during > 1, "the flaps starve the pass");
        wait_installed(&ROUTES[..2], "repeated flaps").await;
        let most = started.elapsed().as_millis() / ROUTE_EVENT_DEBOUNCE.as_millis() + 1;
        assert!(during as u128 <= most, "{during} passes, at most {most}");

        // A link that no owned route uses, as on a host with containers. No
        // route waits for its next hop, which any covering route would wake.
        run("ip", &["route", "add", "198.18.0.0/24", "dev", "fib0"]);
        wait_installed(&ROUTES, "the last flap").await;
        let before = wait_idle(&passes).await;
        for args in [
            "link add br0 type bridge",
            "link add cont0 type veth peer name cont1",
            "link set cont0 master br0",
            "link set cont1 up",
            "link set cont0 up",
            "addr add 172.17.0.1/16 dev br0",
            "link set br0 up",
            "route add default via 192.0.2.254",
        ] {
            run("ip", &args.split(' ').collect::<Vec<_>>());
        }
        assert_eq!(wait_idle(&passes).await, before, "an unrelated link");

        shutdown.cancel();
        handle.shutdown().await;
        assert!(!ROUTES.iter().any(installed), "the drain left a route");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the ECMP netns scenario keeps setup, convergence, and cleanup in one receipt"
    )]
    async fn netns_general_unicast_fib_ecmp_round_trip() {
        if !netns_gate() {
            eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged ECMP FIB netns test");
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("ecmp");
            setup_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_ecmp_round_trip");
            return;
        }

        let prefix = v4(24);
        let prefix_text = "203.0.113.0/24";
        let mut fib =
            LinuxUnicastFib::connect(BgpMetrics::new()).expect("LinuxUnicastFib::connect");
        let mut owned = FibOwnedState::default();
        let metrics = metrics();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let config = FibRuntimeConfig {
            tables: vec![{
                let mut table = table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
                table.maximum_paths = Some(2);
                table
            }],
            owned_state_path: None,
            policies: Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        };
        // Both gateways are on-link in 192.0.2.0/24 (fib0), so the kernel can
        // resolve a via-only multipath route.
        let two_paths = || {
            vec![
                route(prefix, ip("192.0.2.1")),
                route(prefix, ip("192.0.2.3")),
            ]
        };

        // Install two equal-cost next-hops → kernel RTA_MULTIPATH route.
        reconcile_once(
            &config,
            &rib_with_routes(two_paths()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let installed = route_show(1000, prefix_text);
        assert!(
            installed.contains("nexthop via 192.0.2.1"),
            "first ECMP nexthop missing: {installed}"
        );
        assert!(
            installed.contains("nexthop via 192.0.2.3"),
            "second ECMP nexthop missing: {installed}"
        );
        assert!(
            installed.contains("proto bgp"),
            "proto bgp missing: {installed}"
        );

        // Failover: drop one path → collapses to the survivor as a single
        // RTA_GATEWAY (no `nexthop` stanzas).
        reconcile_once(
            &config,
            &rib_with_routes(vec![route(prefix, ip("192.0.2.1"))]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let survivor = route_show(1000, prefix_text);
        assert!(
            survivor.contains("via 192.0.2.1"),
            "survivor nexthop missing: {survivor}"
        );
        assert!(
            !survivor.contains("nexthop"),
            "shrunk route should not be multipath: {survivor}"
        );

        // Widen back to two paths.
        reconcile_once(
            &config,
            &rib_with_routes(two_paths()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let widened = route_show(1000, prefix_text);
        assert!(
            widened.contains("nexthop via 192.0.2.1") && widened.contains("nexthop via 192.0.2.3"),
            "widen back to ECMP failed: {widened}"
        );

        // Withdraw removes the owned multipath route.
        reconcile_once(
            &config,
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "withdraw left ECMP route installed"
        );
        assert!(owned.routes.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_weighted_round_trip() {
        if !netns_gate() {
            eprintln!(
                "skipping: set EVPN_LINUX_NETNS=1 to run privileged weighted-ECMP FIB netns test"
            );
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("wecmp");
            setup_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_weighted_round_trip");
            return;
        }

        let prefix = v4(24);
        let prefix_text = "203.0.113.0/24";
        let mut fib =
            LinuxUnicastFib::connect(BgpMetrics::new()).expect("LinuxUnicastFib::connect");
        let mut owned = FibOwnedState::default();
        let metrics = metrics();
        let (status_tx, _status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let config = FibRuntimeConfig {
            tables: vec![{
                let mut table = table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
                table.maximum_paths = Some(2);
                table
            }],
            link_bandwidth_weighted: true,
            ..config()
        };
        // Best .1 weighted 256, sibling .3 weighted 64 (a 4:1 bandwidth ratio).
        // Both gateways are on-link in 192.0.2.0/24 (fib0).
        let weighted_candidate = || FibInstallCandidate {
            next_hops: vec![
                FibInstallNextHop {
                    next_hop: ip("192.0.2.1"),
                    link_local_next_hop: None,
                    next_hop_scope: None,
                    peer: PeerId::from_addr(ip("198.51.100.1")),
                    path_id: 0,
                    weight: 256,
                },
                FibInstallNextHop {
                    next_hop: ip("192.0.2.3"),
                    link_local_next_hop: None,
                    next_hop_scope: None,
                    peer: PeerId::from_addr(ip("198.51.100.1")),
                    path_id: 0,
                    weight: 64,
                },
            ],
            best: route(prefix, ip("192.0.2.1")),
        };

        // Install a weighted RTA_MULTIPATH route and confirm the kernel stored
        // the per-next-hop weights (iproute2 prints `weight = rtnh_hops + 1`).
        reconcile_once(
            &config,
            &rib_with_candidates(vec![weighted_candidate()]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        let installed = route_show(1000, prefix_text);
        assert!(
            installed.contains("nexthop via 192.0.2.1") && installed.contains("weight 256"),
            "high-bandwidth nexthop missing its weight: {installed}"
        );
        assert!(
            installed.contains("nexthop via 192.0.2.3") && installed.contains("weight 64"),
            "low-bandwidth nexthop missing its weight: {installed}"
        );

        // Re-running the identical weighted set must not reprogram (diff stable).
        reconcile_once(
            &config,
            &rib_with_candidates(vec![weighted_candidate()]),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            route_show(1000, prefix_text).contains("weight 256"),
            "weighted route disappeared on idempotent re-reconcile"
        );

        // Withdraw removes the owned weighted route.
        reconcile_once(
            &config,
            &rib_with_routes(Vec::new()),
            &mut fib,
            &metrics,
            &status_tx,
            &mut owned,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            route_show(1000, prefix_text).trim().is_empty(),
            "withdraw left weighted route installed"
        );
        assert!(owned.routes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_frozen_table_does_not_install_an_unsent_target_over_the_cap() {
        for hold in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fib-owned.json");
            let mut cfg = config();
            cfg.owned_state_path = Some(path.clone());
            cfg.tables[0].max_routes = Some(1);
            let mut owned = one_owned_route();
            let mut fib = installed_fib(&owned);
            let (hook, saved) = capture_file_at_apply(path.clone());
            fib.on_apply = Some(hook);
            fib.fail_apply.push(FibApplyError::Other("refused".into()));
            let new = route(v4(25), ip("192.0.2.2"));
            let rib = rib_with_routes(vec![new.clone()]);
            reconcile_config_for_test(cfg.clone(), rib, &mut fib, &mut owned).await;
            assert!(matches!(fib.applied.as_slice(), [FibOp::Remove(_)]));
            // Crash at the first request. The old best also returns before the first scan.
            restore_crash_file(&path, saved.lock().unwrap()[0].as_ref());
            let mut next = load_owned_state(&cfg);
            assert_eq!(next.routes.len(), 2);
            if hold {
                let (_sender, window) = restart_watch([true, false]);
                restart::begin(&mut Some(window), &mut next, &cfg, &metrics());
            }
            fib.on_apply = None;
            fib.applied.clear();
            let both = rib_with_routes(vec![route(v4(24), ip("192.0.2.1")), new.clone()]);
            reconcile_config_for_test(cfg.clone(), both, &mut fib, &mut next).await;
            assert_eq!(
                fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
                [key(v4(24))]
            );
            reconcile_config_for_test(cfg, rib_with_routes(vec![new]), &mut fib, &mut next).await;
            assert_eq!(
                fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
                [key(v4(25))]
            );
        }
    }

    fn two_bests(first: &str, second: &str) -> mpsc::Sender<RibUpdate> {
        rib_with_routes(vec![route(v4(24), ip(first)), route(v4(25), ip(second))])
    }

    fn gateways(fib: &FakeFib) -> Vec<(FibRouteKey, IpAddr)> {
        let rows = fib.kernel.routes.iter();
        rows.map(|(key, row)| (*key, row.target.primary()))
            .collect()
    }

    // The crash came between the record and the withdrawal. One read leaves
    // out the only live row. Its slot must not go to the other record.
    #[tokio::test(start_paused = true)]
    async fn full_table_does_not_lend_the_slot_of_a_row_that_a_read_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut cfg = config();
        cfg.owned_state_path = Some(path.clone());
        cfg.tables[0].max_routes = Some(1);
        let live = fib_route(v4(25), ip("192.0.2.2"));
        let mut owned = FibOwnedState::default();
        owned.routes.insert(live.key, live.clone());
        let mut fib = installed_fib(&owned);
        let (hook, saved) = capture_file_at_apply(path.clone());
        fib.on_apply = Some(hook);
        fib.fail_apply.push(FibApplyError::Other("refused".into()));
        let new = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        reconcile_config_for_test(cfg.clone(), new, &mut fib, &mut owned).await;
        restore_crash_file(&path, saved.lock().unwrap()[0].as_ref());
        let mut next = load_owned_state(&cfg);
        assert_eq!(next.routes.len(), 2);
        fib.on_apply = None;
        fib.omit_once.insert(live.key);
        for _ in 0..2 {
            let both = two_bests("192.0.2.1", "192.0.2.2");
            reconcile_config_for_test(cfg.clone(), both, &mut fib, &mut next).await;
            assert_eq!(gateways(&fib), [(live.key, ip("192.0.2.2"))]);
        }
    }

    // The link went down with the daemon. Whatever the order of the answers,
    // the full table must not bring back the next hop from the record.
    #[tokio::test(start_paused = true)]
    async fn full_table_never_installs_from_the_record_of_an_earlier_process() {
        let old = [(key(v4(24)), ip("192.0.2.1"))];
        for (hold, answered_first) in [(true, true), (true, false), (false, false)] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = config();
            cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
            cfg.tables[0].max_routes = Some(1);
            let mut owned = FibOwnedState::default();
            let mut fib = FakeFib::default();
            let before = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
            reconcile_config_for_test(cfg.clone(), before, &mut fib, &mut owned).await;
            assert_eq!(gateways(&fib), old);
            fib.kernel.routes.clear();
            fib.applied.clear();
            let mut next = load_owned_state(&cfg);
            let (_sender, window) = restart_watch([true, false]);
            if hold {
                restart::begin(&mut Some(window), &mut next, &cfg, &metrics());
            }
            if answered_first {
                // The dump fails after the table accepted the new best path.
                fib.fail_dump = Some("lost dump".into());
                let new = rib_with_routes(vec![route(v4(24), ip("192.0.2.9"))]);
                reconcile_config_for_test(cfg.clone(), new, &mut fib, &mut next).await;
                fib.fail_dump = None;
            }
            for _ in 0..3 {
                let both = two_bests("192.0.2.9", "192.0.2.2");
                let statuses =
                    reconcile_config_for_test(cfg.clone(), both, &mut fib, &mut next).await;
                assert!(fib.applied.is_empty(), "{:?}", fib.applied);
                assert!(statuses.iter().any(|status| status.prefix == v4(24)
                    && status.state == FibRuntimeState::Rejected
                    && status.reason == "route_limit_exceeded"));
            }
            let fits = rib_with_routes(vec![route(v4(24), ip("192.0.2.9"))]);
            reconcile_config_for_test(cfg, fits, &mut fib, &mut next).await;
            assert_eq!(gateways(&fib), [(key(v4(24)), ip("192.0.2.9"))]);
        }
    }

    // A page fills the table, and only the exact lookup has the new best path.
    #[tokio::test(start_paused = true)]
    async fn full_table_from_a_page_never_installs_from_the_record() {
        let version = |generation| rustbgpd_rib::RoutePageVersion {
            epoch: 0,
            generation,
        };
        let page = [
            route(v4(25), ip("192.0.2.2")),
            route(v4(26), ip("192.0.2.2")),
        ];
        // With one route in the page, only page and answer together are too many.
        for (hold, in_page, live) in [
            (false, 2, false),
            (true, 2, false),
            (false, 1, false),
            (false, 1, true),
        ] {
            let mut cfg = config();
            cfg.tables[0].max_routes = Some(1);
            let old = fib_route(v4(24), ip("192.0.2.1")).recorded_only();
            let mut owned = FibOwnedState::default();
            owned.routes.insert(old.key, old);
            let (_sender, window) = restart_watch([true, false]);
            if hold {
                restart::begin(&mut Some(window), &mut owned, &cfg, &metrics());
            }
            let mut fib = FakeFib::default();
            if live {
                fib = installed_fib(&owned);
            }
            let rib = rib_with_page_and_exact_routes(
                page[..in_page].to_vec(),
                vec![route(v4(24), ip("192.0.2.9"))],
                version(1),
                version(2),
            );
            reconcile_config_for_test(cfg, rib, &mut fib, &mut owned).await;
            assert!(fib.applied.is_empty(), "{:?}", fib.applied);
        }
    }

    // One refused route must not keep the others of the full table away.
    #[tokio::test(start_paused = true)]
    async fn full_table_puts_back_other_rows_beside_a_refused_one() {
        let mut cfg = config();
        cfg.tables[0].max_routes = Some(2);
        let mut owned = one_owned_route();
        let second = fib_route(v4(25), ip("192.0.2.2"));
        owned.routes.insert(second.key, second.clone());
        let mut fib = FakeFib::default();
        fib.fail_apply.push(FibApplyError::Other("refused".into()));
        let three = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.1")),
            route(v4(25), ip("192.0.2.2")),
            route(v4(26), ip("192.0.2.2")),
        ]);
        reconcile_config_for_test(cfg, three, &mut fib, &mut owned).await;
        assert_eq!(gateways(&fib), [(second.key, ip("192.0.2.2"))]);
    }

    // A row that no read shows keeps its slot until the worker gives it up.
    #[tokio::test(start_paused = true)]
    async fn table_at_its_limit_frees_the_slot_of_a_missing_row_for_the_next_pass() {
        let mut cfg = config();
        cfg.tables[0].max_routes = Some(1);
        let mut owned = one_owned_route();
        let mut fib = FakeFib::default();
        let new = rib_with_routes(vec![route(v4(25), ip("192.0.2.2"))]);
        reconcile_config_for_test(cfg.clone(), new.clone(), &mut fib, &mut owned).await;
        assert!(gateways(&fib).is_empty(), "{:?}", fib.applied);
        reconcile_config_for_test(cfg, new, &mut fib, &mut owned).await;
        assert_eq!(gateways(&fib), [(key(v4(25)), ip("192.0.2.2"))]);
    }

    // A table exactly at its limit recovers by itself, also right after a
    // start, and always with the current next hop.
    #[tokio::test(start_paused = true)]
    async fn table_at_its_limit_recovers_changed_and_lost_rows() {
        for recorded in [false, true] {
            for (gateway, lost) in [
                ("192.0.2.9", false),
                ("192.0.2.1", true),
                ("192.0.2.9", true),
            ] {
                let mut cfg = config();
                cfg.tables[0].max_routes = Some(1);
                let mut owned = one_owned_route();
                let mut fib = installed_fib(&owned);
                if recorded {
                    let row = owned.routes.remove(&key(v4(24))).unwrap();
                    owned.routes.insert(row.key, row.recorded_only());
                }
                if lost {
                    fib.kernel.routes.clear();
                }
                let best = rib_with_routes(vec![route(v4(24), ip(gateway))]);
                reconcile_config_for_test(cfg, best, &mut fib, &mut owned).await;
                assert_eq!(gateways(&fib), [(key(v4(24)), ip(gateway))]);
                assert!(owned.routes[&key(v4(24))].seen());
            }
        }
    }

    // The uplink goes down and up under a running daemon with a full table.
    #[tokio::test(start_paused = true)]
    async fn full_table_puts_back_all_rows_after_a_link_loss() {
        let mut cfg = config();
        cfg.tables[0].max_routes = Some(2);
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib::default();
        let fits = two_bests("192.0.2.1", "192.0.2.2");
        reconcile_config_for_test(cfg.clone(), fits, &mut fib, &mut owned).await;
        let installed = gateways(&fib);
        assert_eq!(installed.len(), 2);
        // The best path of /24 changes in the full table. Its live row stays
        // as it is, and after the loss the same row comes back.
        let three = rib_with_routes(vec![
            route(v4(24), ip("192.0.2.9")),
            route(v4(25), ip("192.0.2.2")),
            route(v4(26), ip("192.0.2.2")),
        ]);
        reconcile_config_for_test(cfg.clone(), three.clone(), &mut fib, &mut owned).await;
        assert_eq!(gateways(&fib), installed);
        fib.kernel.routes.clear();
        fib.fail_dump = Some("lost dump".into());
        reconcile_config_for_test(cfg.clone(), three.clone(), &mut fib, &mut owned).await;
        assert!(fib.kernel.routes.is_empty());
        fib.fail_dump = None;
        fib.fail_apply.push(FibApplyError::Other("refused".into()));
        reconcile_config_for_test(cfg.clone(), three.clone(), &mut fib, &mut owned).await;
        assert_eq!(fib.kernel.routes.len(), 1);
        reconcile_config_for_test(cfg.clone(), three, &mut fib, &mut owned).await;
        assert_eq!(gateways(&fib), installed);
        let fits = two_bests("192.0.2.9", "192.0.2.2");
        reconcile_config_for_test(cfg, fits, &mut fib, &mut owned).await;
        assert_eq!(
            gateways(&fib),
            [
                (key(v4(24)), ip("192.0.2.9")),
                (key(v4(25)), ip("192.0.2.2"))
            ]
        );
    }

    // The daemon refuses an edit that it cannot record. The old table goes on
    // as before, so it still puts back what this process saw in the kernel.
    #[tokio::test(start_paused = true)]
    async fn full_table_puts_back_a_lost_row_after_a_rejected_table_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut cfg = config();
        cfg.owned_state_path = Some(path.clone());
        cfg.tables[0].max_routes = Some(1);
        let recorded = one_owned_route();
        write_owned_state(&path, &cfg.tables, &recorded).unwrap();
        let lose_rows = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let added = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = added.clone();
        let fib = FakeFib {
            lose_rows: Some(lose_rows.clone()),
            on_apply: Some(Box::new(move |op: &FibOp| {
                if let FibOp::Add(route) = op {
                    sink.lock()
                        .unwrap()
                        .push((route.key, route.target.primary()));
                }
            })),
            ..installed_fib(&recorded)
        };
        let both = two_bests("192.0.2.9", "192.0.2.2");
        let (status_tx, mut status_rx) = watch::channel(Arc::new(FibStatusRows::default()));
        let (event_tx, _) = broadcast::channel(16);
        let handle = spawn_with_fib(
            cfg.clone(),
            both.clone(),
            both,
            fib,
            metrics(),
            status_tx,
            event_tx,
            CancellationToken::new(),
            None,
        );
        while status_rx.borrow().is_empty() {
            status_rx.changed().await.unwrap();
        }
        let mut tables = cfg.tables.clone();
        tables[0].protocol = 188;
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(true));
        let (reply, outcome) = oneshot::channel();
        let command = FibRuntimeCommand::OwnedReplaceTables { tables, reply };
        handle.command_sender().send(command).await.unwrap();
        let outcome = outcome.await.unwrap();
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(false));
        assert!(matches!(
            outcome,
            OwnedFibReplaceOutcome::RejectedNoEffect(_)
        ));
        assert!(added.lock().unwrap().is_empty());
        lose_rows.store(true, Ordering::SeqCst);
        tokio::time::sleep(RECONCILE_INTERVAL * 2 + Duration::from_secs(1)).await;
        assert_eq!(
            *added.lock().unwrap(),
            [(key(v4(24)), ip("192.0.2.1"))],
            "the lost row comes back once, with the next hop it had"
        );
        handle.shutdown().await;
    }

    // As in the command arm: a table change, its pass, and then the next one.
    #[tokio::test(start_paused = true)]
    async fn full_table_does_not_put_back_a_row_from_before_a_table_change() {
        let mut first = config().tables;
        first[0].max_routes = Some(1);
        let mut protocol = first.clone();
        protocol[0].protocol = 188;
        for (between, live) in [
            (Vec::new(), true),
            (protocol.clone(), true),
            (protocol, false),
        ] {
            let mut owned = one_owned_route();
            let mut fib = installed_fib(&owned);
            let both = two_bests("192.0.2.9", "192.0.2.2");
            fib.fail_apply.push(FibApplyError::Other("refused".into()));
            reset_seen(&owned, [&first, &between]);
            if live {
                let cfg = config_with(between.clone());
                reconcile_config_for_test(cfg, both.clone(), &mut fib, &mut owned).await;
                assert_eq!(gateways(&fib), [(key(v4(24)), ip("192.0.2.1"))]);
            }
            fib.kernel.routes.clear();
            fib.applied.clear();
            if !between.is_empty() {
                let cfg = config_with(between.clone());
                reconcile_config_for_test(cfg, both.clone(), &mut fib, &mut owned).await;
                assert!(fib.applied.is_empty(), "{:?}", fib.applied);
            }
            reset_seen(&owned, [&between, &first]);
            let cfg = config_with(first.clone());
            reconcile_config_for_test(cfg, both, &mut fib, &mut owned).await;
            assert!(fib.applied.is_empty(), "{:?}", fib.applied);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lagged_candidate_stream_repairs_both_directions_before_the_periodic_pass() {
        let (primary, _, changes) = rib_with_events(Vec::new());
        let initial = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        let later = rib_with_routes(vec![route(v4(25), ip("192.0.2.2"))]);
        let (query, mut requests) = mpsc::channel(8);
        tokio::spawn(async move {
            let mut source = &initial;
            while let Some(request) = requests.recv().await {
                let seal = matches!(request, RibUpdate::QueryDataplaneVersions { .. });
                source.send(request).await.unwrap();
                if seal {
                    source = &later;
                }
            }
        });
        let (events, mut seen) = broadcast::channel(8);
        let handle = spawn_with_fib(
            config(),
            primary,
            query,
            FakeFib {
                delta_current: true,
                ..Default::default()
            },
            metrics(),
            watch::channel(Arc::default()).0,
            events,
            CancellationToken::new(),
            None,
        );
        assert_eq!(seen.recv().await.unwrap().prefix, v4(24));
        // No yield until the only notices naming the real changes have fallen out.
        for len in [24, 25].into_iter().chain(std::iter::repeat_n(26, 64)) {
            changes.send(Some(v4(len))).unwrap();
        }
        tokio::time::timeout(EVENT_WAKE_BUDGET, async {
            let gone = seen.recv().await.unwrap();
            let added = seen.recv().await.unwrap();
            assert_eq!(
                (gone.prefix, gone.kind),
                (v4(24), FibRuntimeEventKind::Withdrawn)
            );
            assert_eq!(
                (added.prefix, added.kind),
                (v4(25), FibRuntimeEventKind::Installed)
            );
        })
        .await
        .unwrap();
        handle.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn busy_ipv6_reread_then_refused_delete_converges_when_both_clear() {
        let mut owned = one_owned_route();
        let old = fib_route(v6(64), ip("2001:db8::1"));
        owned.routes.insert(old.key, old.clone());
        let mut fib = installed_fib(&owned);
        fib.omit_once.insert(old.key);
        fib.fail_retry = Some("unclear IPv6 route reread");
        let best = || vec![route(v4(25), ip("192.0.2.2"))];
        reconcile_for_test(best(), &mut fib, &mut owned).await;
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(25)), old.key]
        );
        assert!(owned.routes.contains_key(&old.key));
        fib.fail_retry = None;
        fib.fail_apply.push(FibApplyError::Other("refused".into()));
        reconcile_for_test(best(), &mut fib, &mut owned).await;
        assert!(fib.kernel.routes.contains_key(&old.key) && owned.routes.contains_key(&old.key));
        reconcile_for_test(best(), &mut fib, &mut owned).await;
        assert_eq!(
            fib.kernel.routes.keys().copied().collect::<Vec<_>>(),
            [key(v4(25))]
        );
        assert!(owned.routes.keys().eq(fib.kernel.routes.keys()));
    }

    #[tokio::test(start_paused = true)]
    async fn restart_protocol_delta_adopts_the_live_alternate_before_replay() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config();
        cfg.owned_state_path = Some(dir.path().join("fib-owned.json"));
        cfg.tables[0].protocol = 201;
        let mut owned = FibOwnedState::default();
        let mut fib = FakeFib::default();
        let initial = rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]);
        reconcile_config_for_test(cfg.clone(), initial, &mut fib, &mut owned).await;
        let k = key(v4(24));
        let mut desired = fib_route(v4(24), ip("192.0.2.2"));
        desired.protocol = 201;
        let op = FibOp::Replace {
            previous: owned.routes[&k].clone(),
            desired,
        };
        delta_receipt::Journal::default()
            .stage(&cfg, &owned, std::slice::from_ref(&op))
            .unwrap();
        fib.apply(&op).await.unwrap();
        // No settled line. The next process uses a new protocol.
        cfg.tables[0].protocol = 202;
        let mut next = load_owned_state(&cfg);
        let (_sender, window) = restart_watch([true, false]);
        restart::begin(&mut Some(window), &mut next, &cfg, &metrics());
        fib.applied.clear();
        let rows =
            reconcile_config_for_test(cfg.clone(), rib_with_routes(vec![]), &mut fib, &mut next)
                .await;
        assert_eq!(rows[0].reason.as_str(), "restart_hold");
        assert_eq!(rows[0].protocol, 201);
        assert_eq!(rows[0].next_hop, Some(ip("192.0.2.2")));
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        let replay = rib_with_routes(vec![route(v4(24), ip("192.0.2.2"))]);
        reconcile_config_for_test(cfg.clone(), replay, &mut fib, &mut next).await;
        assert!(matches!(fib.applied.as_slice(), [FibOp::Replace { .. }]));
        assert_eq!(fib.kernel.routes[&k].protocol, 202);
        assert_eq!(load_owned_state(&cfg).routes[&k].protocol, 202);
    }

    #[tokio::test(start_paused = true)]
    async fn restart_mid_second_plan_page_reconciles_only_the_surviving_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let mut cfg = config();
        cfg.owned_state_path = Some(path.clone());
        let prefix = |i: u32| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + i), 32));
        let best = |i| route(prefix(i), ip("192.0.2.1"));
        let token = CancellationToken::new();
        let cancel = token.clone();
        let saved = dir.path().join("staged");
        let copy = saved.clone();
        let live = path.clone();
        let mut fib = FakeFib {
            on_apply: Some(Box::new(move |op| {
                if op_route(op).key.prefix == prefix(4100) {
                    std::fs::copy(&live, &copy).unwrap();
                    cancel.cancel();
                }
            })),
            ..Default::default()
        };
        reconcile_once(
            &cfg,
            &rib_with_routes((1..=4102).map(best).collect()),
            &mut fib,
            &metrics(),
            &watch::channel(Arc::default()).0,
            &mut FibOwnedState::default(),
            &token,
        )
        .await;
        assert_eq!(fib.kernel.routes.len(), 4100);
        std::fs::rename(saved, path).unwrap();
        let mut next = load_owned_state(&cfg);
        assert_eq!(next.routes.len(), 4102);
        fib.on_apply = None;
        fib.applied.clear();
        let replay = rib_with_routes((2..=4101).map(best).collect());
        reconcile_config_for_test(cfg.clone(), replay, &mut fib, &mut next).await;
        assert!(
            fib.kernel
                .routes
                .keys()
                .copied()
                .eq((2..=4101).map(|i| key(prefix(i))))
        );
        assert!(
            load_owned_state(&cfg)
                .routes
                .keys()
                .eq(fib.kernel.routes.keys())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn prepared_stop_retries_the_last_confirmed_delete_after_storage_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live");
        let offline = dir.path().join("offline");
        let mut cfg = config();
        cfg.owned_state_path = Some(live.join("fib-owned.json"));
        let mut owned = one_owned_route();
        persist_owned_state(&cfg, &owned, &metrics()).unwrap();
        let mut fib = installed_fib(&owned);
        let path = live.clone();
        let saved = offline.clone();
        fib.on_apply = Some(Box::new(move |op| {
            assert!(matches!(op, FibOp::Remove(_)));
            std::fs::rename(&path, &saved).unwrap();
            std::fs::write(&path, []).unwrap();
        }));
        reconcile_config_for_test(cfg.clone(), rib_with_routes(vec![]), &mut fib, &mut owned).await;
        assert!(fib.kernel.routes.is_empty() && owned.routes.is_empty());
        assert!(owned.receipt_pending);
        std::fs::remove_file(&live).unwrap();
        std::fs::rename(&offline, &live).unwrap();
        keep_for_next_start(&cfg, &mut owned, &metrics());
        assert!(
            load_owned_state(&cfg).routes.is_empty(),
            "the next process reclaimed a deleted route"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn restart_holds_v0904_rows_through_the_first_empty_read() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state/v0.90.4");
        let released = crate::config::Config::load_toml_with_diagnostics(
            &std::fs::read_to_string(fixture.join("config.toml")).unwrap(),
            "test",
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        write_private_fixture(
            &path,
            std::fs::read(fixture.join("fib-owned.json")).unwrap(),
        )
        .unwrap();
        let mut cfg = config_with(released.fib_tables);
        cfg.owned_state_path = Some(path);
        let mut owned = load_owned_state(&cfg);
        let mut fib = installed_fib(&owned);
        let (sender, window) = restart_watch([true, false]);
        let mut window = Some(window);
        restart::begin(&mut window, &mut owned, &cfg, &metrics());
        let empty = rib_with_routes(vec![]);
        let rows =
            reconcile_config_for_test(cfg.clone(), empty.clone(), &mut fib, &mut owned).await;
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|row| row.protocol == 186 && row.reason.as_str() == "restart_hold")
        );
        assert_eq!(fib.applied, [] as [FibOp; 0]);
        assert!(load_owned_state(&cfg).recovery.unwrap().waiting[0]);
        sender.send_modify(|status| status.waiting[0] = false);
        owned.recovery = Some(restart::released(&mut window, owned.recovery).await);
        reconcile_config_for_test(cfg.clone(), empty, &mut fib, &mut owned).await;
        assert!(fib.kernel.routes.is_empty() && load_owned_state(&cfg).routes.is_empty());
    }

    fn main_config(metric: u32) -> FibRuntimeConfig {
        let mut config = config();
        config.tables = vec![table(
            "main",
            MAIN_TABLE,
            metric,
            &["ipv4_unicast", "ipv6_unicast"],
        )];
        config.tables[0].max_routes = Some(100);
        config.tables[0].protocol = 201;
        config
    }

    /// The main table without the rows of our own protocol.
    #[cfg(target_os = "linux")]
    fn rows_of_others() -> String {
        let show = |family| {
            let args = [family, "-N", "-o", "route", "show", "table", "main"];
            String::from_utf8(run("ip", &args).stdout).unwrap()
        };
        [show("-4"), show("-6")]
            .concat()
            .lines()
            .filter(|row| !row.contains("proto 201"))
            .flat_map(|row| [row, "\n"])
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn ours_in_main() -> BTreeSet<String> {
        our_gateways_in_main().into_keys().collect()
    }

    #[cfg(target_os = "linux")]
    fn our_gateways_in_main() -> BTreeMap<String, String> {
        let show = |family| {
            let args = [
                family, "-o", "route", "show", "table", "main", "proto", "201",
            ];
            String::from_utf8(run("ip", &args).stdout).unwrap()
        };
        [show("-4"), show("-6")]
            .concat()
            .lines()
            .map(|row| {
                let words: Vec<_> = row.split_whitespace().collect();
                let via = words.iter().position(|word| *word == "via");
                let gateway = via.map_or("", |via| words[via + 1]);
                (words[0].to_string(), gateway.to_string())
            })
            .collect()
    }

    /// The prefixes that the status leaves to another program, each with its
    /// route.
    #[cfg(target_os = "linux")]
    fn left_to_another(rows: &watch::Receiver<Arc<FibStatusRows>>) -> BTreeSet<String> {
        let rows = rows.borrow();
        (rows.iter())
            .filter(|row| row.state == FibRuntimeState::Rejected)
            .map(|row| {
                assert_eq!(row.reason, "foreign_route_exists");
                let detail = row.detail.as_deref().unwrap();
                assert!(detail.contains("dev fib0 metric"), "{detail}");
                row.prefix.to_string()
            })
            .collect()
    }

    /// The source on installed routes, after Linux or another program took it
    /// out, while its address is missing, and without the setting.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_preferred_source_follows_the_address() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("source");
            setup_ipv6_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_preferred_source_follows_the_address",
            );
            return;
        }
        let address = |verb: &str| {
            for addr in ["203.0.113.7/32", "2001:db8:7::7/128"] {
                run("ip", &["addr", verb, addr, "dev", "lo"]);
            }
        };
        let sources = || {
            let show = |family| run("ip", &[family, "route", "show", "table", "1000"]).stdout;
            let rows = String::from_utf8([show("-4"), show("-6")].concat()).unwrap();
            (
                rows.lines().count(),
                rows.matches("src 203.0.113.7").count() + rows.matches("src 2001:db8:7::7").count(),
            )
        };
        address("add");
        // Another program replaces the source of an installed route.
        let by_hand = |row: &str| {
            let row = format!("{row} table 1000 metric 200 proto 186");
            run("ip", &row.split(' ').collect::<Vec<_>>());
        };
        let v6_without = "-6 route replace 2001:db8:9::/48 via 2001:db8::1";
        let v4_with = "route replace 203.0.113.0/24 via 192.0.2.1 src 203.0.113.7";
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut config = config();
        let families = ["ipv4_unicast", "ipv6_unicast"];
        config.tables = vec![table("edge", 1000, 200, &families)];
        let both = vec![ip("203.0.113.7"), ip("2001:db8:7::7")];
        config.tables[0].preferred_sources = both.clone();
        let mut owned = FibOwnedState::default();
        let (status, rows) = watch::channel(Arc::default());
        let token = CancellationToken::new();
        let routes = || {
            let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:9::".parse().unwrap(), 48));
            vec![route(v4(24), ip("192.0.2.1")), route(v6, ip("2001:db8::1"))]
        };
        for (step, expected) in [
            ("install", (2, 2)),
            ("another program", (2, 2)),
            ("address gone", (0, 0)),
            ("address back", (2, 2)),
            ("no setting", (2, 0)),
            // The pass that sees the routes without the source ends the work.
            ("nothing left", (2, 0)),
            ("by hand after that", (2, 1)),
            ("setting again", (2, 2)),
            ("only IPv6", (2, 1)),
            ("nothing left for IPv4", (2, 1)),
            ("by hand beside IPv6", (2, 2)),
            ("never set, by hand", (2, 1)),
        ] {
            match step {
                "another program" => {
                    by_hand(v6_without);
                    assert_eq!(sources(), (2, 1), "{step}");
                }
                "address gone" => address("del"),
                "address back" => address("add"),
                "no setting" => config.tables[0].preferred_sources.clear(),
                "setting again" => config.tables[0].preferred_sources = both.clone(),
                "only IPv6" => config.tables[0].preferred_sources = vec![both[1]],
                "by hand after that" | "by hand beside IPv6" => by_hand(v4_with),
                "never set, by hand" => {
                    // A new process doesn't know the former setting.
                    fib = LinuxUnicastFib::connect(metrics()).unwrap();
                    config.tables[0].preferred_sources.clear();
                    by_hand(v6_without);
                }
                _ => {}
            }
            reconcile_once(
                &config,
                &rib_with_routes(routes()),
                &mut fib,
                &metrics(),
                &status,
                &mut owned,
                &token,
            )
            .await;
            assert_eq!(sources(), expected, "{step}");
            let reason = match step {
                "address gone" => "preferred_source_missing",
                _ => OWNED_REASON,
            };
            let reasons: Vec<_> = (rows.borrow().iter())
                .map(|row| row.reason.to_string())
                .collect();
            assert_eq!(reasons, [reason; 2], "{step}");
        }
    }

    /// Addresses in the VRF `red` with table 1000, and outside it.
    #[cfg(target_os = "linux")]
    fn set_up_sources_of_a_vrf() {
        for args in [
            "link add red type vrf table 1000",
            "link set red up",
            "link set lo up",
            "link add lan type veth peer name lan-peer",
            "link set lan master red",
            "link set lan up",
            "link set lan-peer up",
            "addr add 203.0.113.7/32 dev red",
            "addr add 198.51.100.7/24 dev lan",
            "addr add 2001:db8:7::7/64 dev lan nodad",
            "addr add 198.51.100.8/24 dev lan",
            "addr add 198.51.100.9/24 dev lan label lan:1",
            "addr add 192.0.2.7/32 dev lo",
            "addr add 2001:db8:10::7/128 dev lo nodad",
            "route add local 198.18.0.0/24 dev lo",
            "route add local 198.18.1.0/24 dev lo src 192.0.2.7",
            "route add local 198.18.2.0/24 dev red table 1000",
            "route add local 2001:db8:11::/64 dev lo",
            "link add wan type veth peer name wan-peer",
            "link set wan up",
            "link set wan-peer up",
            "addr add 198.19.0.1/24 dev wan",
            "addr add 198.19.0.2/24 dev wan",
            "addr add 192.0.2.99/32 dev red",
            "addr add 192.0.2.99/32 dev lo",
            "addr add 2001:db8:99::7/128 dev red nodad",
            "addr add 2001:db8:99::7/128 dev lo nodad",
            "route add local 198.18.3.0/24 dev lo table 1001",
            "route add 198.18.3.128/25 dev wan table 1001",
            // Rules ahead of the local table: one shows the addresses of the
            // VRF to all, one hides those outside it.
            "rule add pref 300 lookup local",
            "rule del pref 0",
            "rule add pref 100 lookup 1000",
            "rule add pref 200 lookup 1003",
            "route add unreachable default table 1003",
        ] {
            run("ip", &args.split(' ').collect::<Vec<_>>());
        }
    }

    /// Linux itself decides which source address a route can have.
    #[cfg(target_os = "linux")]
    #[test]
    fn netns_general_unicast_fib_finds_a_source_in_a_vrf() {
        use crate::netlink_request::RequestSocket;

        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("source-vrf");
            run_inner_netns(&ns, "netns_general_unicast_fib_finds_a_source_in_a_vrf");
            return;
        }
        set_up_sources_of_a_vrf();
        // The test container shows /proc/sys read-only.
        run("mount", &["-t", "proc", "proc", "/mnt"]);
        let set = |name: &str, value: &str| {
            std::fs::write(format!("/mnt/sys/net/{name}"), value).unwrap();
        };
        set("ipv6/conf/wan/dad_transmits", "100");
        run("ip", &["addr", "add", "2001:db8:8::7/64", "dev", "wan"]);
        // Kernels without optimistic detection treat it like the other one.
        let _ = std::fs::write("/mnt/sys/net/ipv6/conf/wan/optimistic_dad", "1");
        let optimistic = "addr add 2001:db8:8::8/64 dev wan optimistic";
        run("ip", &optimistic.split(' ').collect::<Vec<_>>());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // With one dump per table, and with the full dumps of older kernels.
        let sockets = [true, false].map(|strict| {
            runtime
                .block_on(async { RequestSocket::connect("test", strict) })
                .unwrap()
        });
        let (owned, intent) = (FibOwnedState::default(), FibIntent::default());
        let on_host = |addr: &str, table_id: u32, requests: &RequestSocket, capability| {
            let mut table = table("edge", table_id, 200, &["ipv4_unicast", "ipv6_unicast"]);
            table.preferred_sources = vec![ip(addr)];
            let scope = DumpScope::Compare(&owned, &intent);
            let tables = [table];
            let read = dump_configured_routes(requests.handle(), &tables, capability, scope);
            runtime.block_on(read).unwrap().missing_sources.is_empty()
        };
        // With the sysctl Linux binds to any address.
        for nonlocal in ["0", "1"] {
            set("ipv4/ip_nonlocal_bind", nonlocal);
            set("ipv6/ip_nonlocal_bind", nonlocal);
            // The expected answers for a table without a VRF and for that of
            // the VRF. Kernels differ about the optimistic address.
            for (addr, global, in_vrf) in [
                ("203.0.113.7", Some(false), true),
                ("198.51.100.7", Some(false), true),
                ("198.51.100.8", Some(false), true),
                ("198.51.100.9", Some(false), true),
                ("198.18.2.7", Some(false), true),
                ("192.0.2.7", Some(true), true),
                ("192.0.2.99", Some(true), true),
                ("198.19.0.2", Some(true), true),
                ("198.18.0.7", Some(true), true),
                ("198.18.1.7", Some(true), true),
                ("127.0.0.2", Some(true), true),
                ("198.18.3.7", Some(true), false),
                ("198.18.3.200", Some(false), false),
                ("203.0.113.8", Some(false), false),
                ("198.51.100.255", Some(false), false),
                ("2001:db8:7::7", Some(false), true),
                ("2001:db8:10::7", Some(true), false),
                ("2001:db8:99::7", Some(true), true),
                ("2001:db8:11::7", Some(false), false),
                ("2001:db8:7::8", Some(false), false),
                ("2001:db8:8::7", Some(false), false),
                ("2001:db8:8::8", None, false),
            ] {
                let to = if addr.contains(':') {
                    "2001:db8:9::/64"
                } else {
                    "203.0.113.128/25"
                };
                for (dev, table, expected) in [("wan", 1001, global), ("lan", 1000, Some(in_vrf))] {
                    let id = table.to_string();
                    let row = [
                        "route", "replace", to, "dev", dev, "src", addr, "table", &id,
                    ];
                    let taken = Command::new("ip").args(row).status().unwrap().success();
                    let at = format!("{addr} table {table} {nonlocal}");
                    assert!(expected.is_none_or(|expected| expected == taken), "{at}");
                    // Outside a VRF the route can also leave through an
                    // interface in one, so that an IPv6 address there counts.
                    let counts = taken || addr == "2001:db8:7::7";
                    for (requests, capability) in &sockets {
                        assert_eq!(on_host(addr, table, requests, *capability), counts, "{at}");
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_ipv6_address_under_duplicate_detection_is_not_ready() {
        for (flags, ready) in [
            ("00", true),
            ("80", true),
            ("40", false),
            ("c8", false),
            ("44", true),
        ] {
            let rows = format!(
                "00000000000000000000000000000001 01 80 10 80       lo\n\
                 20010db8000700000000000000000007 02 40 00 {flags}     eth0\n"
            );
            let ready_at = |addr: &str| {
                ipv6_address_ready(&rows, addr.parse().unwrap(), |name| name != "eth1")
            };
            assert_eq!(ready_at("2001:db8:7::7"), ready, "{flags}");
            assert!(ready_at("::1") && !ready_at("2001:db8:7::8"));
            let addr = "2001:db8:7::7".parse().unwrap();
            assert!(!ipv6_address_ready(&rows, addr, |name| name == "lo"));
        }
    }

    /// Random changes by another program and by BGP against the real kernel.
    /// After each pass: every row of the other program is as it left it, ours
    /// is there exactly for the wanted prefixes that nobody else has, and the
    /// status names each difference.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_main_table_history_leaves_other_rows_alone() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("main-history");
            setup_ipv6_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_main_table_history_leaves_other_rows_alone",
            );
            return;
        }
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let config = main_config(200);
        let mut owned = FibOwnedState::default();
        let (status, rows) = watch::channel(Arc::default());
        let token = CancellationToken::new();
        let prefixes: Vec<(Prefix, &str, &str)> = (0..6u16)
            .map(|n| {
                if n % 2 == 0 {
                    let addr = Ipv4Addr::new(10, 9, u8::try_from(n).unwrap(), 0);
                    (
                        Prefix::V4(Ipv4Prefix::new(addr, 24)),
                        "192.0.2.1",
                        "192.0.2.9",
                    )
                } else {
                    let addr = Ipv6Addr::new(0x2001, 0xdb8, 9, n, 0, 0, 0, 0);
                    (
                        Prefix::V6(Ipv6Prefix::new(addr, 64)),
                        "2001:db8::1",
                        "2001:db8::9",
                    )
                }
            })
            .collect();
        let mut wanted = BTreeSet::new();
        let mut theirs = BTreeSet::new();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        for step in 0..60 {
            let index = usize::try_from(random(6)).unwrap();
            let (prefix, _, other) = prefixes[index];
            let text = prefix.to_string();
            let family = if other.contains(':') { "-6" } else { "-4" };
            if random(2) == 0 {
                if !wanted.remove(&index) {
                    wanted.insert(index);
                }
            } else {
                // Lower, higher, and what Linux takes when none is given.
                let default = if family == "-6" { "1024" } else { "0" };
                // At our own metric Linux puts an appended IPv4 route beside
                // ours, and joins an IPv6 route to ours.
                let own = if family == "-6" { default } else { "200" };
                let metric = ["50", "900", default, own][usize::try_from(random(4)).unwrap()];
                let known = theirs.remove(&(index, metric));
                let verb = match (known, metric) {
                    (true, _) => "del",
                    (false, "200") => "append",
                    (false, _) => "add",
                };
                let row = [family, "route", verb, &text, "via", other, "metric", metric];
                run("ip", &row);
                if !known {
                    theirs.insert((index, metric));
                }
            }
            let before = rows_of_others();
            let routes = wanted
                .iter()
                .map(|&index: &usize| route(prefixes[index].0, ip(prefixes[index].1)))
                .collect();
            reconcile_once(
                &config,
                &rib_with_routes(routes),
                &mut fib,
                &metrics(),
                &status,
                &mut owned,
                &token,
            )
            .await;
            assert_eq!(rows_of_others(), before, "step {step}");
            let has_other = |index: usize| theirs.iter().any(|(other, _)| *other == index);
            let expected: BTreeSet<String> = wanted
                .iter()
                .filter(|index| !has_other(**index))
                .map(|index| prefixes[*index].0.to_string())
                .collect();
            assert_eq!(ours_in_main(), expected, "step {step}");
            let kept: BTreeSet<String> = (wanted.iter())
                .filter(|index| has_other(**index))
                .map(|index| prefixes[*index].0.to_string())
                .collect();
            assert_eq!(left_to_another(&rows), kept, "step {step}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_main_table_keeps_the_neighbor_reachable() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("main-neighbor");
            setup_ipv6_unicast_netns(&ns);
            run_inner_netns(
                &ns,
                "netns_general_unicast_fib_main_table_keeps_the_neighbor_reachable",
            );
            return;
        }
        let mut fib = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut config = main_config(200);
        config.policies.neighbors = BTreeSet::from([ip("192.0.2.77")]);
        let mut owned = FibOwnedState::default();
        let (status, rows) = watch::channel(Arc::default());
        let connected =
            |third, len| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, third), len));
        // The next hop is 192.0.2.1, the configured neighbor 192.0.2.77 and a
        // connected dynamic neighbor 192.0.2.200, all in the connected
        // 192.0.2.0/24.
        let dynamic = BTreeMap::from([(ip("192.0.2.200"), "fabric".to_string())]);
        let routes = || {
            [
                connected(0, 24),
                connected(0, 25),
                connected(64, 26),
                connected(128, 25),
                connected(192, 26),
            ]
            .map(|prefix| route(prefix, ip("192.0.2.1")))
            .to_vec()
        };
        let pass = async |fib: &mut LinuxUnicastFib, owned: &mut FibOwnedState| {
            reconcile_once(
                &config,
                &rib_with_routes_and_peer_groups(routes(), dynamic.clone()),
                fib,
                &metrics(),
                &status,
                owned,
                &CancellationToken::new(),
            )
            .await;
        };
        pass(&mut fib, &mut owned).await;
        assert_eq!(ours_in_main(), BTreeSet::new());
        let reasons: BTreeMap<String, (String, String)> = rows
            .borrow()
            .iter()
            .filter(|row| row.state == FibRuntimeState::Rejected)
            .map(|row| {
                let detail = row.detail.as_deref().unwrap_or_default().to_string();
                (row.prefix.to_string(), (row.reason.to_string(), detail))
            })
            .collect();
        let covers = |addr: &str| ("covers_neighbor_or_next_hop".to_string(), addr.to_string());
        assert_eq!(
            reasons,
            BTreeMap::from([
                (
                    "192.0.2.0/24".to_string(),
                    (
                        "foreign_route_exists".to_string(),
                        "dev fib0 metric 0 proto kernel".to_string()
                    )
                ),
                ("192.0.2.0/25".to_string(), covers("192.0.2.1")),
                ("192.0.2.64/26".to_string(), covers("192.0.2.77")),
                ("192.0.2.128/25".to_string(), covers("192.0.2.200")),
                ("192.0.2.192/26".to_string(), covers("192.0.2.200")),
            ])
        );

        // A static route of the host to each address settles who carries it.
        for host in ["192.0.2.1/32", "192.0.2.77/32", "192.0.2.200/32"] {
            run("ip", &["route", "add", host, "dev", "fib0"]);
        }
        pass(&mut fib, &mut owned).await;
        let all = [
            "192.0.2.0/25",
            "192.0.2.128/25",
            "192.0.2.192/26",
            "192.0.2.64/26",
        ];
        assert_eq!(ours_in_main(), all.map(str::to_string).into());
        // And without it the routes leave again.
        for host in ["192.0.2.77/32", "192.0.2.200/32"] {
            run("ip", &["route", "del", host, "dev", "fib0"]);
        }
        pass(&mut fib, &mut owned).await;
        let left: [&str; 0] = [];
        assert_eq!(ours_in_main(), left.map(str::to_string).into());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn netns_general_unicast_fib_main_table_has_one_writer() {
        if !netns_gate() {
            return;
        }
        if !is_inner_netns() {
            let ns = NetnsFixture::create("main-writer");
            setup_unicast_netns(&ns);
            run_inner_netns(&ns, "netns_general_unicast_fib_main_table_has_one_writer");
            return;
        }
        let mut first = LinuxUnicastFib::connect(metrics()).unwrap();
        let mut second = LinuxUnicastFib::connect(metrics()).unwrap();
        first.hold_main(true).unwrap();
        first.hold_main(true).unwrap();
        let config = main_config(300);
        let (status, rows) = watch::channel(Arc::default());
        let pass = async |fib: &mut LinuxUnicastFib, owned: &mut FibOwnedState| {
            reconcile_once(
                &config,
                &rib_with_routes(vec![route(v4(24), ip("192.0.2.1"))]),
                fib,
                &metrics(),
                &status,
                owned,
                &CancellationToken::new(),
            )
            .await;
        };
        let mut owned = FibOwnedState::default();
        pass(&mut second, &mut owned).await;
        assert!(ours_in_main().is_empty() && owned.routes.is_empty());
        let reason = rows.borrow()[0].reason.to_string();
        assert!(
            reason.contains("another rustbgpd writes to the main table"),
            "{reason}"
        );

        first.hold_main(false).unwrap();
        pass(&mut second, &mut owned).await;
        assert_eq!(ours_in_main().len(), 1);
        assert!(first.hold_main(true).is_err());
    }

    #[test]
    fn main_table_wakes_only_for_our_prefixes() {
        let config = main_config(200);
        let ours = FibRouteKey {
            table_id: MAIN_TABLE,
            metric: 200,
            prefix: v4(24),
        };
        let mut owned = FibOwnedState::default();
        let mut holds = UnresolvedHolds::default();
        let event = |kind, prefix, metric| KernelRouteEvent {
            kind,
            table_id: MAIN_TABLE,
            metric,
            prefix: Some(prefix),
            oif: None,
            on_link: false,
            protocol: 4,
            route_type: KernelRouteType::Unicast,
        };
        let new = event(KernelRouteEventKind::New, v4(24), 100);
        let del = event(KernelRouteEventKind::Del, v4(24), 100);
        assert!(!main_table_wakes(&new, &config.tables, &owned, &holds));
        assert!(!main_table_wakes(&del, &config.tables, &owned, &holds));
        owned.routes.insert(
            ours,
            FibRoute::new(
                ours,
                "main".to_string(),
                FibRouteTarget::single(ip("192.0.2.1")),
                ip("192.0.2.1"),
                AspaContextId::DEFAULT,
                RouteOrigin::Ebgp,
                0,
            ),
        );
        assert!(main_table_wakes(&new, &config.tables, &owned, &holds));
        // Our own install.
        let echo = event(KernelRouteEventKind::New, v4(24), 200);
        assert!(!main_table_wakes(&echo, &config.tables, &owned, &holds));
        holds
            .kept_out
            .insert(ours, KeptOut::CoversOwn(ip("192.0.2.1")));
        assert!(main_table_wakes(&del, &config.tables, &owned, &holds));
        let other = event(KernelRouteEventKind::Del, v4(25), 100);
        assert!(!main_table_wakes(&other, &config.tables, &owned, &holds));
        // The host's route to a neighbor that one of ours would carry.
        holds.contested.insert(ip("192.0.2.77"));
        let subnet = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
        for kind in [KernelRouteEventKind::New, KernelRouteEventKind::Del] {
            let host = event(kind, subnet, 0);
            assert!(main_table_wakes(&host, &config.tables, &owned, &holds));
            let elsewhere = event(kind, v4(25), 0);
            assert!(!main_table_wakes(
                &elsewhere,
                &config.tables,
                &owned,
                &holds
            ));
        }
    }
}
