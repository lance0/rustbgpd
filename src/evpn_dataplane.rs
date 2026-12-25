//! Daemon-side glue between the RIB's EVPN best-path table and the
//! Linux dataplane reconciler.
//!
//! ADR-0054 §1 forbids `rustbgpd-evpn-linux` from depending on
//! `rustbgpd-rib` or `rustbgpd-transport`. The daemon binary owns the
//! coordination between the two: it generation-queries the RIB for current
//! best-path EVPN Type 1/2/3/5 projection inputs, builds the portable L2 and L3
//! intent tables, wraps them in a [`DataplaneIntent`], and publishes via a
//! `tokio::sync::watch::Sender<Arc<DataplaneIntent>>` that the
//! [`ReconcileActor`] consumes.
//!
//! ## Event-driven recompute with a poll backstop
//!
//! The supervisor subscribes to the RIB's `EvpnRouteEvent` broadcast
//! (the Gate 7c push stream the local-MAC originator and the segment
//! orchestrator already consume) and schedules a projection on the
//! first event of a burst, like the FIB and blackhole workers. Any
//! EVPN best-path change (Type 1/2/3/4/5 add / withdraw / best-change)
//! marks the supervisor dirty. Type 4 triggers and stable Type 1/2/3/5
//! generations are O(1) equality responses without a RIB walk or clone. This
//! makes the ADR-0083 single-active failover repair sub-second
//! instead of poll-cadence-bound.
//!
//! The fixed-cadence poll ([`SupervisorConfig::poll_interval`],
//! default 5 s) is retained as the backstop: it covers a lost or
//! never-established event subscription. The reconcile actor's 60 s
//! periodic dump backstop and the 100ms→5s op retry handle kernel
//! drift below that.
//!
//! ## Report broadcast
//!
//! Each [`DataplaneReport`] from the reconcile actor is forwarded
//! through a [`broadcast::Sender<DataplaneReport>`] so multiple
//! daemon-side subscribers can react to the same stream without
//! contending. The existing log-only consumer is one such
//! subscriber; the SVI-MAC origination task added by
//! `advertise_svi_mac` is another.
//!
//! ## RR-only deployments
//!
//! When `[[evpn_instances]]` is empty, [`spawn_with_quarantine`] returns `None` and no
//! background tasks are created. Route-reflector deployments incur
//! zero cost from this module.
//!
//! ## Reference
//!
//! - ADR-0054 §1 (dependency direction)
//! - ADR-0054 §2 (snapshot/watch input)
//! - ADR-0054 §6 (level-triggered reconcile)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::ip_vrf::{IpVrfTable, RemoteIpPrefixTable};
use rustbgpd_evpn::{
    BumEnforcementTable, DataplaneIntent, DataplaneReport, DuplicateMacKey, EvpnInstanceTable,
    FdbNhgDriftCounters, L3AdoptionCounters, LocalMacObservation, ManagedNetdevTable,
    ProjectedEvpnEadPerEvi, ProjectedEvpnRoute, RemoteMacTable, SameEsiBiasTable,
};
use rustbgpd_evpn_linux::worker_progress::{WorkerProgress, WorkerProgressState};
use rustbgpd_evpn_linux::{Dataplane, ReconcileActor, ReconcileActorConfig};
use rustbgpd_rib::{RibUpdate, route::EvpnRibRoute};
use rustbgpd_telemetry::BgpMetrics;
#[cfg(target_os = "linux")]
use rustbgpd_telemetry::metrics::NetlinkSubscriber;
use rustbgpd_wire::{EvpnRoute, PathAttribute};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::route_event_window::RouteEventWindow;

pub(crate) type RemoteIpPrefixDropCounts = BTreeMap<(String, String), u64>;
/// Current remote Type 1 EAD-per-EVI / Type 2 projection drops by bounded
/// `(VNI, reason)` labels (ADR-0092 amendment D).
pub(crate) type L2RemoteRouteDropCounts = BTreeMap<(u32, &'static str), u64>;

/// Defaults for the daemon-side supervisor.
#[derive(Debug, Clone, Copy)]
pub struct SupervisorConfig {
    /// Backstop re-projection cadence. The hot path is the debounced
    /// RIB event trigger; the poll covers a lost / never-established
    /// event subscription. An unchanged projection skips the watch send.
    pub poll_interval: Duration,
    /// Reconcile-actor configuration forwarded to the spawned actor.
    pub actor_config: ReconcileActorConfig,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        let mut actor_config = ReconcileActorConfig::production();
        let env = match std::env::var(ADOPTION_REAP_DEFERRAL_ENV) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                warn!("ignoring non-unicode {ADOPTION_REAP_DEFERRAL_ENV}");
                None
            }
        };
        if let Some(deferral) = adoption_reap_deferral_override(env.as_deref()) {
            info!(
                deferral_secs = deferral.as_secs(),
                "{ADOPTION_REAP_DEFERRAL_ENV} overrides the ADR-0079 adoption-reap deferrals"
            );
            actor_config.fdb_adoption_reap_deferral = deferral;
            actor_config.l3_adoption_reap_deferral = deferral;
        }
        Self {
            poll_interval: Duration::from_secs(5),
            actor_config,
        }
    }
}

/// Test / operational escape hatch for the ADR-0079 adoption-reap
/// deferrals. When set to a valid `u64` number of seconds, BOTH
/// `fdb_adoption_reap_deferral` and `l3_adoption_reap_deferral` are
/// overridden at supervisor construction — the M60 kill-and-restart
/// interop proof needs a deferral short enough to observe the reap
/// inside a CI job. Unset or invalid values keep the production
/// default of 500 s (FRR zebra `-K` parity).
const ADOPTION_REAP_DEFERRAL_ENV: &str = "RUSTBGPD_EVPN_ADOPTION_REAP_DEFERRAL_SECS";

/// Pure core of the [`ADOPTION_REAP_DEFERRAL_ENV`] override with the
/// environment value injected, so the parse rule (valid u64 seconds →
/// override, anything else → keep defaults) is unit-testable without
/// touching process-global env state.
fn adoption_reap_deferral_override(env: Option<&str>) -> Option<Duration> {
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

/// Cloneable ADR-0063 runtime control surface for daemon apply
/// wiring. The full handle remains owned by coordinated shutdown.
#[derive(Clone, Debug)]
pub(crate) struct EvpnDataplaneRuntimeControl {
    evpn_instances_tx: watch::Sender<Arc<EvpnInstanceTable>>,
    ip_vrfs_tx: watch::Sender<Arc<IpVrfTable>>,
}

impl EvpnDataplaneRuntimeControl {
    /// Whether the dataplane supervisor can still receive runtime
    /// model snapshots.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.evpn_instances_tx.is_closed() && !self.ip_vrfs_tx.is_closed()
    }

    /// Replace the effective L2VNI table consumed by the supervisor.
    ///
    /// ADR-0063 runtime commits publish complete snapshots rather than
    /// mutating the startup table in place. Returns `false` if the
    /// dataplane supervisor has already exited.
    #[must_use]
    pub fn replace_evpn_instances(&self, instances: Arc<EvpnInstanceTable>) -> bool {
        if self.evpn_instances_tx.is_closed() {
            return false;
        }
        self.evpn_instances_tx.send_replace(instances);
        true
    }

    /// Replace the effective IP-VRF table consumed by the supervisor.
    ///
    /// Returns `false` if the dataplane supervisor has already exited.
    #[must_use]
    pub fn replace_ip_vrfs(&self, ip_vrfs: Arc<IpVrfTable>) -> bool {
        if self.ip_vrfs_tx.is_closed() {
            return false;
        }
        self.ip_vrfs_tx.send_replace(ip_vrfs);
        true
    }

    /// Rollback republish; see [`crate::evpn_runtime_converger::restore_watch`].
    #[must_use]
    pub(crate) fn restore_evpn_instances(&self, instances: Arc<EvpnInstanceTable>) -> bool {
        crate::evpn_runtime_converger::restore_watch(&self.evpn_instances_tx, instances)
    }

    /// Rollback republish; see [`crate::evpn_runtime_converger::restore_watch`].
    #[must_use]
    pub(crate) fn restore_ip_vrfs(&self, ip_vrfs: Arc<IpVrfTable>) -> bool {
        crate::evpn_runtime_converger::restore_watch(&self.ip_vrfs_tx, ip_vrfs)
    }
}

#[derive(Debug)]
pub struct EvpnDataplaneHandle {
    pub(crate) shutdown: CancellationToken,
    pub(crate) supervisor_join: tokio::task::JoinHandle<()>,
    pub(crate) actor_join: tokio::task::JoinHandle<()>,
    pub(crate) supervisor_progress: watch::Receiver<WorkerProgressState>,
    pub(crate) reconciler_progress: watch::Receiver<WorkerProgressState>,
    /// Upward `LocalMacObservation` receiver, taken once from the
    /// dataplane at construction time. Phase E moves this into the
    /// originator actor; if the daemon never spawns the originator
    /// (e.g., during testing) it can drop the receiver and observations
    /// will fall on the floor.
    pub local_mac_rx: Option<mpsc::Receiver<LocalMacObservation>>,
    /// Handle that compares the originator's local hosts with the kernel,
    /// taken once from the dataplane like `local_mac_rx`.
    pub local_host_reader: Option<rustbgpd_evpn_linux::LocalHostReader>,
    // Keep the report streams open until shutdown, even if the reconcile
    // actor ends early: the SVI-MAC task withdraws its routes on close.
    pub(crate) _report_tx: broadcast::Sender<DataplaneReport>,
    /// [`DataplaneReport`] stream for the status surfaces and metrics,
    /// taken once. Both report streams are opened before the reconcile
    /// actor starts. A stream opened later could miss the only report
    /// until the next periodic dump, because an idle actor sends no other.
    pub status_reports: Option<broadcast::Receiver<DataplaneReport>>,
    /// The same stream for the SVI-MAC origination task, taken once.
    pub svi_reports: Option<broadcast::Receiver<DataplaneReport>>,
    /// Gate 8b enforcement-intent input. The segment orchestrator
    /// publishes the latest `(ESI, VNI) -> DF role` table here; the
    /// supervisor folds it into the same [`DataplaneIntent`] watch
    /// stream as remote-MAC programming.
    pub(crate) bum_enforcement_tx: watch::Sender<Arc<BumEnforcementTable>>,
    /// ADR-0085 decision 5 same-ESI bias-eligibility input. The
    /// segment orchestrator publishes the latest `(ESI, VNI)`
    /// eligibility snapshot here; unlike [`Self::bum_enforcement_tx`]
    /// it feeds the remote-MAC PROJECTION (a bias-eligible route does
    /// not exist in desired remote-FDB state), so a change triggers a
    /// full intent recompute rather than a cached republish.
    pub(crate) same_esi_bias_tx: watch::Sender<Arc<SameEsiBiasTable>>,
    /// ADR-0063 effective L2VNI table input. Future runtime commits
    /// publish complete table snapshots here; the supervisor folds
    /// the latest table into [`DataplaneIntent`] without mutating a
    /// shared `Arc` in place.
    pub(crate) evpn_instances_tx: watch::Sender<Arc<EvpnInstanceTable>>,
    /// ADR-0063 effective IP-VRF table input. Same snapshot-watch
    /// shape as [`Self::evpn_instances_tx`], kept separate because
    /// L2VNI and IP-VRF commits can be staged independently.
    pub(crate) ip_vrfs_tx: watch::Sender<Arc<IpVrfTable>>,
    /// Current remote Type 5 projection drops by bounded `(vrf,
    /// reason)` labels. Fed from the same projection summary used by
    /// Prometheus.
    pub(crate) remote_prefix_drop_counts_rx: watch::Receiver<Arc<RemoteIpPrefixDropCounts>>,
    /// Current remote L2 projection drops by bounded `(vni, reason)`
    /// labels. Fed from the same snapshot as `evpn_l2_remote_route_drops`.
    pub(crate) l2_remote_route_drop_counts_rx: watch::Receiver<Arc<L2RemoteRouteDropCounts>>,
}

/// EVPN intent tables used to seed the dataplane supervisor.
///
/// Bundles the independently watched config surfaces so helper
/// signatures stay stable as ADR-managed surfaces are added.
#[derive(Clone, Copy)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "test dataplane injection table")
)]
pub struct EvpnDataplaneTables<'a> {
    pub instances: &'a Arc<EvpnInstanceTable>,
    pub ip_vrfs: &'a Arc<IpVrfTable>,
    pub managed_netdevs: &'a Arc<ManagedNetdevTable>,
}

impl EvpnDataplaneHandle {
    /// Clone the Gate 8b enforcement publisher. Consumers publish a
    /// complete table snapshot; intermediates may be coalesced by the
    /// watch channel.
    #[must_use]
    pub fn bum_enforcement_sender(&self) -> watch::Sender<Arc<BumEnforcementTable>> {
        self.bum_enforcement_tx.clone()
    }

    /// Clone the ADR-0085 same-ESI bias-eligibility publisher.
    /// Consumers publish a complete snapshot; intermediates may be
    /// coalesced by the watch channel.
    #[must_use]
    pub fn same_esi_bias_sender(&self) -> watch::Sender<Arc<SameEsiBiasTable>> {
        self.same_esi_bias_tx.clone()
    }

    /// Cloneable ADR-0063 runtime control surface for daemon apply
    /// wiring. The full handle remains owned by coordinated shutdown.
    #[must_use]
    pub(crate) fn runtime_control(&self) -> EvpnDataplaneRuntimeControl {
        EvpnDataplaneRuntimeControl {
            evpn_instances_tx: self.evpn_instances_tx.clone(),
            ip_vrfs_tx: self.ip_vrfs_tx.clone(),
        }
    }

    /// Subscribe to the latest remote Type 5 projection-drop count
    /// snapshot for API/CLI status surfaces.
    #[must_use]
    pub(crate) fn remote_prefix_drop_counts_receiver(
        &self,
    ) -> watch::Receiver<Arc<RemoteIpPrefixDropCounts>> {
        self.remote_prefix_drop_counts_rx.clone()
    }

    /// Subscribe to the latest remote L2 projection-drop count snapshot
    /// for API/CLI status surfaces.
    #[must_use]
    pub(crate) fn l2_remote_route_drop_counts_receiver(
        &self,
    ) -> watch::Receiver<Arc<L2RemoteRouteDropCounts>> {
        self.l2_remote_route_drop_counts_rx.clone()
    }

    /// Replace the effective L2VNI table consumed by the supervisor.
    ///
    /// ADR-0063 runtime commits publish complete snapshots rather than
    /// mutating the startup table in place. Returns `false` if the
    /// dataplane supervisor has already exited.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "ADR-0063 coordinator wiring will call this command; this slice adds the actor command surface first"
        )
    )]
    #[must_use]
    pub fn replace_evpn_instances(&self, instances: Arc<EvpnInstanceTable>) -> bool {
        self.runtime_control().replace_evpn_instances(instances)
    }

    /// Cancel the shutdown token, which causes the reconcile actor to
    /// drain owned remote FDB entries and exit. The supervisor
    /// follows once the watch sender is dropped. Awaits both tasks
    /// under a bounded 10 s timeout — longer than the actor's
    /// internal 5 s drain (ADR-0054 §7) but short enough that a
    /// stuck task can't wedge the daemon's exit.
    pub async fn shutdown(self) {
        let Self {
            shutdown,
            supervisor_join,
            actor_join,
            supervisor_progress: _,
            reconciler_progress: _,
            local_mac_rx: _,
            local_host_reader: _,
            _report_tx: _,
            status_reports: _,
            svi_reports: _,
            bum_enforcement_tx: _,
            same_esi_bias_tx: _,
            evpn_instances_tx,
            ip_vrfs_tx,
            remote_prefix_drop_counts_rx: _,
            l2_remote_route_drop_counts_rx: _,
        } = self;
        shutdown.cancel();
        drop((evpn_instances_tx, ip_vrfs_tx));
        // Bound the wait — the actor's drain timeout is internal, but
        // a stuck task should not wedge the daemon's shutdown
        // forever.
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            let _ = supervisor_join.await;
            let _ = actor_join.await;
        })
        .await;
    }
}

/// Count a loss the dataplane's drop hook reports. An overrun can lose
/// messages of every subscribed group, so it is no local-MAC drop.
#[cfg(target_os = "linux")]
fn record_lost_observation(metrics: &BgpMetrics, reason: &str) {
    if reason == "netlink_overrun" {
        metrics.record_netlink_subscription_overrun(NetlinkSubscriber::Evpn);
    } else {
        metrics.record_evpn_local_observation_drop(reason);
    }
}

/// Spawn the EVPN dataplane stack with an external duplicate-MAC
/// quarantine feed from the local originator.
///
/// Quarantined `(VNI, MAC)` keys are excluded from remote-FDB intent while
/// preserving RIB and route-reflector visibility.
#[expect(
    clippy::too_many_arguments,
    reason = "the spawn API keeps each explicit actor dependency visible"
)]
pub async fn spawn_with_quarantine(
    config: SupervisorConfig,
    evpn_instances: &Arc<EvpnInstanceTable>,
    ip_vrfs: &Arc<IpVrfTable>,
    managed_netdevs: &Arc<ManagedNetdevTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    daemon_shutdown: CancellationToken,
    duplicate_mac_quarantine_rx: watch::Receiver<Arc<BTreeSet<DuplicateMacKey>>>,
) -> Option<EvpnDataplaneHandle> {
    if evpn_instances.is_empty() && ip_vrfs.is_empty() && managed_netdevs.is_empty() {
        info!(
            "no EVPN L2 instances, IP-VRFs, or managed netdevs configured — dataplane actor not spawned \
             (RR-only deployment)"
        );
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        let observation_drop_metrics = metrics.clone();
        match rustbgpd_evpn_linux::LinuxDataplane::connect_with_observation_drop_hook(
            move |reason| record_lost_observation(&observation_drop_metrics, reason),
        )
        .await
        {
            Ok(mut dataplane) => {
                let local_mac_rx = dataplane.take_local_mac_rx();
                let local_host_reader = dataplane.take_local_host_reader();
                let mut handle = spawn_with_dataplane_and_quarantine(
                    config,
                    evpn_instances,
                    ip_vrfs,
                    managed_netdevs,
                    rib_tx,
                    &metrics,
                    daemon_shutdown,
                    dataplane,
                    duplicate_mac_quarantine_rx,
                );
                handle.local_mac_rx = local_mac_rx;
                handle.local_host_reader = local_host_reader;
                Some(handle)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not open netlink socket — EVPN dataplane disabled \
                     (CAP_NET_ADMIN missing or kernel unsupported)"
                );
                None
            }
        }
    }
}

/// Generic spawn shared by the production path and the integration
/// tests (which inject [`rustbgpd_evpn_linux::InMemoryDataplane`]).
///
/// On the production path, [`spawn_with_quarantine`] takes ownership of the dataplane,
/// extracts the local-MAC observation receiver via
/// [`rustbgpd_evpn_linux::Dataplane::take_local_mac_rx`], and stamps
/// it onto the returned handle. Tests calling this function directly
/// receive a handle with `local_mac_rx = None`; tests that need
/// observations should call `take_local_mac_rx` themselves before
/// passing the dataplane in.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "test dataplane injection entrypoint")
)]
pub fn spawn_with_dataplane<D>(
    config: SupervisorConfig,
    tables: EvpnDataplaneTables<'_>,
    rib_tx: mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    daemon_shutdown: CancellationToken,
    dataplane: D,
) -> EvpnDataplaneHandle
where
    D: Dataplane + rustbgpd_evpn_linux::dataplane::NexthopOps + Send + Sync + 'static,
{
    let (_, duplicate_mac_quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
    spawn_with_dataplane_and_quarantine(
        config,
        tables.instances,
        tables.ip_vrfs,
        tables.managed_netdevs,
        rib_tx,
        metrics,
        daemon_shutdown,
        dataplane,
        duplicate_mac_quarantine_rx,
    )
}

/// Test/production helper that injects a dataplane implementation and an
/// external duplicate-MAC quarantine feed.
#[expect(
    clippy::too_many_arguments,
    reason = "the generic dataplane spawn API keeps each explicit actor dependency visible"
)]
pub fn spawn_with_dataplane_and_quarantine<D>(
    config: SupervisorConfig,
    evpn_instances: &Arc<EvpnInstanceTable>,
    ip_vrfs: &Arc<IpVrfTable>,
    managed_netdevs: &Arc<ManagedNetdevTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    daemon_shutdown: CancellationToken,
    dataplane: D,
    duplicate_mac_quarantine_rx: watch::Receiver<Arc<BTreeSet<DuplicateMacKey>>>,
) -> EvpnDataplaneHandle
where
    D: Dataplane + rustbgpd_evpn_linux::dataplane::NexthopOps + Send + Sync + 'static,
{
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (bum_enforcement_tx, bum_enforcement_rx) =
        watch::channel(Arc::new(BumEnforcementTable::new()));
    let (same_esi_bias_tx, same_esi_bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
    let (evpn_instances_tx, evpn_instances_rx) = watch::channel(evpn_instances.clone());
    let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(ip_vrfs.clone());
    let (remote_prefix_drop_counts_tx, remote_prefix_drop_counts_rx) =
        watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
    let (l2_remote_route_drop_counts_tx, l2_remote_route_drop_counts_rx) =
        watch::channel(Arc::new(L2RemoteRouteDropCounts::new()));

    // Reconcile actor sends reports through a bounded mpsc; a
    // forwarder task drains it and republishes through a broadcast
    // channel so multiple daemon-side subscribers (logger, SVI-MAC
    // origination, future BMP exporter) can react in parallel without
    // contending. Capacity 64 matches the previous mpsc bound — the
    // reconcile actor emits at most one report per pass (5 s default
    // poll), so 64 buffers ~5 minutes of unread reports per
    // subscriber.
    let (report_mpsc_tx, mut report_mpsc_rx) = mpsc::channel::<DataplaneReport>(64);
    // Open both report streams before the actor starts, so that a consumer
    // started later still gets the first report.
    let (report_tx, status_reports) = broadcast::channel::<DataplaneReport>(64);
    let svi_reports = report_tx.subscribe();

    // Forwarder task: mpsc -> broadcast + structured log. Replaces
    // the previous log-only consumer; logging stays here so the
    // existing operator-visible warn/debug surface is unchanged.
    {
        let report_tx = report_tx.clone();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let mut last_ip_prefix_install_drop_counts = BTreeMap::new();
            while let Some(report) = report_mpsc_rx.recv().await {
                record_fdb_nhg_drift_metrics(&metrics, report.fdb_nhg_drift_counters);
                record_fdb_nhg_pending_delete_metrics(&metrics, &report.fdb_nexthops);
                record_l3_adoption_metrics(&metrics, report.l3_adoption_counters);
                record_single_active_metrics(&metrics, report.single_active_counters);
                record_foreign_state_metrics(&metrics, report.foreign_state_counters);
                record_remote_prefix_install_drop_metrics(
                    &metrics,
                    &mut last_ip_prefix_install_drop_counts,
                    report.ip_vrf_install_drop_counts.clone(),
                );
                if !report.failed.is_empty() {
                    warn!(
                        intent_generation = report.intent_generation,
                        failed = report.failed.len(),
                        applied = report.applied.len(),
                        "EVPN dataplane apply failures"
                    );
                } else if !report.applied.is_empty() {
                    debug!(
                        intent_generation = report.intent_generation,
                        applied = report.applied.len(),
                        "EVPN dataplane reconcile applied"
                    );
                }
                // `send` returns Err only when there are no
                // subscribers left, as at shutdown. Not a signal to log.
                let _ = report_tx.send(report);
            }
        });
    }

    let supervisor_shutdown = daemon_shutdown.clone();
    let progress = WorkerProgress::default();
    let supervisor_progress = progress.subscribe();
    let supervisor_join = tokio::spawn(supervisor_loop(
        config.poll_interval,
        evpn_instances_rx,
        ip_vrfs_rx,
        managed_netdevs.clone(),
        rib_tx,
        intent_tx,
        bum_enforcement_rx,
        same_esi_bias_rx,
        duplicate_mac_quarantine_rx,
        remote_prefix_drop_counts_tx,
        l2_remote_route_drop_counts_tx,
        metrics.clone(),
        supervisor_shutdown,
        progress,
    ));

    let actor = ReconcileActor::new(
        config.actor_config,
        dataplane,
        intent_rx,
        report_mpsc_tx,
        daemon_shutdown.clone(),
    );
    let reconciler_progress = actor.subscribe_progress();
    let actor_join = tokio::spawn(actor.run());

    EvpnDataplaneHandle {
        shutdown: daemon_shutdown,
        supervisor_join,
        actor_join,
        supervisor_progress,
        reconciler_progress,
        local_mac_rx: None,
        local_host_reader: None,
        _report_tx: report_tx,
        status_reports: Some(status_reports),
        svi_reports: Some(svi_reports),
        bum_enforcement_tx,
        same_esi_bias_tx,
        evpn_instances_tx,
        ip_vrfs_tx,
        remote_prefix_drop_counts_rx,
        l2_remote_route_drop_counts_rx,
    }
}

fn record_fdb_nhg_drift_metrics(metrics: &BgpMetrics, counters: FdbNhgDriftCounters) {
    metrics.add_evpn_fdb_nhg_drift_members_repaired(counters.members_repaired);
    metrics.add_evpn_fdb_nhg_drift_groups_replaced(counters.groups_replaced);
    metrics.add_evpn_fdb_nhg_drift_l3_fdb_repaired(counters.l3_fdb_repaired);
    metrics.add_evpn_fdb_nhg_orphans_cleaned(counters.orphans_cleaned);
    metrics.add_evpn_fdb_nhg_drift_disabled(counters.drift_disabled);
    metrics.add_evpn_fdb_nhg_census_deferred(counters.census_deferred);
    metrics.add_evpn_fdb_single_dst_adopted(counters.single_dst_adopted);
    metrics.add_evpn_fdb_single_dst_reaped(counters.single_dst_reaped);
}

fn record_fdb_nhg_pending_delete_metrics(
    metrics: &BgpMetrics,
    status: &rustbgpd_evpn::FdbNexthopDataplaneStatus,
) {
    let l2_pending = status
        .pending_delete_count
        .saturating_sub(status.pending_delete_held_count)
        .saturating_sub(status.pending_delete_failed_count);
    metrics.set_evpn_fdb_nhg_pending_deletes(
        "l2",
        "held_by_reference",
        i64::from(status.pending_delete_held_count),
    );
    metrics.set_evpn_fdb_nhg_pending_deletes(
        "l2",
        "delete_failed",
        i64::from(status.pending_delete_failed_count),
    );
    metrics.set_evpn_fdb_nhg_pending_deletes("l2", "pending", i64::from(l2_pending));

    let l3_pending = status
        .l3_pending_delete_count
        .saturating_sub(status.l3_pending_delete_held_count)
        .saturating_sub(status.l3_pending_delete_failed_count);
    metrics.set_evpn_fdb_nhg_pending_deletes(
        "l3",
        "held_by_reference",
        i64::from(status.l3_pending_delete_held_count),
    );
    metrics.set_evpn_fdb_nhg_pending_deletes(
        "l3",
        "delete_failed",
        i64::from(status.l3_pending_delete_failed_count),
    );
    metrics.set_evpn_fdb_nhg_pending_deletes("l3", "pending", i64::from(l3_pending));
}

fn record_single_active_metrics(
    metrics: &BgpMetrics,
    counters: rustbgpd_evpn::SingleActiveCounters,
) {
    metrics.add_evpn_single_active_backup_swaps(counters.backup_swaps);
    metrics.add_evpn_single_active_teardowns(counters.teardowns);
}

fn record_foreign_state_metrics(
    metrics: &BgpMetrics,
    counters: rustbgpd_evpn::ForeignStateCounters,
) {
    metrics.add_evpn_foreign_replaces_blocked(counters.replaces_blocked);
    metrics.add_evpn_foreign_deletes_skipped(counters.deletes_skipped);
    metrics.add_evpn_foreign_owned_relinquished(counters.owned_relinquished);
    metrics.add_evpn_foreign_nhid_range_conflicts(counters.nhid_range_conflicts);
}

fn record_l3_adoption_metrics(metrics: &BgpMetrics, counters: L3AdoptionCounters) {
    metrics.add_evpn_l3_route_adopted(counters.routes_adopted);
    metrics.add_evpn_l3_route_reaped(counters.routes_reaped);
    metrics.add_evpn_l3_neighbor_adopted(counters.neighbors_adopted);
    metrics.add_evpn_l3_neighbor_reaped(counters.neighbors_reaped);
    metrics.add_evpn_l3vxlan_fdb_adopted(counters.l3vxlan_fdb_adopted);
    metrics.add_evpn_l3vxlan_fdb_reaped(counters.l3vxlan_fdb_reaped);
}

/// Mirror a per-pass drop-count snapshot onto a gauge family: labels that
/// left the snapshot reset to zero. Returns `true` when the set changed since
/// the last pass (so the caller can skip re-publishing an identical status
/// snapshot).
fn record_drop_gauge_snapshot<K: Ord + Clone>(
    previous: &mut BTreeMap<K, u64>,
    current: BTreeMap<K, u64>,
    set: impl Fn(&K, i64),
) -> bool {
    if *previous == current {
        return false;
    }
    for key in previous.keys().filter(|key| !current.contains_key(*key)) {
        set(key, 0);
    }
    for (key, count) in &current {
        set(key, i64::try_from(*count).unwrap_or(i64::MAX));
    }
    *previous = current;
    true
}

fn record_remote_prefix_drop_metrics(
    metrics: &BgpMetrics,
    previous: &mut BTreeMap<(String, &'static str), u64>,
    current: BTreeMap<(String, &'static str), u64>,
) -> bool {
    record_drop_gauge_snapshot(previous, current, |(vrf, reason), count| {
        metrics.set_evpn_ip_vrf_remote_prefix_drops(vrf, reason, count);
    })
}

fn record_remote_prefix_install_drop_metrics(
    metrics: &BgpMetrics,
    previous: &mut BTreeMap<(String, String), u64>,
    current: BTreeMap<(String, String), u64>,
) -> bool {
    record_drop_gauge_snapshot(previous, current, |(vrf, reason), count| {
        metrics.set_evpn_ip_vrf_remote_prefix_drops(vrf, reason, count);
    })
}

/// Remote Type 1 EAD-per-EVI, Type 2 and Type 3 IMET routes that select a
/// local L2VNI but that the VTEP refuses to consume, counted per
/// `(VNI, reason)` (ADR-0092 amendments C-E). A route selects an instance by
/// VNI (the IMET PMSI label) and Route Target; failing that, a VLAN-aware
/// bundle member selects it by `<RT, Ethernet Tag>`, and the differing VNI
/// is counted as `vni_mismatch` on that member. Projection reads the RIB
/// snapshot and never edits it, so these routes stay in Adj-RIB-In and keep
/// being reflected; this only explains the projection gap.
fn l2_remote_route_drop_counts(
    routes: &[EvpnRibRoute],
    instances: &EvpnInstanceTable,
    local_vtep_ips: &std::collections::BTreeSet<std::net::IpAddr>,
) -> BTreeMap<(u32, &'static str), u64> {
    use rustbgpd_evpn::{EviImport, L2RemoteRouteDropReason};
    let mut counts = BTreeMap::new();
    let bundle_members = instances.bundle_member_index();
    for route in routes {
        if local_vtep_ips.contains(&route.next_hop) {
            continue;
        }
        let attrs = &route.attributes;
        let instance_for = |vni| {
            rustbgpd_evpn::EvpnInstanceId::new(vni)
                .ok()
                .and_then(|id| instances.get(id))
        };
        let (vni, ethernet_tag, verdict) = match &route.route {
            EvpnRoute::MacIp(macip) => {
                let vni = macip.label1.as_vni();
                let verdict = instance_for(vni).map(|inst| inst.mac_ip_import(macip, attrs));
                (vni, macip.ethernet_tag, verdict)
            }
            EvpnRoute::EadPerEvi(ead) => {
                let vni = ead.label.as_vni();
                let verdict = instance_for(vni).map(|inst| inst.ead_per_evi_import(ead, attrs));
                (vni, ead.ethernet_tag, verdict)
            }
            EvpnRoute::Imet(imet) => {
                // Without a PMSI the VNI is unknown; the flood projection
                // reports that as a flood skip instead.
                let Some(pmsi) = attrs.iter().find_map(PathAttribute::pmsi_tunnel) else {
                    continue;
                };
                if local_vtep_ips.contains(&imet.originator_ip) {
                    continue;
                }
                let vni = pmsi.mpls_label;
                let verdict =
                    instance_for(vni).map(|inst| inst.evi_import(vni, imet.ethernet_tag, attrs));
                (vni, imet.ethernet_tag, verdict)
            }
            _ => continue,
        };
        let drop = match verdict {
            Some(EviImport::Dropped(reason)) => Some((vni, reason)),
            Some(EviImport::Accepted) => None,
            Some(EviImport::NotApplicable) | None => bundle_members
                .member_for_foreign_vni(vni, ethernet_tag, attrs)
                .map(|member| (member.as_u32(), L2RemoteRouteDropReason::VniMismatch)),
        };
        if let Some((vni, reason)) = drop {
            *counts.entry((vni, reason.as_str())).or_insert(0) += 1;
        }
    }
    counts
}

fn publish_remote_prefix_drop_counts(
    tx: &watch::Sender<Arc<RemoteIpPrefixDropCounts>>,
    current: &BTreeMap<(String, &'static str), u64>,
) {
    let snapshot = current
        .iter()
        .map(|((vrf, reason), count)| ((vrf.clone(), (*reason).to_string()), *count))
        .collect();
    tx.send_replace(Arc::new(snapshot));
}

#[derive(Debug)]
struct SupervisorIntentState {
    progress: WorkerProgress,
    generation: u64,
    /// Last Type 1/2/3/5 RIB equality token successfully materialized. `None`
    /// forces a full actor snapshot after startup or any local projection
    /// input change and stays invalid across query failures.
    evpn_dataplane_generation: Option<u64>,
    last_instances: Arc<EvpnInstanceTable>,
    last_ip_vrfs: Arc<IpVrfTable>,
    managed_netdevs: Arc<ManagedNetdevTable>,
    last_table: Arc<RemoteMacTable>,
    last_ip_prefixes: Arc<RemoteIpPrefixTable>,
    last_ip_prefix_drop_counts: BTreeMap<(String, &'static str), u64>,
    last_l2_drop_counts: L2RemoteRouteDropCounts,
    /// Publishes `last_l2_drop_counts` to the API status surface on change.
    l2_drop_counts_tx: watch::Sender<Arc<L2RemoteRouteDropCounts>>,
    last_bum_enforcement: BumEnforcementTable,
    /// IMET flood skips already warned about; pruned when they clear.
    warned_flood_skips: BTreeSet<FloodSkip>,
}

impl Default for SupervisorIntentState {
    fn default() -> Self {
        Self {
            progress: WorkerProgress::default(),
            generation: 0,
            evpn_dataplane_generation: None,
            last_instances: Arc::new(EvpnInstanceTable::new()),
            last_ip_vrfs: Arc::new(IpVrfTable::new()),
            managed_netdevs: Arc::new(ManagedNetdevTable::new()),
            last_table: Arc::new(RemoteMacTable::new()),
            last_ip_prefixes: Arc::new(RemoteIpPrefixTable::new()),
            last_ip_prefix_drop_counts: BTreeMap::new(),
            last_l2_drop_counts: BTreeMap::new(),
            l2_drop_counts_tx: watch::channel(Arc::default()).0,
            last_bum_enforcement: BumEnforcementTable::new(),
            warned_flood_skips: BTreeSet::new(),
        }
    }
}

impl SupervisorIntentState {
    fn invalidate_evpn_dataplane_snapshot(&mut self) {
        self.evpn_dataplane_generation = None;
    }

    fn has_cached_projection_for(
        &self,
        instances: &EvpnInstanceTable,
        ip_vrfs: &IpVrfTable,
    ) -> bool {
        self.generation > 0
            && self.evpn_dataplane_generation.is_some()
            && instances == self.last_instances.as_ref()
            && ip_vrfs == self.last_ip_vrfs.as_ref()
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "intent publication needs the actor handles and shared generation state"
)]
async fn publish_dataplane_intent(
    rib_tx: &mpsc::Sender<RibUpdate>,
    intent_tx: &watch::Sender<Arc<DataplaneIntent>>,
    instances: Arc<EvpnInstanceTable>,
    ip_vrfs: Arc<IpVrfTable>,
    bum_enforcement: BumEnforcementTable,
    quarantined_macs: &BTreeSet<DuplicateMacKey>,
    same_esi_bias: &SameEsiBiasTable,
    metrics: &BgpMetrics,
    state: &mut SupervisorIntentState,
    remote_prefix_drop_counts_tx: &watch::Sender<Arc<RemoteIpPrefixDropCounts>>,
) -> Result<bool, RibQueryError> {
    state.progress.checkpoint();
    // The bias snapshot is a projection input: it shapes the remote-MAC
    // table itself, so the unchanged-intent early return below covers
    // bias changes through the projected-table comparison — no separate
    // last-bias field is needed.
    let response = query_evpn_dataplane_routes(rib_tx, state.evpn_dataplane_generation).await;
    state.progress.checkpoint();
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            state.progress.complete_pass();
            return Err(error);
        }
    };
    let Some(routes) = response.routes else {
        // Equal actor-owned token: the RIB did not iterate or materialize its
        // EVPN table, and no local projection input was invalidated.
        state.progress.complete_pass();
        return Ok(true);
    };
    let tables = project_intent_tables(
        &routes,
        instances.as_ref(),
        ip_vrfs.as_ref(),
        quarantined_macs,
        same_esi_bias,
    );
    state.progress.checkpoint();
    warn_flood_skip_transitions(&mut state.warned_flood_skips, &tables.flood_skips);
    // A successful full snapshot repairs startup/local invalidation. Set this
    // before semantic intent deduplication: an unchanged projection is still
    // a successfully materialized view of the new RIB generation.
    state.evpn_dataplane_generation = Some(response.generation);
    // ADR-0083 slice 3: refresh the backup-window gauge on every
    // successful projection, BEFORE the unchanged-table early return —
    // the gauge derives from the same RIB snapshot and must converge
    // back to zero once the new active PE's re-advertisements land.
    metrics.set_evpn_single_active_backup_active(
        i64::try_from(tables.single_active_backup_active).unwrap_or(i64::MAX),
    );
    // ADR-0092 amendment D: the L2 drop gauge also derives from the RIB
    // snapshot, and a newly dropped route leaves the remote-MAC table
    // unchanged, so it is refreshed before the unchanged-table early return.
    if record_drop_gauge_snapshot(
        &mut state.last_l2_drop_counts,
        tables.l2_remote_route_drops,
        |(vni, reason), count| metrics.set_evpn_l2_remote_route_drops(*vni, reason, count),
    ) {
        state
            .l2_drop_counts_tx
            .send_replace(Arc::new(state.last_l2_drop_counts.clone()));
    }
    if state.generation > 0
        && instances.as_ref() == state.last_instances.as_ref()
        && ip_vrfs.as_ref() == state.last_ip_vrfs.as_ref()
        && tables.remote_macs == *state.last_table
        && tables.remote_ip_prefixes == *state.last_ip_prefixes
        && bum_enforcement == state.last_bum_enforcement
    {
        // No semantic change since the last publish. Skipping the
        // watch send keeps the reconcile actor's permanent-suppression
        // set alive across periodic polls, so an EPERM / EOPNOTSUPP
        // on op N doesn't get retried every 5 s tick.
        state.progress.complete_pass();
        return Ok(true);
    }

    let drop_counts = tables.remote_ip_prefixes.drop_counts_by_vrf_reason();
    if record_remote_prefix_drop_metrics(
        metrics,
        &mut state.last_ip_prefix_drop_counts,
        drop_counts,
    ) {
        // On change the recorder moved the new set into
        // `last_ip_prefix_drop_counts`, so publish from there instead
        // of cloning.
        publish_remote_prefix_drop_counts(
            remote_prefix_drop_counts_tx,
            &state.last_ip_prefix_drop_counts,
        );
    }

    state.generation = state.generation.saturating_add(1);
    state.last_instances = instances.clone();
    state.last_ip_vrfs = ip_vrfs.clone();
    let remote_macs = Arc::new(tables.remote_macs);
    let remote_ip_prefixes = Arc::new(tables.remote_ip_prefixes);
    state.last_table = remote_macs.clone();
    state.last_ip_prefixes = remote_ip_prefixes.clone();
    state.last_bum_enforcement = bum_enforcement.clone();

    let intent = Arc::new(DataplaneIntent {
        generation: state.generation,
        instances,
        remote_macs,
        bum_enforcement: Arc::new(bum_enforcement),
        ip_vrfs,
        remote_ip_prefixes,
        managed_netdevs: state.managed_netdevs.clone(),
    });
    if intent_tx.send(intent).is_err() {
        debug!("intent receiver gone; supervisor exiting");
        return Ok(false);
    }
    state.progress.complete_pass();
    Ok(true)
}

/// Warn once per IMET flood skip on its transition into the skipped set,
/// and forget skips that cleared so a later recurrence warns again.
fn warn_flood_skip_transitions(warned: &mut BTreeSet<FloodSkip>, current: &BTreeSet<FloodSkip>) {
    for skip in current.difference(warned) {
        warn!(
            vni = skip.vni.as_u32(),
            originator = %skip.originator,
            reason = skip.reason,
            "received IMET route programs no BUM flood row"
        );
    }
    warned.clone_from(current);
}

fn publish_cached_dataplane_intent(
    intent_tx: &watch::Sender<Arc<DataplaneIntent>>,
    bum_enforcement: BumEnforcementTable,
    state: &mut SupervisorIntentState,
) -> bool {
    state.progress.checkpoint();
    if state.generation > 0 && bum_enforcement == state.last_bum_enforcement {
        return true;
    }

    state.generation = state.generation.saturating_add(1);
    state.last_bum_enforcement = bum_enforcement.clone();

    let intent = Arc::new(DataplaneIntent {
        generation: state.generation,
        instances: state.last_instances.clone(),
        remote_macs: state.last_table.clone(),
        bum_enforcement: Arc::new(bum_enforcement),
        ip_vrfs: state.last_ip_vrfs.clone(),
        remote_ip_prefixes: state.last_ip_prefixes.clone(),
        managed_netdevs: state.managed_netdevs.clone(),
    });
    if intent_tx.send(intent).is_err() {
        debug!("intent receiver gone; supervisor exiting");
        return false;
    }
    true
}

/// Supervisor loop: query the RIB, project, publish — triggered by
/// the debounced RIB EVPN route-event stream, with the periodic poll
/// as backstop.
///
/// Generation only advances when the effective EVPN tables, projected
/// `RemoteMacTable`, projected Type 5 prefix table, or BUM-enforcement
/// table differ from the previously-published intent. The reconcile
/// actor uses generation as the trigger to clear permanent-failure
/// suppression; incrementing on every pass regardless of content change
/// would defeat that suppression and hammer the kernel.
///
/// The first event sets the wake. Later events, including a `Lagged`
/// notification, need no extra work because the projection reads the RIB.
///
/// ADR-0063 table inputs are watch channels rather than mutable shared
/// tables. A future coordinator commit can publish a complete effective
/// L2VNI/IP-VRF snapshot, and the supervisor will re-project
/// immediately without waiting for the next poll interval.
#[expect(
    clippy::too_many_arguments,
    reason = "the supervisor keeps actor dependencies and its ordered lifecycle handling explicit"
)]
async fn supervisor_loop(
    poll_interval: Duration,
    mut instances_rx: watch::Receiver<Arc<EvpnInstanceTable>>,
    mut ip_vrfs_rx: watch::Receiver<Arc<IpVrfTable>>,
    managed_netdevs: Arc<ManagedNetdevTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
    intent_tx: watch::Sender<Arc<DataplaneIntent>>,
    mut bum_enforcement_rx: watch::Receiver<Arc<BumEnforcementTable>>,
    mut same_esi_bias_rx: watch::Receiver<Arc<SameEsiBiasTable>>,
    mut duplicate_mac_quarantine_rx: watch::Receiver<Arc<BTreeSet<DuplicateMacKey>>>,
    remote_prefix_drop_counts_tx: watch::Sender<Arc<RemoteIpPrefixDropCounts>>,
    l2_drop_counts_tx: watch::Sender<Arc<L2RemoteRouteDropCounts>>,
    metrics: BgpMetrics,
    shutdown: CancellationToken,
    progress: WorkerProgress,
) {
    let mut state = SupervisorIntentState {
        progress,
        managed_netdevs,
        l2_drop_counts_tx,
        ..SupervisorIntentState::default()
    };
    let mut duplicate_mac_quarantine_updates_open = true;
    let mut tick = tokio::time::interval(poll_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Subscribe BEFORE the first projection (the interval's first
    // tick fires immediately), so a route change landing between the
    // first RIB snapshot and the subscription cannot be lost.
    let mut evpn_events = subscribe_evpn_route_events(&rib_tx).await;
    let mut window = RouteEventWindow::new();

    loop {
        let mut bum_update = None;
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                debug!("EVPN dataplane supervisor shutting down");
                return;
            }
            _ = window.next(&mut tick) => {}
            changed = bum_enforcement_rx.changed() => {
                if changed.is_err() {
                    debug!("BUM enforcement publisher gone; supervisor exiting");
                    return;
                }
                // Capture before checking the cache: a later BUM update
                // may already belong to a newer instance table.
                let bum = bum_enforcement_rx.borrow_and_update().as_ref().clone();
                if state.has_cached_projection_for(&instances_rx.borrow(), &ip_vrfs_rx.borrow()) {
                    if !publish_cached_dataplane_intent(&intent_tx, bum, &mut state) {
                        return;
                    }
                    // Cached BUM updates don't read the RIB or cover a pending wake.
                    continue;
                }
                bum_update = Some(bum);
            }
            changed = same_esi_bias_rx.changed() => {
                if changed.is_err() {
                    debug!("same-ESI bias publisher gone; supervisor exiting");
                    return;
                }
                state.invalidate_evpn_dataplane_snapshot();
            }
            changed = duplicate_mac_quarantine_rx.changed(), if duplicate_mac_quarantine_updates_open => {
                if changed.is_err() {
                    debug!("duplicate-MAC quarantine publisher gone; continuing with periodic polls");
                    duplicate_mac_quarantine_updates_open = false;
                    continue;
                }
                state.invalidate_evpn_dataplane_snapshot();
            }
            changed = instances_rx.changed() => {
                if changed.is_err() {
                    debug!("EVPN instance model publisher gone; supervisor exiting");
                    return;
                }
                state.invalidate_evpn_dataplane_snapshot();
            }
            changed = ip_vrfs_rx.changed() => {
                if changed.is_err() {
                    debug!("EVPN IP-VRF model publisher gone; supervisor exiting");
                    return;
                }
                state.invalidate_evpn_dataplane_snapshot();
            }
            maybe_event = recv_evpn_route_event(&mut evpn_events) => {
                if maybe_event.is_none() {
                    // Broadcast closed (RIB manager restarted its
                    // sender or is going away). Resubscribe; if that
                    // fails the receiver parks forever and the poll
                    // backstop takes over.
                    evpn_events = subscribe_evpn_route_events(&rib_tx).await;
                }
                // Either way the RIB changed (or events may have been
                // lost across a resubscribe gap): mark dirty and
                // re-project after the debounce window.
                window.changed();
                continue;
            }
        }

        // Only the selected watch has been marked seen. Don't consume
        // changes on the others: they may require cache invalidation.
        let started = tokio::time::Instant::now();
        let instances = instances_rx.borrow().clone();
        let ip_vrfs = ip_vrfs_rx.borrow().clone();
        let bum_enforcement =
            bum_update.unwrap_or_else(|| bum_enforcement_rx.borrow().as_ref().clone());
        let quarantined = duplicate_mac_quarantine_rx.borrow().clone();
        let same_esi_bias = same_esi_bias_rx.borrow().clone();
        match publish_dataplane_intent(
            &rib_tx,
            &intent_tx,
            instances,
            ip_vrfs,
            bum_enforcement,
            quarantined.as_ref(),
            same_esi_bias.as_ref(),
            &metrics,
            &mut state,
            &remote_prefix_drop_counts_tx,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => warn!(error = %e, "EVPN dataplane supervisor: RIB query failed"),
        }
        window.completed(started);
    }
}

/// Subscribe to the RIB's EVPN route-event broadcast — the same Gate
/// 7c `EvpnRouteEvent` stream the local-MAC originator and the
/// segment orchestrator consume; it fires on every EVPN best-path
/// change (any route type, add / withdraw / best-change), so it is
/// already family-filtered for this supervisor. Returns `None` if
/// the RIB channel is closed or the reply was dropped — the
/// supervisor then runs poll-only and the periodic tick covers
/// convergence at the old cadence.
async fn subscribe_evpn_route_events(
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> Option<broadcast::Receiver<Arc<rustbgpd_rib::EvpnRouteEvent>>> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if rib_tx
        .send(RibUpdate::SubscribeEvpnRouteEvents { reply: reply_tx })
        .await
        .is_err()
    {
        warn!("EVPN dataplane supervisor could not subscribe to RIB EVPN route events");
        return None;
    }
    reply_rx.await.ok()
}

/// Receive the next EVPN route event. The payload is discarded — the
/// recompute is a full re-projection, so any event is just a dirty
/// mark. `Lagged` also returns `Some(())`: missed events only mean
/// more changes for the same pass to pick up. `Closed` returns `None`
/// so the caller can resubscribe. A `None` receiver parks forever
/// (poll-only mode), letting the surrounding `select!` service the
/// other arms.
async fn recv_evpn_route_event(
    rx: &mut Option<broadcast::Receiver<Arc<rustbgpd_rib::EvpnRouteEvent>>>,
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
                "EVPN dataplane supervisor lagged the RIB event stream; full re-projection follows"
            );
            Some(())
        }
        Err(broadcast::error::RecvError::Closed) => None,
    }
}

/// Query the RIB for current best-path EVPN routes and project Type 2
/// MAC/IP routes through
/// [`rustbgpd_evpn::project_evpn_routes_with_backup_paths`]. Type 1
/// EAD-per-EVI routes are projected as aliasing inputs so multi-homed
/// MACs surface their alternative VTEPs in
/// [`rustbgpd_evpn::RemoteMacEntry::alias_vtep_ips`]. Type 1 EAD-per-ES
/// routes drive the receiver-side mass-withdraw filter (RFC 7432 §8.4):
/// a Type 2 with non-zero ESI is dropped from the projection if the
/// originating peer does not currently advertise an EAD-per-ES route
/// for the same ESI. Active duplicate-MAC quarantine keys are also
/// dropped from the remote-FDB intent so the dataplane stops forwarding
/// toward a quarantined remote MAC while the RIB/RR surfaces remain
/// visible. Type 5 IP-Prefix routes feed the L3 IP-VRF table. Type 3 IMET
/// routes with an ingress-replication PMSI feed each instance's BUM flood list.
/// Type 4 ES routes remain available to the RR/public RIB surfaces but are
/// excluded from this dataplane projection input.
/// Outcome of one generation-filtered internal RIB snapshot: the L2 (Type 2,
/// with Type 1 reachability/alias inputs) remote-MAC table plus the L3 (Type
/// 5) remote-IP-prefix table. A single actor-atomic snapshot keeps both tables
/// on one best-path generation.
struct IntentTables {
    remote_macs: rustbgpd_evpn::RemoteMacTable,
    /// Received IMET routes that passed local import but cannot feed the
    /// flood list. The supervisor warns once per entry on its transition
    /// into this set.
    flood_skips: BTreeSet<FloodSkip>,
    remote_ip_prefixes: rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable,
    /// ADR-0083 slice 3: number of `(ESI, EthernetTag)` single-active
    /// groups currently retargeted at their backup PE (origin VTEP
    /// withdrew its EAD-per-ES; eligible survivors remain). Mirrored
    /// onto the `evpn_single_active_backup_active` gauge.
    single_active_backup_active: usize,
    /// ADR-0092 amendment D: remote Type 1/2 routes skipped at projection,
    /// by `(VNI, reason)`. Mirrored onto `evpn_l2_remote_route_drops`.
    l2_remote_route_drops: BTreeMap<(u32, &'static str), u64>,
}

async fn query_evpn_dataplane_routes(
    rib_tx: &mpsc::Sender<RibUpdate>,
    known_generation: Option<u64>,
) -> Result<rustbgpd_rib::EvpnDataplaneRoutesResponse, RibQueryError> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryEvpnDataplaneRoutes {
            known_generation,
            reply: reply_tx,
        })
        .await
        .map_err(|_| RibQueryError::SendFailed)?;
    reply_rx.await.map_err(|_| RibQueryError::ReplyDropped)
}

#[cfg(test)]
async fn build_intent_tables(
    rib_tx: &mpsc::Sender<RibUpdate>,
    instances: &EvpnInstanceTable,
    ip_vrfs: &rustbgpd_evpn::ip_vrf::IpVrfTable,
    quarantined_macs: &BTreeSet<DuplicateMacKey>,
    same_esi_bias: &SameEsiBiasTable,
) -> Result<IntentTables, RibQueryError> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    rib_tx
        // Whole-table by design: the intent tables project every EVPN
        // route type, so there is nothing to narrow.
        .send(RibUpdate::QueryEvpnRoutes {
            filter: None,
            reply: reply_tx,
        })
        .await
        .map_err(|_| RibQueryError::SendFailed)?;
    let routes = reply_rx.await.map_err(|_| RibQueryError::ReplyDropped)?;

    Ok(project_intent_tables(
        &routes,
        instances,
        ip_vrfs,
        quarantined_macs,
        same_esi_bias,
    ))
}

fn project_intent_tables(
    routes: &[EvpnRibRoute],
    instances: &EvpnInstanceTable,
    ip_vrfs: &rustbgpd_evpn::ip_vrf::IpVrfTable,
    quarantined_macs: &BTreeSet<DuplicateMacKey>,
    same_esi_bias: &SameEsiBiasTable,
) -> IntentTables {
    // Build a quick lookup of local VTEP IPs so the EAD-per-EVI
    // self-filter doesn't require a per-route instance-table scan.
    let local_vtep_ips: std::collections::BTreeSet<std::net::IpAddr> =
        instances.iter().map(|inst| inst.local_vtep_ip).collect();

    // Build the receiver-side mass-withdraw filter set from the
    // current EAD-per-ES snapshot. A VTEP that has at least one
    // EAD-per-ES route for an ESI claims segment reachability;
    // VTEPs without one fail the §8.4 reachability precondition
    // for any Type 2 they advertise on that ESI. Key by EVPN
    // next-hop, not BGP session peer: behind a route reflector,
    // many origin VTEPs can arrive through the same BGP peer.
    // Fold duplicates deterministically: if any EAD-per-ES for a given
    // (next-hop, ESI) advertises single-active, treat the pair as
    // single-active (suppress all-active aliasing ECMP). A last-wins
    // `.collect()` would make this nondeterministic across duplicate or
    // transient (e.g. RD-changing) EAD-per-ES rows for the same key.
    let ead_per_es_modes = fold_ead_per_es_modes(routes);
    // Strict unanimous fold for the RFC 9136 §4.3 Type 5 overlay-index
    // import decision only — fail-closed on conflicting redundancy signals.
    // The OR-folded `ead_per_es_modes` above stays the L2 aliasing contract
    // and feeds every L2 consumer below unchanged.
    let ead_per_es_modes_esi_type5 = fold_ead_per_es_modes_for_esi_type5_import(routes);
    let active_ead_per_es: BTreeSet<_> = ead_per_es_modes.keys().copied().collect();

    // ADR-0083: derive the single-active eligible-set index from the
    // same RIB snapshot — EAD-per-ES modes (the OR-fold above) plus
    // the FULL self-filtered EAD-per-EVI stream (the index keeps only
    // rows whose pair folds single-active; the all-active aliasing
    // feed below keeps the complement). The projection uses it to
    // give single-active MAC entries a one-member group key + the
    // pre-create-backup intent instead of bypassing the FDB-NHG
    // machinery, and (slice 3) the `project_one` mass-withdraw gate
    // uses it to keep — rather than flush — Type 2 routes whose
    // origin withdrew its EAD-per-ES while eligible survivors remain.
    // Built BEFORE the Type 2 projection because the gate consumes it.
    let single_active_index = rustbgpd_evpn::SingleActiveEligibleIndex::build(
        ead_per_es_modes
            .iter()
            .map(
                |(&(vtep_ip, esi), &single_active)| rustbgpd_evpn::EadPerEsMode {
                    esi,
                    vtep_ip,
                    single_active,
                },
            ),
        routes
            .iter()
            .filter_map(|r| project_ead_per_evi_unfiltered(r, &local_vtep_ips, instances)),
    );

    let projected: Vec<ProjectedEvpnRoute> = routes
        .iter()
        .filter_map(|r| {
            project_one(
                r,
                instances,
                &active_ead_per_es,
                &single_active_index,
                same_esi_bias,
            )
        })
        .filter(|route| !projected_route_is_quarantined(route, quarantined_macs))
        .collect();
    let ead_per_evi: Vec<ProjectedEvpnEadPerEvi> = routes
        .iter()
        .filter_map(|r| project_ead_per_evi(r, &local_vtep_ips, instances, &ead_per_es_modes))
        .collect();

    // ADR-0083 slice 3 observability: the number of (VNI, ESI, EthernetTag)
    // groups currently in the post-failover backup window — i.e. with
    // at least one locally-relevant Type 2 kept by the swap arm of
    // the mass-withdraw gate. Drives the
    // `evpn_single_active_backup_active` gauge so operators can tell
    // "expected egress DF wait" apart from "repair failed".
    let single_active_backup_active = count_single_active_backup_windows(
        routes,
        instances,
        &active_ead_per_es,
        &single_active_index,
        quarantined_macs,
        same_esi_bias,
    );

    // Gate 9 slice 6c: project Type 5 (`EvpnRoute::IpPrefix`) routes
    // through the pure helper. Skip when no IP-VRFs are configured
    // so RR-only / L2-only deployments incur no per-pass cost.
    let remote_ip_prefixes = if ip_vrfs.is_empty() {
        rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable::new()
    } else {
        let projected_t5 = ranked_type5_routes(routes)
            .into_iter()
            .filter_map(project_type5);
        let overlay_index_t2: Vec<rustbgpd_evpn::ip_vrf::ProjectedOverlayIndexRoute> = projected
            .iter()
            .filter_map(|route| project_overlay_index(route, instances))
            .collect();
        let esi_overlay_ead: Vec<rustbgpd_evpn::ip_vrf::ProjectedEsiOverlayEadPerEvi> = routes
            .iter()
            .filter_map(|route| {
                project_esi_overlay_ead_per_evi(
                    route,
                    &local_vtep_ips,
                    instances,
                    &ead_per_es_modes_esi_type5,
                )
            })
            .collect();
        rustbgpd_evpn::ip_vrf::project_ip_prefix_routes_with_overlay_and_esi_index(
            ip_vrfs,
            projected_t5,
            overlay_index_t2,
            esi_overlay_ead,
        )
    };
    let peer_sync = project_peer_sync_fdb(
        routes,
        instances,
        &active_ead_per_es,
        &single_active_index,
        same_esi_bias,
        quarantined_macs,
        &projected,
    );
    let (flood_vteps, flood_skips) = project_flood_vteps(routes, instances, &local_vtep_ips);
    let mut remote_macs = rustbgpd_evpn::project_evpn_routes_with_backup_paths(
        instances,
        projected,
        ead_per_evi,
        &single_active_index,
    )
    .with_flood_vteps(flood_vteps);

    for ((vni, mac), interface) in peer_sync {
        remote_macs.set_peer_sync_fdb(vni, mac, interface);
    }

    IntentTables {
        remote_macs,
        flood_skips,
        remote_ip_prefixes,
        single_active_backup_active,
        l2_remote_route_drops: l2_remote_route_drop_counts(routes, instances, &local_vtep_ips),
    }
}

/// Select peer-only forwarding with the same mobility ordering as remote MACs.
fn project_peer_sync_fdb(
    routes: &[EvpnRibRoute],
    instances: &EvpnInstanceTable,
    active_ead_per_es: &BTreeSet<(std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier)>,
    single_active_index: &rustbgpd_evpn::SingleActiveEligibleIndex,
    same_esi_bias: &SameEsiBiasTable,
    quarantined_macs: &BTreeSet<DuplicateMacKey>,
    projected: &[ProjectedEvpnRoute],
) -> BTreeMap<(rustbgpd_evpn::EvpnInstanceId, rustbgpd_wire::MacAddress), String> {
    if same_esi_bias.is_empty() {
        return BTreeMap::new();
    }
    let local_vtep_ips = instances
        .iter()
        .map(|instance| instance.local_vtep_ip)
        .collect();
    // Join on the originating VTEP, not the BGP session address (which may be an RR).
    let peer_evis: BTreeSet<_> = routes
        .iter()
        .filter_map(|route| project_ead_per_evi_unfiltered(route, &local_vtep_ips, instances))
        .filter(|ead| active_ead_per_es.contains(&(ead.vtep_ip, ead.esi)))
        .map(|ead| (ead.vni, ead.esi, ead.ethernet_tag, ead.vtep_ip))
        .collect();
    let no_bias = SameEsiBiasTable::new();
    let peers: Vec<_> = routes
        .iter()
        .filter_map(|route| {
            let candidate = project_one(
                route,
                instances,
                active_ead_per_es,
                single_active_index,
                &no_bias,
            )?;
            let vni = rustbgpd_evpn::EvpnInstanceId::new(candidate.label1.as_vni()).ok()?;
            same_esi_bias.bound_interface(candidate.esi, vni)?;
            (candidate.esi != rustbgpd_wire::EthernetSegmentIdentifier::ZERO
                && peer_evis.contains(&(
                    vni,
                    candidate.esi,
                    candidate.ethernet_tag,
                    candidate.next_hop,
                ))
                && !quarantined_macs.contains(&DuplicateMacKey::new(vni, candidate.mac)))
            .then_some(candidate)
        })
        .collect();
    let mut winners: BTreeMap<_, &ProjectedEvpnRoute> = BTreeMap::new();
    for candidate in projected.iter().chain(&peers) {
        let Ok(vni) = rustbgpd_evpn::EvpnInstanceId::new(candidate.label1.as_vni()) else {
            continue;
        };
        let winner = winners.entry((vni, candidate.mac)).or_insert(candidate);
        if candidate.preference_cmp(winner).is_gt() {
            *winner = candidate;
        }
    }
    winners
        .into_iter()
        .filter_map(|(key, winner)| {
            same_esi_bias
                .bound_interface(winner.esi, key.0)
                .map(|interface| (key, interface.to_owned()))
        })
        .collect()
}

/// Count the (VNI, ESI, Ethernet Tag) groups in the post-failover backup
/// window: at least one locally relevant Type 2 kept by the swap arm of the
/// mass-withdraw gate.
fn count_single_active_backup_windows(
    routes: &[EvpnRibRoute],
    instances: &EvpnInstanceTable,
    active_ead_per_es: &BTreeSet<(std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier)>,
    single_active_index: &rustbgpd_evpn::SingleActiveEligibleIndex,
    quarantined_macs: &BTreeSet<DuplicateMacKey>,
    same_esi_bias: &SameEsiBiasTable,
) -> usize {
    routes
        .iter()
        .filter_map(|r| {
            let key = single_active_swap_window_key(r, active_ead_per_es, single_active_index)?;
            let EvpnRoute::MacIp(macip) = &r.route else {
                return None;
            };
            let vni = rustbgpd_evpn::EvpnInstanceId::new(macip.label1.as_vni()).ok()?;
            let instance = instances.get(vni)?;
            if !instance.imports_mac_ip(macip, r.next_hop, &r.attributes) {
                return None;
            }
            // Mirror the projection's quarantine + same-ESI bias gates
            // — a route that contributes no desired state must not
            // light the gauge either.
            if quarantined_macs.contains(&DuplicateMacKey::new(vni, macip.mac)) {
                return None;
            }
            if same_esi_bias.is_eligible(macip.esi, vni) {
                return None;
            }
            Some(key)
        })
        .collect::<BTreeSet<_>>()
        .len()
}

/// ADR-0083 slice 3: returns the `(VNI, ESI, EthernetTag)` group key when
/// `route` is a Type 2 in the post-failover swap window — its origin
/// VTEP advertises NO EAD-per-ES for the segment (the RFC 7432 §8.2
/// mass-withdraw condition that used to flush the MAC) but the
/// segment's single-active eligible set still has a survivor to
/// retarget at. `None` for every other route shape. This is the
/// keep-vs-flush decision of the reinterpreted mass-withdraw gate;
/// [`project_one`] consults it and the supervisor counts distinct
/// keys for the `evpn_single_active_backup_active` gauge.
fn single_active_swap_window_key(
    route: &EvpnRibRoute,
    active_ead_per_es: &std::collections::BTreeSet<(
        std::net::IpAddr,
        rustbgpd_wire::EthernetSegmentIdentifier,
    )>,
    single_active_index: &rustbgpd_evpn::SingleActiveEligibleIndex,
) -> Option<(
    rustbgpd_evpn::EvpnInstanceId,
    rustbgpd_wire::EthernetSegmentIdentifier,
    rustbgpd_wire::EthernetTagId,
)> {
    let EvpnRoute::MacIp(macip) = &route.route else {
        return None;
    };
    if macip.esi == rustbgpd_wire::EthernetSegmentIdentifier::ZERO
        || active_ead_per_es.contains(&(route.next_hop, macip.esi))
    {
        return None;
    }
    let vni = rustbgpd_evpn::EvpnInstanceId::new(macip.label1.as_vni()).ok()?;
    single_active_index
        .backup_pe(vni, macip.esi, macip.ethernet_tag, route.next_hop)
        .map(|_| (vni, macip.esi, macip.ethernet_tag))
}

fn projected_route_is_quarantined(
    route: &ProjectedEvpnRoute,
    quarantined_macs: &BTreeSet<DuplicateMacKey>,
) -> bool {
    let raw_vni = route.label1.as_vni();
    if raw_vni == 0 {
        return false;
    }
    let Ok(vni) = rustbgpd_evpn::EvpnInstanceId::new(raw_vni) else {
        return false;
    };
    quarantined_macs.contains(&DuplicateMacKey::new(vni, route.mac))
}

/// Translate a projected Type 2 MAC/IP route into an overlay-index
/// resolver input for Type 5 recursion. The caller already applied
/// mass-withdraw and quarantine gates; this helper adds host-IP,
/// local-instance, and self-originated filtering.
fn project_overlay_index(
    route: &ProjectedEvpnRoute,
    instances: &EvpnInstanceTable,
) -> Option<rustbgpd_evpn::ip_vrf::ProjectedOverlayIndexRoute> {
    let host_ip = route.host_ip?;
    let raw_vni = route.label1.as_vni();
    let vni = rustbgpd_evpn::EvpnInstanceId::new(raw_vni).ok()?;
    let local_instance = instances.get(vni)?;
    // ADR-0092 member IRB supports interface-less Type 5 only. Linking a
    // member to an IP-VRF must not also enable GW-IP overlay recursion:
    // receive-side recursion is independent of the origination mode.
    if local_instance.is_vlan_aware_bundle() {
        return None;
    }
    if route.next_hop == local_instance.local_vtep_ip {
        return None;
    }
    Some(rustbgpd_evpn::ip_vrf::ProjectedOverlayIndexRoute {
        vni,
        host_ip,
        mac: route.mac,
        next_hop: route.next_hop,
        mobility_sequence: route.mobility_sequence,
        sticky: route.sticky,
    })
}

/// Type 5 routes by prefix, the preferred one first. PEs use different RDs,
/// so the Loc-RIB can hold several routes for one prefix, but an IP-VRF
/// installs one. The key settles a tie, or hash order would pick.
fn ranked_type5_routes(routes: &[EvpnRibRoute]) -> Vec<&EvpnRibRoute> {
    let mut ranked: Vec<_> = routes
        .iter()
        .filter_map(|route| match &route.route {
            EvpnRoute::IpPrefix(prefix_route) => Some((prefix_route.prefix, route)),
            _ => None,
        })
        .collect();
    ranked.sort_unstable_by(|(prefix_a, a), (prefix_b, b)| {
        prefix_a
            .cmp(prefix_b)
            .then_with(|| rustbgpd_rib::evpn_tiebreak_simple(a, b))
            .then_with(|| a.key().cmp(&b.key()))
    });
    ranked.into_iter().map(|(_, route)| route).collect()
}

/// Translate an `EvpnRibRoute` carrying a Type 5 NLRI into the
/// projection's `ProjectedIpPrefixRoute` shape (Gate 9 slice 6c).
/// Returns `None` for non-Type-5 routes. Pulls the RT list and the
/// optional Router MAC extended community from the route's
/// `ExtendedCommunities` attribute in one pass via the helper on
/// `ProjectedIpPrefixRoute`.
fn project_type5(route: &EvpnRibRoute) -> Option<rustbgpd_evpn::ip_vrf::ProjectedIpPrefixRoute> {
    let EvpnRoute::IpPrefix(prefix_route) = &route.route else {
        return None;
    };
    if !rustbgpd_evpn::vxlan_encapsulation_compatible(&route.attributes) {
        return None;
    }
    let ext_comms: Vec<rustbgpd_wire::ExtendedCommunity> = route
        .attributes
        .iter()
        .find_map(rustbgpd_wire::PathAttribute::extended_communities)
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    let (route_targets, router_mac) =
        rustbgpd_evpn::ip_vrf::ProjectedIpPrefixRoute::extcomms_to_fields(&ext_comms);
    Some(rustbgpd_evpn::ip_vrf::ProjectedIpPrefixRoute {
        rd: prefix_route.rd,
        prefix: prefix_route.prefix,
        next_hop: route.next_hop,
        gateway: prefix_route.gateway,
        esi: prefix_route.esi,
        ethernet_tag: prefix_route.ethernet_tag,
        l3vni: prefix_route.label.as_vni(),
        route_targets,
        router_mac,
    })
}

/// Fold the EAD-per-ES reachability snapshot into a per-`(next-hop, ESI)`
/// single-active map. If ANY EAD-per-ES route for a key advertises
/// single-active, the pair is single-active (OR-fold). This is deterministic
/// across duplicate or transient (e.g. RD-changing) EAD-per-ES rows for the
/// same key, unlike a last-wins `.collect()`.
fn fold_ead_per_es_modes(
    routes: &[EvpnRibRoute],
) -> std::collections::BTreeMap<(std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier), bool>
{
    let mut modes = std::collections::BTreeMap::new();
    for (key, single_active) in routes.iter().filter_map(project_ead_per_es_reachability) {
        let entry = modes.entry(key).or_insert(false);
        *entry = *entry || single_active;
    }
    modes
}

/// Strict (unanimous) `(next-hop, ESI)` mode fold for the RFC 9136 §4.3
/// ESI overlay-index Type 5 **import** decision. A pair is single-active
/// only if EVERY EAD-per-ES signal for it says single-active; any
/// all-active or conflicting (mixed) signal folds to non-single-active,
/// which the Type 5 receive path then drops fail-closed.
///
/// This deliberately differs from [`fold_ead_per_es_modes`]: the OR-fold
/// there is the L2 aliasing-suppression contract ("if anything says
/// single-active, suppress all-active aliasing"), which is the safer L2
/// behavior. An *import* decision must instead bias toward NOT importing
/// on ambiguity, so it must not collapse a conflicting pair to
/// single-active and admit the route (which OR-folding would, e.g. under
/// future Add-Path duplicates).
fn fold_ead_per_es_modes_for_esi_type5_import(
    routes: &[EvpnRibRoute],
) -> std::collections::BTreeMap<
    (std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier),
    rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode,
> {
    let mut modes = std::collections::BTreeMap::new();
    for (key, single_active) in routes.iter().filter_map(project_ead_per_es_reachability) {
        let mode = if single_active {
            rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode::SingleActive
        } else {
            rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode::AllActive
        };
        modes
            .entry(key)
            .and_modify(|existing| {
                use rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode::{
                    AllActive, Conflicting, SingleActive,
                };
                *existing = match (*existing, mode) {
                    (Conflicting, _)
                    | (_, Conflicting)
                    | (SingleActive, AllActive)
                    | (AllActive, SingleActive) => Conflicting,
                    (SingleActive, SingleActive) => SingleActive,
                    (AllActive, AllActive) => AllActive,
                };
            })
            .or_insert(mode);
    }
    modes
}

fn project_ead_per_es_reachability(
    route: &EvpnRibRoute,
) -> Option<(
    (std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier),
    bool,
)> {
    let EvpnRoute::EadPerEs(ead) = &route.route else {
        return None;
    };
    Some((
        (route.next_hop, ead.esi),
        ead_per_es_is_single_active(&route.attributes),
    ))
}

fn ead_per_es_is_single_active(attrs: &[PathAttribute]) -> bool {
    attrs.iter().any(|attr| {
        let Some(ecs) = attr.extended_communities() else {
            return false;
        };
        ecs.iter().copied().any(|ec| {
            ec.as_esi_label()
                .is_some_and(|(single_active, _)| single_active)
        })
    })
}

/// Translate a Type 1 EAD-per-EVI [`EvpnRibRoute`] into the
/// projection's aliasing input shape. Returns `None` for non-EAD
/// routes and for self-originated EAD-per-EVI rows whose next-hop
/// matches one of our local VTEP IPs (we shouldn't surface ourselves
/// as an aliasing alternative). Single-active remote EAD-per-ES rows
/// suppress all-active aliasing ECMP for the same `(next-hop, ESI)`.
fn project_ead_per_evi(
    route: &EvpnRibRoute,
    local_vtep_ips: &std::collections::BTreeSet<std::net::IpAddr>,
    instances: &EvpnInstanceTable,
    ead_per_es_modes: &std::collections::BTreeMap<
        (std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier),
        bool,
    >,
) -> Option<ProjectedEvpnEadPerEvi> {
    let ead = project_ead_per_evi_unfiltered(route, local_vtep_ips, instances)?;
    let single_active = ead_per_es_modes.get(&(route.next_hop, ead.esi)).copied()?;
    if single_active {
        return None;
    }
    Some(ProjectedEvpnEadPerEvi {
        vni: ead.vni,
        esi: ead.esi,
        ethernet_tag: ead.ethernet_tag,
        next_hop: route.next_hop,
    })
}

/// Translate a Type 1 EAD-per-EVI [`EvpnRibRoute`] into the scoped
/// resolver input used by ESI overlay-index Type 5 receive. The row is
/// usable only when it is remote, its label names a configured local
/// L2VNI with a matching Route Target and zero Ethernet Tag, and a matching
/// EAD-per-ES row supplied the ES redundancy mode. Both single-active and
/// all-active rows retain their mode for the Type 5 resolver.
fn project_esi_overlay_ead_per_evi(
    route: &EvpnRibRoute,
    local_vtep_ips: &std::collections::BTreeSet<std::net::IpAddr>,
    instances: &EvpnInstanceTable,
    ead_per_es_modes: &std::collections::BTreeMap<
        (std::net::IpAddr, rustbgpd_wire::EthernetSegmentIdentifier),
        rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode,
    >,
) -> Option<rustbgpd_evpn::ip_vrf::ProjectedEsiOverlayEadPerEvi> {
    let ead = project_ead_per_evi_unfiltered(route, local_vtep_ips, instances)?;
    let l2vni = ead.vni;
    let mode = ead_per_es_modes.get(&(route.next_hop, ead.esi)).copied()?;
    Some(rustbgpd_evpn::ip_vrf::ProjectedEsiOverlayEadPerEvi {
        l2vni,
        esi: ead.esi,
        ethernet_tag: ead.ethernet_tag,
        next_hop: route.next_hop,
        mode,
    })
}

/// Translate a Type 1 EAD-per-EVI [`EvpnRibRoute`] into the ADR-0083
/// single-active eligibility input shape. Unlike
/// [`project_ead_per_evi`], this does NOT filter by EAD-per-ES mode —
/// the `SingleActiveEligibleIndex` build performs the
/// "single-active EAD-per-ES AND EAD-per-EVI" join itself (decision
/// 2's both-route-types rule). Self-originated rows are still
/// filtered: we are never our own backup path. All consumers require a
/// configured VLAN-Based VNI, matching Route Target, and the instance's
/// Ethernet Tag; a bundle member drops every EAD-per-EVI (ADR-0092
/// amendment E).
fn project_ead_per_evi_unfiltered(
    route: &EvpnRibRoute,
    local_vtep_ips: &std::collections::BTreeSet<std::net::IpAddr>,
    instances: &EvpnInstanceTable,
) -> Option<rustbgpd_evpn::AliasEadPerEvi> {
    let EvpnRoute::EadPerEvi(ead) = &route.route else {
        return None;
    };
    if local_vtep_ips.contains(&route.next_hop) {
        return None;
    }
    let vni = rustbgpd_evpn::EvpnInstanceId::new(ead.label.as_vni()).ok()?;
    if instances
        .get(vni)?
        .ead_per_evi_import(ead, &route.attributes)
        != rustbgpd_evpn::EviImport::Accepted
    {
        return None;
    }
    Some(rustbgpd_evpn::AliasEadPerEvi {
        vni,
        esi: ead.esi,
        ethernet_tag: ead.ethernet_tag,
        vtep_ip: route.next_hop,
    })
}

/// Translate a single [`EvpnRibRoute`] into the projection input
/// shape, returning `None` for non-Type-2 routes (Gate 7b L2VNI
/// dataplane only programs MAC/IP entries) and for Type 2 routes
/// that fail local VNI/RT/tag/next-hop import eligibility or the
/// RFC 7432 §8.4 mass-withdraw reachability gate
/// (non-zero ESI without a matching EAD-per-ES from the same
/// origin VTEP next-hop). ADR-0083 slice 3 reinterprets that gate
/// for single-active segments: a Type 2 whose origin VTEP lost its
/// EAD-per-ES STAYS projected iff the segment's single-active
/// eligible set is non-empty (decision 5) — the projection then
/// retargets the entry's one-member group at the derived backup,
/// and the reconcile actor realizes the retarget as one atomic
/// `NLM_F_REPLACE` per `(ESI, EthernetTag)` group with the MAC rows
/// untouched. With no eligible survivor, today's flush applies.
///
/// ADR-0085 decision 5 layers the same-ESI local bias on top: a Type
/// 2 whose `(ESI, VNI)` is bias-eligible — locally attached via an
/// `interface` binding, healthy, not drained, and entitled to forward
/// (all-active always; single-active only as DF) — is dropped from
/// the projection entirely. The local attachment circuit is the
/// correct egress and RFC 7432 §15.1 says same-ES reachability is not
/// mobility, so the route must not usurp the kernel-learned local AC
/// row (the M66 finding). Dropping the projected route removes the
/// remote FDB row, its nexthop-group membership, its MAC-IP neighbor
/// rows (the host's L3 adjacency also resolves on the local AC), and
/// its Type 5 overlay-index resolution — a biased MAC simply does not
/// exist in desired remote state. The bias lifts (route projects
/// again) the moment the segment is drained or unhealthy: the
/// eligibility snapshot then drops the pair and the M66 takeover
/// behavior is the failure path, by design.
fn project_one(
    route: &EvpnRibRoute,
    instances: &EvpnInstanceTable,
    active_ead_per_es: &std::collections::BTreeSet<(
        std::net::IpAddr,
        rustbgpd_wire::EthernetSegmentIdentifier,
    )>,
    single_active_index: &rustbgpd_evpn::SingleActiveEligibleIndex,
    same_esi_bias: &SameEsiBiasTable,
) -> Option<ProjectedEvpnRoute> {
    let EvpnRoute::MacIp(macip) = &route.route else {
        return None;
    };

    let vni = rustbgpd_evpn::EvpnInstanceId::new(macip.label1.as_vni()).ok()?;
    if !instances
        .get(vni)?
        .imports_mac_ip(macip, route.next_hop, &route.attributes)
    {
        return None;
    }

    // ADR-0085 decision 5 same-ESI local bias: an eligible (ESI, VNI)
    // has no remote row regardless
    // of the mass-withdraw / swap-window outcome. ESI=0 (single-homed)
    // can never be eligible; the eligibility table only carries
    // configured, bound segments.
    if macip.esi != rustbgpd_wire::EthernetSegmentIdentifier::ZERO
        && same_esi_bias.is_eligible(macip.esi, vni)
    {
        return None;
    }

    // Mass-withdraw filter: a Type 2 with non-zero ESI is only
    // valid if the originating VTEP also advertises an EAD-per-ES
    // for the same segment. Without that, the segment is
    // unreachable from the peer's side and we shouldn't program
    // the MAC — UNLESS the segment is single-active with a
    // surviving eligible PE, in which case the withdrawal means
    // "swap to the backup", not "flush" (ADR-0083 decision 3).
    // ESI=0 routes (single-homed) bypass the filter.
    if macip.esi != rustbgpd_wire::EthernetSegmentIdentifier::ZERO
        && !active_ead_per_es.contains(&(route.next_hop, macip.esi))
        && single_active_swap_window_key(route, active_ead_per_es, single_active_index).is_none()
    {
        return None;
    }

    let (sticky, mobility_sequence) = extract_mac_mobility(&route.attributes);
    // As in the Loc-RIB, only LLGR strips sticky preference during GR.
    let sticky = sticky && rustbgpd_rib::evpn_stale_rank(route) == 0;
    Some(ProjectedEvpnRoute {
        rd: macip.rd,
        mac: macip.mac,
        host_ip: macip.ip,
        label1: macip.label1,
        next_hop: route.next_hop,
        mobility_sequence,
        sticky,
        esi: macip.esi,
        ethernet_tag: macip.ethernet_tag,
    })
}

/// A received IMET that passed local import but programs no flood row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FloodSkip {
    vni: rustbgpd_evpn::EvpnInstanceId,
    originator: std::net::IpAddr,
    reason: &'static str,
}

type FloodVteps = BTreeMap<rustbgpd_evpn::EvpnInstanceId, BTreeSet<std::net::IpAddr>>;

/// Project received Type 3 IMET routes into per-instance ingress-replication
/// flood lists (RFC 8365 §9: the remote VTEPs BUM traffic is head-end
/// replicated to).
///
/// An IMET contributes its PMSI tunnel endpoint when the PMSI label names a
/// configured VNI that passes the instance's import check (the instance's
/// configured service Ethernet Tag, 0 for a VLAN-based service; matching
/// Route Target; VXLAN-compatible encapsulation). Routes
/// whose next hop or tunnel endpoint is a local VTEP address are our own
/// and never become a flood row. A route that imports but cannot be
/// replicated to (no PMSI, a non-ingress-replication tunnel type, an
/// unusable endpoint) is returned as a [`FloodSkip`] instead; it never
/// affects the BGP session.
fn project_flood_vteps(
    routes: &[EvpnRibRoute],
    instances: &EvpnInstanceTable,
    local_vtep_ips: &BTreeSet<std::net::IpAddr>,
) -> (FloodVteps, BTreeSet<FloodSkip>) {
    let mut flood = FloodVteps::new();
    let mut skips = BTreeSet::new();
    for route in routes {
        let EvpnRoute::Imet(imet) = &route.route else {
            continue;
        };
        if local_vtep_ips.contains(&route.next_hop) || local_vtep_ips.contains(&imet.originator_ip)
        {
            continue;
        }
        let attrs = &route.attributes;
        let Some(pmsi) = attrs.iter().find_map(PathAttribute::pmsi_tunnel) else {
            // Without a PMSI the VNI is unknown: attribute the skip to every
            // instance whose own VNI the route would otherwise import into.
            for instance in instances.iter().filter(|instance| {
                instance.imports_evi(instance.id.as_u32(), imet.ethernet_tag, attrs)
            }) {
                skips.insert(FloodSkip {
                    vni: instance.id,
                    originator: imet.originator_ip,
                    reason: "missing_pmsi_tunnel",
                });
            }
            continue;
        };
        let Ok(vni) = rustbgpd_evpn::EvpnInstanceId::new(pmsi.mpls_label) else {
            continue;
        };
        let Some(instance) = instances.get(vni) else {
            continue;
        };
        if !instance.imports_evi(pmsi.mpls_label, imet.ethernet_tag, attrs) {
            continue;
        }
        let skip = |reason| FloodSkip {
            vni,
            originator: imet.originator_ip,
            reason,
        };
        if pmsi.tunnel_type != rustbgpd_wire::PmsiTunnelType::IngressReplication {
            skips.insert(skip("unsupported_pmsi_tunnel_type"));
            continue;
        }
        let dst = match &pmsi.tunnel_identifier {
            rustbgpd_wire::PmsiTunnelIdentifier::Ipv4(v4) => std::net::IpAddr::V4(*v4),
            rustbgpd_wire::PmsiTunnelIdentifier::Ipv6(v6) => std::net::IpAddr::V6(*v6),
            _ => {
                skips.insert(skip("invalid_pmsi_tunnel_endpoint"));
                continue;
            }
        };
        if local_vtep_ips.contains(&dst) {
            continue;
        }
        // Same rule as a local VTEP address (`EvpnInstance::new`): never
        // replicate toward an unspecified, multicast or loopback endpoint.
        if dst.is_unspecified() || dst.is_multicast() || dst.is_loopback() {
            skips.insert(skip("invalid_pmsi_tunnel_endpoint"));
            continue;
        }
        if dst.is_ipv4() != instance.local_vtep_ip.is_ipv4() {
            skips.insert(skip("address_family_mismatch"));
            continue;
        }
        flood.entry(vni).or_default().insert(dst);
    }
    (flood, skips)
}

/// Extract `(sticky, mobility_sequence)` from path attributes per RFC 7432
/// §7.7 and §15. Returns `(false, None)` if no MAC Mobility extended
/// community is present (the absence is itself meaningful — the projection's
/// tie-break treats `None` as effective sequence 0 behind explicit `Some(0)`).
fn extract_mac_mobility(attrs: &[PathAttribute]) -> (bool, Option<u32>) {
    for attr in attrs {
        let Some(ecs) = attr.extended_communities() else {
            continue;
        };
        for ec in ecs {
            if let Some((sticky, seq)) = ec.as_mac_mobility() {
                return (sticky, Some(seq));
            }
        }
    }
    (false, None)
}

#[derive(Debug, thiserror::Error)]
enum RibQueryError {
    #[error("RIB channel send failed")]
    SendFailed,
    #[error("RIB query reply channel dropped")]
    ReplyDropped,
}

#[cfg(test)]
mod tests {
    use rustbgpd_rib::PeerId;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::Ipv4Addr;

    use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfId};
    use rustbgpd_evpn::{
        BumEnforcementReadiness, BumEnforcementTable, DfRole, EvpnInstance, EvpnInstanceTable,
        FdbNhgDriftCounters, MacAddress, RedundancyMode, RouteDistinguisher, RouteTarget,
    };
    use rustbgpd_evpn_linux::{
        InMemoryDataplane, InstanceProbe, KernelLinkInfo, snapshot::KernelVxlanInfo,
    };
    use rustbgpd_rib::AttrSet;
    use rustbgpd_rib::route::EvpnRibRoute;
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnEadPerEs, EvpnEadPerEvi, EvpnIpPrefixRoute,
        EvpnIpPrefixValue, EvpnMacIp, EvpnRoute, ExtendedCommunity, Ipv4Prefix, MplsLabel,
        PathAttribute,
    };

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::test_support::{evpn_instance, gather_metrics_text, ip as ipa, mac, rd, vni};

    #[cfg(target_os = "linux")]
    #[test]
    fn overrun_counts_as_a_subscription_overrun_not_a_local_mac_drop() {
        let metrics = BgpMetrics::new();
        record_lost_observation(&metrics, "netlink_overrun");
        record_lost_observation(&metrics, "channel_full");
        let text = gather_metrics_text(&metrics);
        for line in [
            "bgp_netlink_subscription_overruns_total{actor=\"evpn\"} 1",
            "evpn_local_observations_dropped_total{reason=\"channel_full\"} 1",
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
        assert!(!text.contains("reason=\"netlink_overrun\""));
    }

    /// Empty single-active index: `project_one`'s ADR-0083 swap arm
    /// never fires, so the mass-withdraw gate behaves exactly as it
    /// did pre-slice-3 (flush) in the tests that pin that baseline.
    fn empty_sa_index() -> rustbgpd_evpn::SingleActiveEligibleIndex {
        rustbgpd_evpn::SingleActiveEligibleIndex::new()
    }

    /// Empty same-ESI bias table: ADR-0085 decision 5 bias never
    /// fires, pinning the pre-bias projection behavior.
    fn no_bias() -> SameEsiBiasTable {
        SameEsiBiasTable::new()
    }

    fn reply_dataplane_query(
        known_generation: Option<u64>,
        reply: tokio::sync::oneshot::Sender<rustbgpd_rib::EvpnDataplaneRoutesResponse>,
        generation: u64,
        routes: Vec<EvpnRibRoute>,
    ) {
        let routes = (known_generation != Some(generation)).then_some(routes);
        let _ = reply.send(rustbgpd_rib::EvpnDataplaneRoutesResponse { generation, routes });
    }

    async fn publish_empty_models(
        rib_tx: &mpsc::Sender<RibUpdate>,
        state: &mut SupervisorIntentState,
    ) -> Result<bool, RibQueryError> {
        let (intent_tx, _intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        publish_dataplane_intent(
            rib_tx,
            &intent_tx,
            Arc::new(EvpnInstanceTable::new()),
            Arc::new(IpVrfTable::new()),
            BumEnforcementTable::new(),
            &BTreeSet::new(),
            &no_bias(),
            &BgpMetrics::new(),
            state,
            &drop_counts_tx,
        )
        .await
    }

    fn local_instance(v: u32, bridge: Option<&str>) -> EvpnInstance {
        evpn_instance(65001, v, v, bridge.map(String::from), false)
    }

    fn local_instance_table(v: u32, bridge: Option<&str>) -> EvpnInstanceTable {
        let mut t = EvpnInstanceTable::new();
        t.insert(local_instance(v, bridge)).unwrap();
        t
    }

    fn local_instance_table_many(instances: &[(u32, Option<&str>)]) -> EvpnInstanceTable {
        let mut t = EvpnInstanceTable::new();
        for (v, bridge) in instances {
            t.insert(local_instance(*v, *bridge)).unwrap();
        }
        t
    }

    fn local_ip_vrf(name: &str, v: u32, table_id: u32) -> IpVrf {
        IpVrf::new(
            name.to_string(),
            IpVrfId::new(v).unwrap(),
            rd(65001, v),
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: v,
            }],
            ipa("10.0.0.1"),
            MacAddress::new([0x02, 0, 0, 0, 0, (v & 0xff) as u8]),
            format!("vrf-{name}"),
            format!("l3vni-{v}"),
            table_id,
        )
        .unwrap()
    }

    fn ip_vrf_table_one(name: &str, v: u32, table_id: u32) -> IpVrfTable {
        let mut t = IpVrfTable::new();
        t.insert(local_ip_vrf(name, v, table_id)).unwrap();
        t
    }

    fn evpn_macip_route(v: u32, m: u8, dst: &str, seq: Option<u32>) -> EvpnRibRoute {
        evpn_macip_route_with_host_ip(v, m, None, dst, seq)
    }

    fn evpn_macip_route_with_host_ip(
        v: u32,
        m: u8,
        host_ip: Option<&str>,
        dst: &str,
        seq: Option<u32>,
    ) -> EvpnRibRoute {
        let macip = EvpnMacIp {
            rd: RouteDistinguisher::ZERO,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress::new([m; 6]),
            ip: host_ip.map(ipa),
            label1: MplsLabel::new(v),
            label2: None,
        };
        let mut attrs = vec![PathAttribute::ExtendedCommunities(vec![
            RouteTarget::TwoOctetAs {
                asn: 65001,
                value: v,
            }
            .to_extended_community(),
        ])];
        if let Some(seq) = seq {
            attrs.push(PathAttribute::ExtendedCommunities(vec![
                ExtendedCommunity::mac_mobility(false, seq),
            ]));
        }
        EvpnRibRoute {
            route: EvpnRoute::MacIp(macip),
            next_hop: ipa(dst),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(attrs),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    fn evpn_ip_prefix_route(
        prefix: &str,
        gateway: &str,
        next_hop: &str,
        l3vni: u32,
    ) -> EvpnRibRoute {
        let (addr, len) = prefix.split_once('/').unwrap();
        let prefix = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            addr.parse::<Ipv4Addr>().unwrap(),
            len.parse().unwrap(),
        ));
        EvpnRibRoute {
            route: EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                rd: RouteDistinguisher::ZERO,
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                prefix,
                gateway: gateway.parse().unwrap(),
                label: MplsLabel::new(l3vni),
            }),
            next_hop: ipa(next_hop),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: l3vni,
                }
                .to_extended_community(),
            ])]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    #[test]
    fn project_type5_preserves_type5_ethernet_tag() {
        let mut route = evpn_ip_prefix_route("10.10.0.0/24", "0.0.0.0", "10.0.0.2", 5000);
        let EvpnRoute::IpPrefix(prefix_route) = &mut route.route else {
            panic!("helper must build a Type 5 route");
        };
        prefix_route.ethernet_tag = EthernetTagId(77);

        let projected = project_type5(&route).expect("Type 5 route projects");

        assert_eq!(projected.ethernet_tag, EthernetTagId(77));
    }

    #[test]
    fn partial_extended_communities_preserve_type5_projection() {
        let canonical = evpn_ip_prefix_route("10.10.0.0/24", "0.0.0.0", "10.0.0.2", 5000);
        let mut partial = canonical.clone();
        let extended_communities = canonical.attributes[0]
            .extended_communities()
            .expect("helper carries route target")
            .to_vec();
        partial.attributes = AttrSet::new(vec![PathAttribute::ExtendedCommunitiesPartial(
            extended_communities,
        )]);

        assert_eq!(project_type5(&partial), project_type5(&canonical));
    }

    fn evpn_ead_per_es_route(
        esi: EthernetSegmentIdentifier,
        next_hop: &str,
        single_active: bool,
    ) -> EvpnRibRoute {
        EvpnRibRoute {
            route: EvpnRoute::EadPerEs(EvpnEadPerEs {
                rd: RouteDistinguisher::ZERO,
                esi,
                ethernet_tag: EthernetTagId::MAX_ET,
                label: MplsLabel::new(123),
            }),
            next_hop: ipa(next_hop),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                ExtendedCommunity::esi_label(single_active, 123),
            ])]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    fn evpn_ead_per_evi_route(
        esi: EthernetSegmentIdentifier,
        ethernet_tag: u32,
        next_hop: &str,
    ) -> EvpnRibRoute {
        evpn_ead_per_evi_route_with_label(esi, ethernet_tag, 100, next_hop)
    }

    fn evpn_ead_per_evi_route_with_label(
        esi: EthernetSegmentIdentifier,
        ethernet_tag: u32,
        label: u32,
        next_hop: &str,
    ) -> EvpnRibRoute {
        EvpnRibRoute {
            route: EvpnRoute::EadPerEvi(EvpnEadPerEvi {
                rd: RouteDistinguisher::ZERO,
                esi,
                ethernet_tag: EthernetTagId(ethernet_tag),
                label: MplsLabel::new(label),
            }),
            next_hop: ipa(next_hop),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: label,
                }
                .to_extended_community(),
            ])]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    fn type5_with_esi_and_router_mac(
        prefix: &str,
        next_hop: &str,
        l3vni: u32,
        esi: EthernetSegmentIdentifier,
        ethernet_tag: u32,
        router_mac: [u8; 6],
    ) -> EvpnRibRoute {
        let mut route = evpn_ip_prefix_route(prefix, "0.0.0.0", next_hop, l3vni);
        let EvpnRoute::IpPrefix(ip_prefix) = &mut route.route else {
            panic!("helper must build Type 5");
        };
        ip_prefix.esi = esi;
        ip_prefix.ethernet_tag = EthernetTagId(ethernet_tag);
        route.attributes = AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
            RouteTarget::TwoOctetAs {
                asn: 65001,
                value: l3vni,
            }
            .to_extended_community(),
            ExtendedCommunity::router_mac(router_mac),
        ])]);
        route
    }

    #[test]
    fn fdb_nhg_drift_report_deltas_feed_metrics() {
        let metrics = BgpMetrics::new();
        record_fdb_nhg_drift_metrics(
            &metrics,
            FdbNhgDriftCounters {
                members_repaired: 2,
                groups_replaced: 3,
                orphans_cleaned: 4,
                drift_disabled: 1,
                single_dst_adopted: 5,
                single_dst_reaped: 6,
                census_deferred: 7,
                l3_fdb_repaired: 8,
            },
        );
        record_fdb_nhg_pending_delete_metrics(
            &metrics,
            &rustbgpd_evpn::FdbNexthopDataplaneStatus {
                pending_delete_count: 5,
                pending_delete_held_count: 3,
                pending_delete_failed_count: 1,
                l3_pending_delete_count: 2,
                l3_pending_delete_held_count: 2,
                l3_pending_delete_failed_count: 0,
                ..Default::default()
            },
        );

        let text = gather_metrics_text(&metrics);
        assert!(text.contains("evpn_fdb_nhg_drift_members_repaired_total 2"));
        assert!(text.contains("evpn_fdb_nhg_drift_groups_replaced_total 3"));
        assert!(text.contains("evpn_fdb_nhg_drift_l3_fdb_repaired_total 8"));
        assert!(text.contains("evpn_fdb_nhg_orphans_cleaned_total 4"));
        assert!(text.contains("evpn_fdb_nhg_drift_disabled_total 1"));
        assert!(text.contains("evpn_fdb_nhg_census_deferred_total 7"));
        assert!(text.contains("evpn_fdb_single_dst_adopted_total 5"));
        assert!(text.contains("evpn_fdb_single_dst_reaped_total 6"));
        assert!(
            text.contains(
                "evpn_fdb_nhg_pending_deletes{layer=\"l2\",reason=\"held_by_reference\"} 3"
            )
        );
        assert!(
            text.contains("evpn_fdb_nhg_pending_deletes{layer=\"l2\",reason=\"delete_failed\"} 1")
        );
        assert!(text.contains("evpn_fdb_nhg_pending_deletes{layer=\"l2\",reason=\"pending\"} 1"));
        assert!(
            text.contains(
                "evpn_fdb_nhg_pending_deletes{layer=\"l3\",reason=\"held_by_reference\"} 2"
            )
        );
        assert!(
            text.contains("evpn_fdb_nhg_pending_deletes{layer=\"l3\",reason=\"delete_failed\"} 0")
        );
        assert!(text.contains("evpn_fdb_nhg_pending_deletes{layer=\"l3\",reason=\"pending\"} 0"));
    }

    #[test]
    fn l3_adoption_report_deltas_feed_metrics() {
        let metrics = BgpMetrics::new();
        record_l3_adoption_metrics(
            &metrics,
            rustbgpd_evpn::L3AdoptionCounters {
                routes_adopted: 1,
                routes_reaped: 2,
                neighbors_adopted: 3,
                neighbors_reaped: 4,
                l3vxlan_fdb_adopted: 5,
                l3vxlan_fdb_reaped: 6,
            },
        );

        let text = gather_metrics_text(&metrics);
        assert!(text.contains("evpn_l3_route_adopted_total 1"));
        assert!(text.contains("evpn_l3_route_reaped_total 2"));
        assert!(text.contains("evpn_l3_neighbor_adopted_total 3"));
        assert!(text.contains("evpn_l3_neighbor_reaped_total 4"));
        assert!(text.contains("evpn_l3vxlan_fdb_adopted_total 5"));
        assert!(text.contains("evpn_l3vxlan_fdb_reaped_total 6"));
    }

    #[test]
    fn l3_install_drop_report_snapshot_feeds_and_clears_metrics() {
        let metrics = BgpMetrics::new();
        let mut previous = BTreeMap::new();

        record_remote_prefix_install_drop_metrics(
            &metrics,
            &mut previous,
            BTreeMap::from([(
                (
                    "vrf1".to_string(),
                    "unsupported_all_active_target_set".to_string(),
                ),
                1,
            )]),
        );

        let text = gather_metrics_text(&metrics);
        assert!(
            text.contains(
                "evpn_ip_vrf_remote_prefix_drops{reason=\"unsupported_all_active_target_set\",vrf=\"vrf1\"} 1"
            ) || text.contains(
                "evpn_ip_vrf_remote_prefix_drops{vrf=\"vrf1\",reason=\"unsupported_all_active_target_set\"} 1"
            ),
            "missing install-drop gauge in metrics text: {text}"
        );

        record_remote_prefix_install_drop_metrics(&metrics, &mut previous, BTreeMap::new());

        let text = gather_metrics_text(&metrics);
        assert!(
            text.contains(
                "evpn_ip_vrf_remote_prefix_drops{reason=\"unsupported_all_active_target_set\",vrf=\"vrf1\"} 0"
            ) || text.contains(
                "evpn_ip_vrf_remote_prefix_drops{vrf=\"vrf1\",reason=\"unsupported_all_active_target_set\"} 0"
            ),
            "stale install-drop gauge should be reset in metrics text: {text}"
        );
    }

    #[tokio::test]
    async fn remote_type5_projection_drop_metrics_track_current_snapshot() {
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(2);
        let _rib_responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnDataplaneRoutes {
                known_generation,
                reply,
            }) = rib_rx.recv().await
            {
                let route = evpn_ip_prefix_route("10.1.0.0/24", "192.0.2.10", "10.0.0.9", 5000);
                reply_dataplane_query(known_generation, reply, 1, vec![route]);
            }
            if let Some(RibUpdate::QueryEvpnDataplaneRoutes {
                known_generation,
                reply,
            }) = rib_rx.recv().await
            {
                reply_dataplane_query(known_generation, reply, 2, vec![]);
            }
        });
        let metrics = BgpMetrics::new();
        let instances = Arc::new(EvpnInstanceTable::new());
        let ip_vrfs = Arc::new(ip_vrf_table_one("blue", 5000, 5000));
        let (intent_tx, _intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (drop_counts_tx, drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let mut state = SupervisorIntentState::default();

        assert!(
            publish_dataplane_intent(
                &rib_tx,
                &intent_tx,
                instances.clone(),
                ip_vrfs.clone(),
                BumEnforcementTable::new(),
                &BTreeSet::new(),
                &no_bias(),
                &metrics,
                &mut state,
                &drop_counts_tx,
            )
            .await
            .unwrap()
        );
        assert_eq!(
            drop_counts_rx
                .borrow()
                .get(&(
                    "blue".to_string(),
                    "overlay_index_no_linked_l2vni".to_string()
                ))
                .copied(),
            Some(1)
        );
        let text = gather_metrics_text(&metrics);
        assert!(
            text.contains(
                "evpn_ip_vrf_remote_prefix_drops{reason=\"overlay_index_no_linked_l2vni\",vrf=\"blue\"} 1"
            ) || text.contains(
                "evpn_ip_vrf_remote_prefix_drops{vrf=\"blue\",reason=\"overlay_index_no_linked_l2vni\"} 1"
            ),
            "missing current drop gauge in metrics text: {text}"
        );

        assert!(
            publish_dataplane_intent(
                &rib_tx,
                &intent_tx,
                instances,
                ip_vrfs,
                BumEnforcementTable::new(),
                &BTreeSet::new(),
                &no_bias(),
                &metrics,
                &mut state,
                &drop_counts_tx,
            )
            .await
            .unwrap()
        );
        assert!(drop_counts_rx.borrow().is_empty());
        let text = gather_metrics_text(&metrics);
        assert!(
            text.contains(
                "evpn_ip_vrf_remote_prefix_drops{reason=\"overlay_index_no_linked_l2vni\",vrf=\"blue\"} 0"
            ) || text.contains(
                "evpn_ip_vrf_remote_prefix_drops{vrf=\"blue\",reason=\"overlay_index_no_linked_l2vni\"} 0"
            ),
            "stale drop gauge should be reset in metrics text: {text}"
        );
    }

    /// ADR-0092 Decision 3 and amendment D: non-zero-tag Type 1/2 routes for
    /// a configured L2VNI and a non-zero-tag Type 5 for a configured IP-VRF
    /// program nothing and each move their drop gauge, which resets once the
    /// routes leave the RIB snapshot.
    #[tokio::test]
    async fn non_zero_tag_projection_drops_track_current_snapshot() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut tagged_t2 = evpn_macip_route(100, 0xaa, "10.0.0.2", None);
        let EvpnRoute::MacIp(macip) = &mut tagged_t2.route else {
            unreachable!()
        };
        macip.ethernet_tag = EthernetTagId(10);
        let snapshot = vec![
            tagged_t2,
            evpn_macip_route(100, 0xbb, "10.0.0.2", None),
            evpn_ead_per_evi_route(esi, 10, "10.0.0.3"),
            type5_with_esi_and_router_mac(
                "10.9.0.0/24",
                "10.0.0.9",
                5000,
                EthernetSegmentIdentifier::ZERO,
                10,
                [2; 6],
            ),
        ];
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(2);
        let _rib_responder = tokio::spawn(async move {
            for (generation, routes) in [(1, snapshot), (2, vec![])] {
                if let Some(RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                }) = rib_rx.recv().await
                {
                    reply_dataplane_query(known_generation, reply, generation, routes);
                }
            }
        });
        let metrics = BgpMetrics::new();
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let ip_vrfs = Arc::new(ip_vrf_table_one("blue", 5000, 5000));
        let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (l2_drop_counts_tx, l2_drop_counts_rx) =
            watch::channel(Arc::new(L2RemoteRouteDropCounts::new()));
        let mut state = SupervisorIntentState {
            l2_drop_counts_tx,
            ..SupervisorIntentState::default()
        };
        for _ in 0..2 {
            assert!(
                publish_dataplane_intent(
                    &rib_tx,
                    &intent_tx,
                    instances.clone(),
                    ip_vrfs.clone(),
                    BumEnforcementTable::new(),
                    &BTreeSet::new(),
                    &no_bias(),
                    &metrics,
                    &mut state,
                    &drop_counts_tx,
                )
                .await
                .unwrap()
            );
            let text = gather_metrics_text(&metrics);
            let intent = intent_rx.borrow().clone();
            if intent.generation == 1 {
                assert!(intent.remote_macs.get(vni(100), mac(0xaa)).is_none());
                assert!(intent.remote_macs.get(vni(100), mac(0xbb)).is_some());
                assert!(intent.remote_ip_prefixes.is_empty());
                assert!(
                    text.contains(
                        "evpn_l2_remote_route_drops{reason=\"ethernet_tag_mismatch\",vni=\"100\"} 2"
                    ),
                    "{text}"
                );
                assert!(
                    text.contains(
                        "evpn_ip_vrf_remote_prefix_drops{reason=\"non_zero_ethernet_tag\",vrf=\"blue\"} 1"
                    ),
                    "{text}"
                );
                // The API status surface reads the same snapshot.
                assert_eq!(
                    **l2_drop_counts_rx.borrow(),
                    BTreeMap::from([((100, "ethernet_tag_mismatch"), 2)])
                );
            } else {
                assert!(
                    text.contains(
                        "evpn_l2_remote_route_drops{reason=\"ethernet_tag_mismatch\",vni=\"100\"} 0"
                    ),
                    "stale L2 drop gauge must reset: {text}"
                );
                assert!(l2_drop_counts_rx.borrow().is_empty());
            }
        }
    }

    fn rr_client_up(
        peer: Ipv4Addr,
        outbound_tx: mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>,
    ) -> RibUpdate {
        RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(std::net::IpAddr::V4(peer)),
            session_id: 0,
            peer_asn: 65000,
            peer_router_id: peer,
            outbound_tx,
            export_policy: None,
            sendable_families: vec![(rustbgpd_wire::Afi::L2Vpn, rustbgpd_wire::Safi::Evpn)],
            is_ebgp: false,
            route_reflector_client: true,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: Vec::new(),
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        }
    }

    async fn next_update(
        rx: &mut mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
        what: &str,
    ) -> rustbgpd_rib::OutboundRouteUpdate {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}: no outbound update within 2s"))
            .expect("outbound channel open")
    }

    /// ADR-0092 amendment D: a route the VTEP drops at projection stays in
    /// Adj-RIB-In and is still reflected when the daemon is also a route
    /// reflector.
    #[tokio::test]
    async fn projection_dropped_non_zero_tag_route_is_still_reflected() {
        use rustbgpd_wire::{AsPath, Origin};
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let rib = tokio::spawn(
            rustbgpd_rib::RibManager::new(
                rib_rx,
                mpsc::channel(1).1,
                None,
                Some(Ipv4Addr::new(10, 0, 0, 100)),
                BgpMetrics::new(),
            )
            .run(),
        );
        let origin = Ipv4Addr::new(10, 0, 0, 2);
        let client = Ipv4Addr::new(10, 0, 0, 3);
        for peer in [origin, client] {
            rib_tx
                .send(RibUpdate::SetPeerExportEncoder {
                    peer: PeerId::from_addr(std::net::IpAddr::V4(peer)),
                    session_id: 0,
                    encoder: Arc::new(crate::test_support::AnyExport),
                })
                .await
                .unwrap();
        }
        let (origin_tx, mut origin_rx) = mpsc::channel(64);
        rib_tx.send(rr_client_up(origin, origin_tx)).await.unwrap();
        assert_eq!(
            next_update(&mut origin_rx, "origin EoR").await.end_of_rib,
            [(rustbgpd_wire::Afi::L2Vpn, rustbgpd_wire::Safi::Evpn)]
        );
        let (client_tx, mut client_rx) = mpsc::channel(64);
        rib_tx.send(rr_client_up(client, client_tx)).await.unwrap();
        assert_eq!(
            next_update(&mut client_rx, "client EoR").await.end_of_rib,
            [(rustbgpd_wire::Afi::L2Vpn, rustbgpd_wire::Safi::Evpn)]
        );

        let mut route = evpn_macip_route(100, 0xaa, "10.0.0.2", None);
        let EvpnRoute::MacIp(macip) = &mut route.route else {
            unreachable!()
        };
        macip.ethernet_tag = EthernetTagId(10);
        macip.rd = rd(65001, 100);
        route.peer = PeerId::from_addr(std::net::IpAddr::V4(origin));
        route.peer_router_id = origin;
        route.origin_type = rustbgpd_rib::route::RouteOrigin::Ibgp;
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.insert(0, PathAttribute::Origin(Origin::Igp));
            attrs.insert(1, PathAttribute::AsPath(AsPath { segments: vec![] }));
            attrs.insert(2, PathAttribute::NextHop(origin));
        });
        let key = route.key();
        rib_tx
            .send(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: PeerId::from_addr(std::net::IpAddr::V4(origin)),
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![route],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();

        // The VTEP projection skips the route but leaves it in the RIB...
        let instances = local_instance_table(100, Some("br100"));
        let tables = build_intent_tables(
            &rib_tx,
            &instances,
            &IpVrfTable::new(),
            &BTreeSet::new(),
            &no_bias(),
        )
        .await
        .unwrap();
        assert!(tables.remote_macs.get(vni(100), mac(0xaa)).is_none());
        assert_eq!(
            tables.l2_remote_route_drops,
            BTreeMap::from([((100, "ethernet_tag_mismatch"), 1)])
        );

        // ...and the reflector still sends it, tag intact, to the other client.
        let update = next_update(&mut client_rx, "reflected route").await;
        assert_eq!(update.evpn_announce.len(), 1);
        assert_eq!(update.evpn_announce[0].key(), key);
        let EvpnRoute::MacIp(reflected) = &update.evpn_announce[0].route else {
            panic!("reflected route must stay a Type 2");
        };
        assert_eq!(reflected.ethernet_tag, EthernetTagId(10));

        drop(rib_tx);
        rib.await.unwrap();
    }

    fn test_dataplane_handle(
        spawn: impl Fn() -> tokio::task::JoinHandle<()>,
    ) -> EvpnDataplaneHandle {
        let initial = Arc::new(local_instance_table(100, Some("br100")));
        EvpnDataplaneHandle {
            supervisor_progress: rustbgpd_evpn_linux::worker_progress::WorkerProgress::default()
                .subscribe(),
            reconciler_progress: rustbgpd_evpn_linux::worker_progress::WorkerProgress::default()
                .subscribe(),
            shutdown: CancellationToken::new(),
            supervisor_join: spawn(),
            actor_join: spawn(),
            local_mac_rx: None,
            local_host_reader: None,
            _report_tx: broadcast::channel(1).0,
            status_reports: None,
            svi_reports: None,
            bum_enforcement_tx: watch::channel(Arc::new(BumEnforcementTable::new())).0,
            same_esi_bias_tx: watch::channel(Arc::new(SameEsiBiasTable::new())).0,
            evpn_instances_tx: watch::channel(initial).0,
            ip_vrfs_tx: watch::channel(Arc::new(IpVrfTable::new())).0,
            remote_prefix_drop_counts_rx: watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()))
                .1,
            l2_remote_route_drop_counts_rx: watch::channel(
                Arc::new(L2RemoteRouteDropCounts::new()),
            )
            .1,
        }
    }

    #[tokio::test]
    async fn handle_replace_evpn_instances_updates_effective_table_watch() {
        let handle = test_dataplane_handle(|| tokio::spawn(async {}));
        let evpn_instances_rx = handle.evpn_instances_tx.subscribe();
        let replacement = Arc::new(local_instance_table_many(&[
            (100, Some("br100")),
            (200, Some("br200")),
        ]));
        assert!(handle.replace_evpn_instances(replacement));
        assert_eq!(evpn_instances_rx.borrow().len(), 2);
        handle.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_wait_is_bounded_when_dataplane_tasks_are_stuck() {
        let handle = test_dataplane_handle(|| tokio::spawn(std::future::pending()));
        let observed = handle.shutdown.clone();
        tokio::time::timeout(Duration::from_secs(11), handle.shutdown())
            .await
            .expect("shutdown must return within its bounded wait when tasks never exit");
        assert!(observed.is_cancelled());
    }

    #[tokio::test]
    async fn old_vtep_gateway_is_not_remote_even_if_only_the_owner_changed() {
        use rustbgpd_rib::LocalEvpnOrigin;
        let (tx, rx) = mpsc::channel(8);
        let (_queries, query_rx) = mpsc::channel(8);
        tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        let mut route = evpn_macip_route(100, 1, "10.0.0.2", None);
        route.peer = PeerId::LOCAL;
        route.origin_type = rustbgpd_rib::route::RouteOrigin::Local;
        let instances = local_instance_table(100, None);
        let mut generation = None;
        for origin in [LocalEvpnOrigin::Api, LocalEvpnOrigin::NativeSvi] {
            let (reply, accepted) = tokio::sync::oneshot::channel();
            tx.send(RibUpdate::InjectEvpn {
                route: route.clone(),
                origin,
                reply,
            })
            .await
            .unwrap();
            accepted.await.unwrap().unwrap();
            let snapshot = query_evpn_dataplane_routes(&tx, None).await.unwrap();
            let rows = snapshot.routes.unwrap();
            let projected = rows.iter().find_map(|row| {
                project_one(
                    row,
                    &instances,
                    &BTreeSet::new(),
                    &empty_sa_index(),
                    &no_bias(),
                )
            });
            assert_eq!(
                projected.map(|r| r.next_hop),
                (origin == LocalEvpnOrigin::Api).then_some(route.next_hop)
            );
            assert_ne!(
                generation,
                Some(snapshot.generation),
                "owner change must invalidate cached intent"
            );
            generation = Some(snapshot.generation);
        }
    }

    #[test]
    fn project_one_picks_macip_with_mobility_seq() {
        let route = evpn_macip_route(100, 1, "10.0.0.2", Some(7));
        // ESI=0 → bypasses the mass-withdraw filter regardless of
        // the active set's contents.
        let active = std::collections::BTreeSet::new();
        let projected = project_one(
            &route,
            &local_instance_table(100, None),
            &active,
            &empty_sa_index(),
            &no_bias(),
        )
        .unwrap();
        assert_eq!(projected.mac.octets(), [1; 6]);
        assert_eq!(projected.next_hop, ipa("10.0.0.2"));
        assert_eq!(projected.mobility_sequence, Some(7));
    }

    #[test]
    fn project_one_drops_non_macip() {
        let imet = EvpnRibRoute {
            route: EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
                rd: RouteDistinguisher::ZERO,
                ethernet_tag: EthernetTagId(0),
                originator_ip: ipa("10.0.0.1"),
            }),
            next_hop: ipa("10.0.0.2"),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(vec![]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        };
        let active = std::collections::BTreeSet::new();
        assert!(
            project_one(
                &imet,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &no_bias()
            )
            .is_none()
        );
    }

    fn evpn_imet_route(
        v: u32,
        originator: &str,
        pmsi: Option<rustbgpd_wire::PmsiTunnel>,
    ) -> EvpnRibRoute {
        let mut attrs = vec![PathAttribute::ExtendedCommunities(vec![
            RouteTarget::TwoOctetAs {
                asn: 65001,
                value: v,
            }
            .to_extended_community(),
        ])];
        attrs.extend(pmsi.map(PathAttribute::PmsiTunnel));
        EvpnRibRoute {
            route: EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
                rd: RouteDistinguisher::ZERO,
                ethernet_tag: EthernetTagId(0),
                originator_ip: ipa(originator),
            }),
            next_hop: ipa(originator),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(attrs),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    fn ir_imet(v: u32, originator: &str) -> EvpnRibRoute {
        evpn_imet_route(
            v,
            originator,
            Some(rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(
                v,
                ipa(originator),
            )),
        )
    }

    fn project_flood(
        routes: &[EvpnRibRoute],
        instances: &EvpnInstanceTable,
    ) -> (FloodVteps, BTreeSet<FloodSkip>) {
        let local: BTreeSet<_> = instances.iter().map(|i| i.local_vtep_ip).collect();
        project_flood_vteps(routes, instances, &local)
    }

    #[test]
    fn imet_flood_projection_lists_each_remote_vtep_once_and_never_self() {
        let instances = local_instance_table_many(&[(100, Some("br100")), (200, Some("br200"))]);
        let mut rd_change = ir_imet(100, "10.0.0.2");
        let EvpnRoute::Imet(imet) = &mut rd_change.route else {
            unreachable!()
        };
        imet.rd = rd(65001, 7);
        let routes = vec![
            ir_imet(100, "10.0.0.2"),
            rd_change,
            ir_imet(100, "10.0.0.3"),
            ir_imet(200, "10.0.0.3"),
            // Our own IMET (local VTEP 10.0.0.1) reflected back.
            ir_imet(100, "10.0.0.1"),
            // Unconfigured VNI.
            ir_imet(300, "10.0.0.4"),
        ];
        let (flood, skips) = project_flood(&routes, &instances);
        assert_eq!(
            flood,
            BTreeMap::from([
                (vni(100), BTreeSet::from([ipa("10.0.0.2"), ipa("10.0.0.3")])),
                (vni(200), BTreeSet::from([ipa("10.0.0.3")])),
            ])
        );
        assert!(skips.is_empty(), "{skips:?}");
    }

    #[test]
    fn imet_flood_projection_requires_instance_import() {
        let instances = local_instance_table(100, Some("br100"));
        let mut wrong_rt = ir_imet(100, "10.0.0.2");
        wrong_rt.attributes = AttrSet::new(
            wrong_rt
                .attributes
                .iter()
                .filter(|attr| attr.pmsi_tunnel().is_some())
                .cloned()
                .chain([PathAttribute::ExtendedCommunities(vec![
                    RouteTarget::TwoOctetAs {
                        asn: 65001,
                        value: 999,
                    }
                    .to_extended_community(),
                ])])
                .collect(),
        );
        let mut tagged = ir_imet(100, "10.0.0.3");
        let EvpnRoute::Imet(imet) = &mut tagged.route else {
            unreachable!()
        };
        imet.ethernet_tag = EthernetTagId(10);
        let (flood, skips) = project_flood(&[wrong_rt, tagged], &instances);
        assert!(flood.is_empty(), "{flood:?}");
        assert!(skips.is_empty(), "{skips:?}");
    }

    #[test]
    fn imet_flood_projection_skips_unusable_pmsi_with_a_reason() {
        let instances = local_instance_table(100, Some("br100"));
        let mut pim = rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(100, ipa("10.0.0.3"));
        pim.tunnel_type = rustbgpd_wire::PmsiTunnelType::PimSsm;
        let routes = vec![
            evpn_imet_route(100, "10.0.0.2", None),
            evpn_imet_route(100, "10.0.0.3", Some(pim)),
            evpn_imet_route(
                100,
                "10.0.0.4",
                Some(rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(
                    100,
                    ipa("2001:db8::4"),
                )),
            ),
            evpn_imet_route(
                100,
                "10.0.0.5",
                Some(rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(
                    100,
                    ipa("0.0.0.0"),
                )),
            ),
            ir_imet(100, "10.0.0.6"),
        ];
        let (flood, skips) = project_flood(&routes, &instances);
        assert_eq!(
            flood,
            BTreeMap::from([(vni(100), BTreeSet::from([ipa("10.0.0.6")]))])
        );
        let reasons: Vec<_> = skips
            .iter()
            .map(|skip| (skip.vni, skip.originator, skip.reason))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (vni(100), ipa("10.0.0.2"), "missing_pmsi_tunnel"),
                (vni(100), ipa("10.0.0.3"), "unsupported_pmsi_tunnel_type"),
                (vni(100), ipa("10.0.0.4"), "address_family_mismatch"),
                (vni(100), ipa("10.0.0.5"), "invalid_pmsi_tunnel_endpoint"),
            ]
        );
    }

    #[test]
    fn imet_flood_projection_rejects_loopback_tunnel_endpoints() {
        let ipv6_instance = |v: u32| {
            EvpnInstance::new(
                vni(v),
                rd(65001, v),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: v,
                }],
                ipa("2001:db8::1"),
                None,
                false,
            )
            .unwrap()
        };
        let mut instances = local_instance_table(100, Some("br100"));
        instances.insert(ipv6_instance(200)).unwrap();
        let loopback_imet = |v: u32, originator: &str, endpoint: &str| {
            evpn_imet_route(
                v,
                originator,
                Some(rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(
                    v,
                    ipa(endpoint),
                )),
            )
        };
        let routes = vec![
            loopback_imet(100, "10.0.0.2", "127.0.0.1"),
            loopback_imet(100, "10.0.0.3", "127.1.2.3"),
            loopback_imet(200, "2001:db8::2", "::1"),
            ir_imet(100, "10.0.0.4"),
            ir_imet(200, "2001:db8::4"),
        ];
        let (flood, skips) = project_flood(&routes, &instances);
        assert_eq!(
            flood,
            BTreeMap::from([
                (vni(100), BTreeSet::from([ipa("10.0.0.4")])),
                (vni(200), BTreeSet::from([ipa("2001:db8::4")])),
            ])
        );
        let reasons: Vec<_> = skips
            .iter()
            .map(|skip| (skip.vni, skip.originator, skip.reason))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (vni(100), ipa("10.0.0.2"), "invalid_pmsi_tunnel_endpoint"),
                (vni(100), ipa("10.0.0.3"), "invalid_pmsi_tunnel_endpoint"),
                (vni(200), ipa("2001:db8::2"), "invalid_pmsi_tunnel_endpoint"),
            ]
        );
    }

    #[test]
    fn intent_tables_carry_imet_flood_list_without_unicast_rows() {
        let instances = local_instance_table(100, Some("br100"));
        let tables = project_intent_tables(
            &[ir_imet(100, "10.0.0.2")],
            &instances,
            &IpVrfTable::new(),
            &BTreeSet::new(),
            &no_bias(),
        );
        assert!(tables.remote_macs.is_empty(), "IMET never yields a MAC row");
        assert_eq!(
            tables.remote_macs.flood_vteps(vni(100)),
            Some(&BTreeSet::from([ipa("10.0.0.2")]))
        );
    }

    #[test]
    fn flood_skip_warnings_fire_once_per_transition() {
        let skip = FloodSkip {
            vni: vni(100),
            originator: ipa("10.0.0.2"),
            reason: "missing_pmsi_tunnel",
        };
        let mut warned = BTreeSet::new();
        warn_flood_skip_transitions(&mut warned, &BTreeSet::from([skip]));
        assert_eq!(warned, BTreeSet::from([skip]));
        warn_flood_skip_transitions(&mut warned, &BTreeSet::new());
        assert!(warned.is_empty(), "cleared skips are forgotten");
    }

    #[test]
    fn project_one_drops_non_zero_esi_macip_without_active_ead_per_es() {
        // RFC 7432 §8.4 mass-withdraw gate: a route whose origin VTEP
        // advertises a Type 2 with non-zero ESI but doesn't claim
        // segment reachability (no current EAD-per-ES from the same
        // origin VTEP for the same ESI) fails the receiver-side
        // reachability precondition and is dropped from projection.
        let esi = EthernetSegmentIdentifier::new([1; 10]);
        let route = evpn_macip_route_with_esi(100, 2, "10.0.0.2", esi);
        // No EAD-per-ES from VTEP 10.0.0.2 for this ESI → filter.
        let empty = std::collections::BTreeSet::new();
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &empty,
                &empty_sa_index(),
                &no_bias()
            )
            .is_none()
        );
        // Same route with the active set populated → route survives.
        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &no_bias()
            )
            .is_some()
        );
        // Different VTEP in the active set doesn't satisfy the gate.
        let mut wrong_vtep = std::collections::BTreeSet::new();
        wrong_vtep.insert((ipa("10.0.0.55"), esi));
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &wrong_vtep,
                &empty_sa_index(),
                &no_bias()
            )
            .is_none()
        );
    }

    #[test]
    fn project_one_mass_withdraw_filter_keys_by_next_hop_not_bgp_peer() {
        // Route-reflector topology regression: two origin VTEPs can
        // arrive through the same BGP session peer. An active EAD-per-ES
        // from VTEP A must not keep VTEP B's Type 2 route alive.
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut from_vtep_a = evpn_macip_route(100, 7, "10.0.0.2", None);
        let mut from_vtep_b = from_vtep_a.clone();
        from_vtep_b.next_hop = ipa("10.0.0.3");

        if let EvpnRoute::MacIp(macip) = &mut from_vtep_a.route {
            macip.esi = esi;
        }
        if let EvpnRoute::MacIp(macip) = &mut from_vtep_b.route {
            macip.esi = esi;
        }

        assert_eq!(
            from_vtep_a.peer, from_vtep_b.peer,
            "test requires both routes to arrive through the same RR peer"
        );

        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));

        assert!(
            project_one(
                &from_vtep_a,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &no_bias()
            )
            .is_some()
        );
        assert!(
            project_one(
                &from_vtep_b,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &no_bias()
            )
            .is_none(),
            "EAD-per-ES from VTEP A must not satisfy VTEP B"
        );
    }

    // ─── ADR-0085 decision 5: the same-ESI local bias ───
    //
    // Each scenario composes the segment actor's pure eligibility
    // builder (`build_same_esi_bias_table_from_roles`) with
    // `project_one` — the two halves of the decision 5 contract. The
    // M66 finding these pin: a peer PE's Type 2 for a MAC on a
    // locally-attached, healthy segment must not usurp the
    // kernel-learned local AC row.

    fn bias_table(
        bound: &[EthernetSegmentIdentifier],
        drained: &[EthernetSegmentIdentifier],
        roles: &[(EthernetSegmentIdentifier, RedundancyMode, u32, DfRole)],
    ) -> SameEsiBiasTable {
        crate::evpn_segment::build_same_esi_bias_table_from_roles(
            &bound.iter().copied().collect(),
            &drained.iter().copied().collect(),
            roles
                .iter()
                .map(|&(esi, mode, v, role)| (esi, mode, vni(v), role)),
        )
    }

    #[test]
    fn all_active_attached_segment_suppresses_the_remote_row() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let route = evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi);
        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));
        // Control: the route passes the mass-withdraw gate and
        // projects without the bias.
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &no_bias()
            )
            .is_some()
        );

        // Locally attached (bound), healthy (not drained), all-active
        // — entitled to forward even as non-DF: suppressed.
        let bias = bias_table(
            &[esi],
            &[],
            &[(esi, RedundancyMode::AllActive, 100, DfRole::NonDf)],
        );
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &bias
            )
            .is_none(),
            "an all-active member with a healthy local AC must not program a remote row"
        );

        // MAC-IP routes follow the same bias: the host's L3 adjacency
        // also resolves on the local AC (RFC 7432 — the MAC is
        // reachable locally; the neighbor entry must not point at the
        // fabric either).
        let mut macip = evpn_macip_route_with_host_ip(100, 1, Some("192.0.2.10"), "10.0.0.2", None);
        if let EvpnRoute::MacIp(inner) = &mut macip.route {
            inner.esi = esi;
        }
        assert!(
            project_one(
                &macip,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &bias
            )
            .is_none(),
            "MAC-IP (neighbor) rows follow the MAC's bias"
        );
    }

    fn peer_sync_routes(esi: EthernetSegmentIdentifier) -> Vec<EvpnRibRoute> {
        vec![
            evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
            evpn_ead_per_es_route(esi, "10.0.0.2", false),
            evpn_ead_per_evi_route(esi, 0, "10.0.0.2"),
        ]
    }

    #[test]
    fn peer_sync_projects_bound_non_df_attachment_without_remote_rows() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut bias = bias_table(
            &[esi],
            &[],
            &[(esi, RedundancyMode::AllActive, 100, DfRole::NonDf)],
        );
        bias.bind_interface(esi, "bond0".into());
        for host_ip in [None, Some(ipa("192.0.2.1"))] {
            for sticky in [false, true] {
                let mut routes = peer_sync_routes(esi);
                if let EvpnRoute::MacIp(route) = &mut routes[0].route {
                    route.ip = host_ip;
                }
                AttrSet::edit(&mut routes[0].attributes, |attrs| {
                    attrs.push(PathAttribute::ExtendedCommunities(vec![
                        ExtendedCommunity::mac_mobility(sticky, 7),
                    ]));
                });
                let tables = project_intent_tables(
                    &routes,
                    &local_instance_table(100, Some("br100")),
                    &IpVrfTable::new(),
                    &BTreeSet::new(),
                    &bias,
                );
                assert!(tables.remote_macs.get(vni(100), mac(1)).is_none());
                assert_eq!(
                    tables.remote_macs.peer_sync_fdb(),
                    &BTreeMap::from([((vni(100), mac(1)), "bond0".into())]),
                    "MAC and MAC/IP, including sticky peers, need local forwarding"
                );
            }
        }
    }

    #[test]
    fn peer_sync_requires_matching_peer_reachability_and_import_scope() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut bias = SameEsiBiasTable::new();
        bias.insert(esi, vni(100));
        bias.bind_interface(esi, "bond0".into());
        for case in [
            "no_type2",
            "no_ead_es",
            "no_ead_evi",
            "other_vtep",
            "wrong_rt",
            "wrong_tag",
            "wrong_ead_rt",
            "wrong_ead_tag",
            "wrong_ead_esi",
            "wrong_ead_vtep",
            "quarantine",
        ] {
            let mut routes = peer_sync_routes(esi);
            let mut quarantined = BTreeSet::new();
            match case {
                "no_type2" => {
                    routes.remove(0);
                }
                "no_ead_es" => {
                    routes.remove(1);
                }
                "no_ead_evi" => {
                    routes.remove(2);
                }
                "other_vtep" => routes[0].next_hop = ipa("10.0.0.3"),
                "wrong_rt" => routes[0].attributes = AttrSet::new(vec![]),
                "wrong_ead_rt" => routes[2].attributes = AttrSet::new(vec![]),
                "wrong_ead_tag" => {
                    if let EvpnRoute::EadPerEvi(route) = &mut routes[2].route {
                        route.ethernet_tag = EthernetTagId(42);
                    }
                }
                "wrong_ead_esi" => {
                    if let EvpnRoute::EadPerEvi(route) = &mut routes[2].route {
                        route.esi = EthernetSegmentIdentifier::new([8; 10]);
                    }
                }
                "wrong_ead_vtep" => routes[2].next_hop = ipa("10.0.0.3"),
                "wrong_tag" => {
                    if let EvpnRoute::MacIp(route) = &mut routes[0].route {
                        route.ethernet_tag = EthernetTagId(42);
                    }
                }
                "quarantine" => {
                    quarantined.insert(DuplicateMacKey::new(vni(100), mac(1)));
                }
                _ => unreachable!(),
            }
            let tables = project_intent_tables(
                &routes,
                &local_instance_table(100, Some("br100")),
                &IpVrfTable::new(),
                &quarantined,
                &bias,
            );
            assert!(tables.remote_macs.peer_sync_fdb().is_empty(), "{case}");
        }
    }

    #[test]
    fn peer_sync_lifts_on_drain_or_es_removal_and_preserves_remote_takeover() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let routes = peer_sync_routes(esi);
        for (bound, drained) in [(vec![esi], vec![esi]), (vec![], vec![])] {
            let mut bias = bias_table(
                &bound,
                &drained,
                &[(esi, RedundancyMode::AllActive, 100, DfRole::NonDf)],
            );
            bias.bind_interface(esi, "bond0".into());
            let tables = project_intent_tables(
                &routes,
                &local_instance_table(100, Some("br100")),
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &bias,
            );
            assert!(tables.remote_macs.peer_sync_fdb().is_empty());
            assert_eq!(
                tables
                    .remote_macs
                    .get(vni(100), mac(1))
                    .unwrap()
                    .remote_vtep_ip,
                ipa("10.0.0.2")
            );
        }
    }

    #[test]
    fn peer_sync_keeps_vlan_scope_and_existing_remote_mobility_winner() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut bias = SameEsiBiasTable::new();
        bias.insert(esi, vni(100));
        bias.bind_interface(esi, "bond0".into());
        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(
                local_instance(100, Some("br100"))
                    .with_bridge_vlan(Some(rustbgpd_evpn::BridgeVlan::new(10).unwrap())),
            )
            .unwrap();
        let mut routes = peer_sync_routes(esi);
        let project = |routes: &[EvpnRibRoute]| {
            project_intent_tables(
                routes,
                &instances,
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &bias,
            )
            .remote_macs
        };
        assert_eq!(project(&routes).peer_sync_fdb().len(), 1);
        routes.push(evpn_macip_route(100, 1, "10.0.0.3", Some(9)));
        let table = project(&routes);
        assert!(table.peer_sync_fdb().is_empty());
        assert_eq!(
            table.get(vni(100), mac(1)).unwrap().remote_vtep_ip,
            ipa("10.0.0.3")
        );
    }

    #[test]
    fn peer_sync_competes_with_remote_mobility_in_either_order() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut bias = SameEsiBiasTable::new();
        bias.insert(esi, vni(100));
        bias.bind_interface(esi, "bond0".into());
        for (peer_sequence, remote_sequence, remote_ip, peer_wins) in [
            (Some(7), Some(6), "10.0.0.3", true),
            (Some(7), Some(8), "10.0.0.3", false),
            (Some(7), Some(7), "10.0.0.3", true),
            (Some(7), Some(7), "10.0.0.1", false),
            (None, Some(0), "10.0.0.3", true),
            (Some(0), None, "10.0.0.1", false),
        ] {
            let mut routes = peer_sync_routes(esi);
            if let Some(sequence) = peer_sequence {
                AttrSet::edit(&mut routes[0].attributes, |attrs| {
                    attrs.push(PathAttribute::ExtendedCommunities(vec![
                        ExtendedCommunity::mac_mobility(false, sequence),
                    ]));
                });
            }
            routes.push(evpn_macip_route(100, 1, remote_ip, remote_sequence));
            // Use a local VTEP distinct from both remote contenders.
            let mut instances = EvpnInstanceTable::new();
            let mut instance = local_instance(100, Some("br100"));
            instance.local_vtep_ip = ipa("10.0.0.9");
            instances.insert(instance).unwrap();
            for reverse in [false, true] {
                if reverse {
                    routes.reverse();
                }
                let table = project_intent_tables(
                    &routes,
                    &instances,
                    &IpVrfTable::new(),
                    &BTreeSet::new(),
                    &bias,
                )
                .remote_macs;
                assert_eq!(
                    table.peer_sync_fdb().contains_key(&(vni(100), mac(1))),
                    peer_wins,
                    "peer={peer_sequence:?} remote={remote_sequence:?} remote_ip={remote_ip} reverse={reverse}"
                );
                if peer_wins {
                    assert!(table.get(vni(100), mac(1)).is_none());
                } else {
                    assert_eq!(
                        table.get(vni(100), mac(1)).unwrap().remote_vtep_ip,
                        ipa(remote_ip)
                    );
                }
            }
        }
    }

    #[test]
    fn single_active_df_suppresses_the_remote_row() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let route = evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi);
        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));

        let bias = bias_table(
            &[esi],
            &[],
            &[(esi, RedundancyMode::SingleActive, 100, DfRole::Df)],
        );
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &bias
            )
            .is_none(),
            "the single-active DF forwards on its own AC; the peer's Type 2 must not usurp it"
        );
        let mut routes = peer_sync_routes(esi);
        routes[1] = evpn_ead_per_es_route(esi, "10.0.0.2", true);
        let tables = project_intent_tables(
            &routes,
            &local_instance_table(100, Some("br100")),
            &IpVrfTable::new(),
            &BTreeSet::new(),
            &bias,
        );
        assert!(tables.remote_macs.get(vni(100), mac(1)).is_none());
        assert!(
            tables.remote_macs.peer_sync_fdb().is_empty(),
            "the single-active DF must allow ordinary local relearning after recovery"
        );
    }

    /// The operator review amendment, pinned by name: a healthy
    /// single-active BACKUP (non-DF) keeps the remote row toward the
    /// active PE. Its own AC is non-forwarding by definition — biasing
    /// there would become a blackhole the moment non-DF all-traffic AC
    /// blocking lands.
    #[test]
    fn single_active_non_df_keeps_the_remote_row() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let route = evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi);
        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));

        let bias = bias_table(
            &[esi],
            &[],
            &[(esi, RedundancyMode::SingleActive, 100, DfRole::NonDf)],
        );
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &bias
            )
            .is_some(),
            "a healthy single-active backup must keep the remote row toward the active PE"
        );
    }

    #[test]
    fn same_esi_bias_lifts_on_drain() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let route = evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi);
        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));

        // Drained (operator or link reason — including the recovery
        // hold-off window): the bias lifts and the remote row programs,
        // the M66 takeover behavior as the designed failure path.
        let bias = bias_table(
            &[esi],
            &[esi],
            &[(esi, RedundancyMode::AllActive, 100, DfRole::Df)],
        );
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &bias
            )
            .is_some(),
            "a drained segment must program remote rows so the peer PE takes over"
        );
    }

    #[test]
    fn unbound_segment_gets_no_bias() {
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let route = evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi);
        let mut active = std::collections::BTreeSet::new();
        active.insert((ipa("10.0.0.2"), esi));

        // No `interface` binding: AC health is unknowable, today's
        // behavior is preserved — the route projects.
        let bias = bias_table(
            &[],
            &[],
            &[(esi, RedundancyMode::AllActive, 100, DfRole::Df)],
        );
        assert!(
            project_one(
                &route,
                &local_instance_table(100, None),
                &active,
                &empty_sa_index(),
                &bias
            )
            .is_some(),
            "unbound segments must keep today's remote-row behavior"
        );
    }

    #[test]
    fn project_ead_per_evi_requires_all_active_ead_per_es_reachability() {
        let esi = EthernetSegmentIdentifier::new([8; 10]);
        let local_vteps = BTreeSet::new();
        let instances = local_instance_table(100, None);
        let ead = evpn_ead_per_evi_route(esi, 0, "10.0.0.2");

        let no_ead_per_es = BTreeMap::new();
        assert!(
            project_ead_per_evi(&ead, &local_vteps, &instances, &no_ead_per_es).is_none(),
            "EAD-per-EVI without EAD-per-ES reachability must not create aliasing input"
        );

        let all_active = BTreeMap::from([((ipa("10.0.0.2"), esi), false)]);
        assert!(
            project_ead_per_evi(&ead, &local_vteps, &instances, &all_active).is_some(),
            "all-active EAD-per-ES reachability allows aliasing input"
        );

        let single_active = BTreeMap::from([((ipa("10.0.0.2"), esi), true)]);
        assert!(
            project_ead_per_evi(&ead, &local_vteps, &instances, &single_active).is_none(),
            "single-active EAD-per-ES reachability must suppress all-active alias ECMP"
        );
    }

    #[test]
    fn project_esi_overlay_ead_per_evi_carries_l2vni_tag_and_mode() {
        use rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode::{AllActive, SingleActive};

        let esi = EthernetSegmentIdentifier::new([8; 10]);
        let local_vteps = BTreeSet::new();
        let instances = local_instance_table(100, Some("br100"));
        let ead = evpn_ead_per_evi_route_with_label(esi, 0, 100, "10.0.0.2");
        let all_active = BTreeMap::from([((ipa("10.0.0.2"), esi), AllActive)]);
        let single_active = BTreeMap::from([((ipa("10.0.0.2"), esi), SingleActive)]);

        let all_active_projected =
            project_esi_overlay_ead_per_evi(&ead, &local_vteps, &instances, &all_active)
                .expect("all-active still feeds the fail-closed Type 5 resolver");
        assert_eq!(all_active_projected.l2vni, vni(100));
        assert_eq!(all_active_projected.ethernet_tag, EthernetTagId(0));
        assert_eq!(all_active_projected.next_hop, ipa("10.0.0.2"));
        assert_eq!(all_active_projected.mode, AllActive);

        let single_active_projected =
            project_esi_overlay_ead_per_evi(&ead, &local_vteps, &instances, &single_active)
                .expect("single-active feeds the import-capable Type 5 resolver");
        assert_eq!(single_active_projected.mode, SingleActive);

        let self_originated = BTreeSet::from([ipa("10.0.0.2")]);
        assert!(
            project_esi_overlay_ead_per_evi(&ead, &self_originated, &instances, &single_active)
                .is_none(),
            "self-originated EAD rows must not become resolver candidates"
        );
        assert!(
            project_esi_overlay_ead_per_evi(
                &ead,
                &local_vteps,
                &EvpnInstanceTable::new(),
                &single_active,
            )
            .is_none(),
            "EAD label must name a configured local L2VNI"
        );
    }

    #[test]
    fn project_ead_per_es_reachability_decodes_single_active_flag() {
        let esi = EthernetSegmentIdentifier::new([9; 10]);
        let all_active = evpn_ead_per_es_route(esi, "10.0.0.2", false);
        let single_active = evpn_ead_per_es_route(esi, "10.0.0.3", true);

        assert_eq!(
            project_ead_per_es_reachability(&all_active),
            Some(((ipa("10.0.0.2"), esi), false))
        );
        assert_eq!(
            project_ead_per_es_reachability(&single_active),
            Some(((ipa("10.0.0.3"), esi), true))
        );
    }

    #[test]
    fn partial_extended_communities_preserve_ead_per_es_mode() {
        let esi = EthernetSegmentIdentifier::new([9; 10]);
        let canonical = evpn_ead_per_es_route(esi, "10.0.0.3", true);
        let mut partial = canonical.clone();
        let extended_communities = canonical.attributes[0]
            .extended_communities()
            .expect("helper carries ESI label")
            .to_vec();
        partial.attributes = AttrSet::new(vec![PathAttribute::ExtendedCommunitiesPartial(
            extended_communities,
        )]);

        assert_eq!(
            project_ead_per_es_reachability(&partial),
            project_ead_per_es_reachability(&canonical)
        );
    }

    #[test]
    fn partial_extended_communities_preserve_mac_mobility_sequence() {
        let mobility = ExtendedCommunity::mac_mobility(true, 42);
        let canonical = [PathAttribute::ExtendedCommunities(vec![mobility])];
        let partial = [PathAttribute::ExtendedCommunitiesPartial(vec![mobility])];

        assert_eq!(extract_mac_mobility(&canonical), (true, Some(42)));
        assert_eq!(
            extract_mac_mobility(&partial),
            extract_mac_mobility(&canonical)
        );
    }

    #[test]
    fn fold_ead_per_es_modes_or_folds_single_active_across_duplicates() {
        // L2 ALIASING-SUPPRESSION contract only. Two EAD-per-ES rows for the
        // SAME (next-hop, ESI): one all-active, one single-active (e.g. a
        // transient RD-changing duplicate). The OR-fold must yield
        // single-active regardless of arrival order, so the receiver
        // deterministically suppresses all-active aliasing ECMP. The RFC 9136
        // §4.3 Type 5 *import* path does NOT use this fold — it uses the strict
        // unanimous fold (see the test below), which fails closed on conflict.
        let esi = EthernetSegmentIdentifier::new([9; 10]);
        let nh = ipa("10.0.0.2");
        let all_active = evpn_ead_per_es_route(esi, "10.0.0.2", false);
        let single_active = evpn_ead_per_es_route(esi, "10.0.0.2", true);

        for routes in [
            vec![all_active.clone(), single_active.clone()],
            vec![single_active, all_active],
        ] {
            let modes = fold_ead_per_es_modes(&routes);
            assert_eq!(
                modes.get(&(nh, esi)),
                Some(&true),
                "single-active must win the (next-hop, ESI) fold"
            );
        }
    }

    #[test]
    fn fold_ead_per_es_modes_for_esi_type5_import_fails_closed_on_conflict() {
        // The Type 5 import fold is the STRICT mirror of the L2 OR-fold above.
        // For the SAME (next-hop, ESI) with conflicting duplicate signals (one
        // all-active, one single-active), it must yield NON-single-active
        // regardless of arrival order, so the Type 5 receive path drops the
        // route fail-closed instead of admitting it (which OR-folding would).
        let esi = EthernetSegmentIdentifier::new([9; 10]);
        let nh = ipa("10.0.0.2");
        let all_active = evpn_ead_per_es_route(esi, "10.0.0.2", false);
        let single_active = evpn_ead_per_es_route(esi, "10.0.0.2", true);

        for routes in [
            vec![all_active.clone(), single_active.clone()],
            vec![single_active.clone(), all_active.clone()],
        ] {
            let modes = fold_ead_per_es_modes_for_esi_type5_import(&routes);
            assert_eq!(
                modes.get(&(nh, esi)),
                Some(&rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode::Conflicting),
                "conflicting signal must stay explicit for Type 5 import"
            );
        }

        // Unanimous single-active still resolves to single-active.
        let unanimous = vec![single_active.clone(), single_active];
        assert_eq!(
            fold_ead_per_es_modes_for_esi_type5_import(&unanimous).get(&(nh, esi)),
            Some(&rustbgpd_evpn::ip_vrf::EsiOverlayRedundancyMode::SingleActive),
            "unanimous single-active must remain single-active"
        );
    }

    #[tokio::test]
    async fn build_intent_tables_filters_quarantined_remote_macs() {
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route(100, 1, "10.0.0.2", Some(7)),
                    evpn_macip_route(100, 2, "10.0.0.3", Some(7)),
                ];
                let _ = reply.send(routes);
            }
        });

        let mut quarantined = BTreeSet::new();
        quarantined.insert(DuplicateMacKey::new(vni(100), mac(1)));

        let tables = build_intent_tables(&rib_tx, &instances, &ip_vrfs, &quarantined, &no_bias())
            .await
            .unwrap();
        assert!(
            tables.remote_macs.get(vni(100), mac(1)).is_none(),
            "quarantined MAC must be excluded from remote-FDB intent"
        );
        assert_eq!(
            tables
                .remote_macs
                .get(vni(100), mac(2))
                .unwrap()
                .remote_vtep_ip,
            ipa("10.0.0.3")
        );
    }

    fn evpn_macip_route_with_esi(
        v: u32,
        m: u8,
        dst: &str,
        esi: EthernetSegmentIdentifier,
    ) -> EvpnRibRoute {
        let mut route = evpn_macip_route(v, m, dst, None);
        if let EvpnRoute::MacIp(macip) = &mut route.route {
            macip.esi = esi;
        }
        route
    }

    #[test]
    fn ead_evi_scope_is_preserved_for_aliases_backups_and_swaps() {
        let instances = local_instance_table_many(&[(100, None), (200, None)]);
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let valid = evpn_ead_per_evi_route(esi, 0, "10.0.0.3");
        let foreign = evpn_ead_per_evi_route_with_label(esi, 0, 200, "10.0.0.3");
        let mut wrong_rt = valid.clone();
        wrong_rt.attributes = foreign.attributes.clone();
        let mut missing_rt = valid.clone();
        missing_rt.attributes = AttrSet::new(vec![]);
        let unsupported_tag = evpn_ead_per_evi_route(esi, 42, "10.0.0.3");
        for (name, candidate, eligible) in [
            (
                "NVGRE only",
                with_encapsulations(valid.clone(), &[9], false),
                false,
            ),
            (
                "MPLS only",
                with_encapsulations(valid.clone(), &[10], true),
                false,
            ),
            (
                "VXLAN shared",
                with_encapsulations(valid.clone(), &[9, 8], true),
                true,
            ),
            ("same EVI", valid, true),
            ("other configured EVI", foreign, false),
            ("wrong RT", wrong_rt, false),
            ("missing RT", missing_rt, false),
            ("unsupported tag", unsupported_tag, false),
        ] {
            for single_active in [false, true] {
                for primary_reachable in [false, true] {
                    let mut routes = vec![
                        evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                        evpn_ead_per_es_route(esi, "10.0.0.3", single_active),
                        candidate.clone(),
                    ];
                    if primary_reachable {
                        routes.push(evpn_ead_per_es_route(esi, "10.0.0.2", single_active));
                    }
                    let tables = project_intent_tables(
                        &routes,
                        &instances,
                        &IpVrfTable::new(),
                        &BTreeSet::new(),
                        &no_bias(),
                    );
                    let entry = tables.remote_macs.get(vni(100), mac(1));
                    let swapped = !primary_reachable && single_active && eligible;
                    assert_eq!(entry.is_some(), primary_reachable || swapped, "{name}");
                    assert_eq!(
                        tables.single_active_backup_active,
                        usize::from(swapped),
                        "{name}"
                    );
                    if let Some(entry) = entry {
                        assert_eq!(
                            entry.remote_vtep_ip,
                            ipa(if swapped { "10.0.0.3" } else { "10.0.0.2" }),
                            "{name}"
                        );
                        assert_eq!(
                            entry.alias_vtep_ips,
                            if !single_active && eligible {
                                vec![ipa("10.0.0.3")]
                            } else {
                                vec![]
                            },
                            "{name}"
                        );
                        assert_eq!(
                            entry.single_active_backup_vtep_ip,
                            (single_active && primary_reachable && eligible)
                                .then(|| ipa("10.0.0.3")),
                            "{name}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ead_evi_scope_counts_each_vni_backup_window() {
        let instances = local_instance_table_many(&[(100, None), (200, None)]);
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let routes = vec![
            evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
            evpn_macip_route_with_esi(200, 1, "10.0.0.2", esi),
            evpn_ead_per_es_route(esi, "10.0.0.3", true),
            evpn_ead_per_es_route(esi, "10.0.0.4", true),
            evpn_ead_per_evi_route_with_label(esi, 0, 100, "10.0.0.3"),
            evpn_ead_per_evi_route_with_label(esi, 0, 200, "10.0.0.4"),
        ];
        let tables = project_intent_tables(
            &routes,
            &instances,
            &IpVrfTable::new(),
            &BTreeSet::new(),
            &no_bias(),
        );
        assert_eq!(tables.single_active_backup_active, 2);
        for (id, peer) in [(100, "10.0.0.3"), (200, "10.0.0.4")] {
            let entry = tables.remote_macs.get(vni(id), mac(1)).unwrap();
            assert_eq!(entry.remote_vtep_ip, ipa(peer));
            assert_eq!(entry.single_active_backup_vtep_ip, None);
        }
    }

    #[test]
    fn ead_evi_scope_gates_esi_overlay_type5_resolution() {
        let instances = local_instance_table_many(&[(100, None), (200, None)]);
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let valid = evpn_ead_per_evi_route(esi, 0, "10.0.0.3");
        let foreign = evpn_ead_per_evi_route_with_label(esi, 0, 200, "10.0.0.3");
        let mut wrong_rt = valid.clone();
        wrong_rt.attributes = foreign.attributes.clone();
        let mut missing_rt = valid.clone();
        missing_rt.attributes = AttrSet::new(vec![]);
        for (name, ead, tag, accepted) in [
            (
                "NVGRE only",
                with_encapsulations(valid.clone(), &[9], false),
                0,
                false,
            ),
            (
                "MPLS only",
                with_encapsulations(valid.clone(), &[10], true),
                0,
                false,
            ),
            (
                "VXLAN shared",
                with_encapsulations(valid.clone(), &[9, 8], true),
                0,
                true,
            ),
            ("same EVI", valid, 0, true),
            ("other configured EVI", foreign, 0, false),
            ("wrong RT", wrong_rt, 0, false),
            ("missing RT", missing_rt, 0, false),
            (
                "unsupported tag",
                evpn_ead_per_evi_route(esi, 42, "10.0.0.3"),
                42,
                false,
            ),
        ] {
            for single_active in [false, true] {
                let routes = vec![
                    ead.clone(),
                    evpn_ead_per_es_route(esi, "10.0.0.3", single_active),
                    type5_with_esi_and_router_mac(
                        "10.58.0.0/24",
                        "10.0.0.9",
                        5000,
                        esi,
                        tag,
                        [2; 6],
                    ),
                ];
                let tables = project_intent_tables(
                    &routes,
                    &instances,
                    &ip_vrfs,
                    &BTreeSet::new(),
                    &no_bias(),
                );
                assert_eq!(
                    tables
                        .remote_ip_prefixes
                        .for_vrf(IpVrfId::new(5000).unwrap())
                        .count(),
                    usize::from(accepted),
                    "{name}"
                );
                assert_eq!(
                    tables.remote_ip_prefixes.drops().is_empty(),
                    accepted,
                    "{name}"
                );
            }
        }
    }

    // ─── ADR-0083 slice 2: single-active projection wiring ───

    #[tokio::test]
    async fn build_intent_tables_single_active_entry_carries_backup_intent() {
        // Two PEs advertise single-active EAD-per-ES + EAD-per-EVI
        // for the segment; the MAC's origin is 10.0.0.2 → the entry
        // must carry the one-member group key (empty alias list) and
        // backup = 10.0.0.3 (lowest non-primary eligible).
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.2", true),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.2"),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        let entry = tables.remote_macs.get(vni(100), mac(1)).unwrap();
        assert_eq!(entry.remote_vtep_ip, ipa("10.0.0.2"));
        assert!(
            entry.alias_vtep_ips.is_empty(),
            "single-active never carries ECMP aliases"
        );
        assert_eq!(entry.alias_group_key, Some((esi, EthernetTagId(0))));
        assert_eq!(entry.single_active_backup_vtep_ip, Some(ipa("10.0.0.3")));
    }

    #[tokio::test]
    async fn build_intent_tables_single_active_sole_pe_keeps_plain_dst_shape() {
        // ADR-0083 decision 1 no-backup fallback: the segment is
        // single-active but only the primary is eligible → de-facto
        // single-homed, no group key, no backup intent.
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.2", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.2"),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        let entry = tables.remote_macs.get(vni(100), mac(1)).unwrap();
        assert_eq!(entry.remote_vtep_ip, ipa("10.0.0.2"));
        assert!(entry.alias_group_key.is_none());
        assert!(entry.single_active_backup_vtep_ip.is_none());
    }

    // ─── ADR-0083 slice 3: the mass-withdraw swap window ───
    //
    // These replace the slice-2 boundary pin
    // `build_intent_tables_single_active_mass_withdraw_still_flushes_slice2`:
    // the EAD-per-ES withdrawal is reinterpreted per decision 3 — with
    // eligible survivors the MAC stays projected, retargeted at the
    // group's backup member; with none, today's flush applies.

    #[tokio::test]
    async fn build_intent_tables_single_active_mass_withdraw_swaps_to_backup() {
        // The MAC's origin VTEP (10.0.0.2) has NO EAD-per-ES — the
        // RFC 7432 §8.2 mass-withdraw condition. Two single-active
        // survivors remain eligible: the entry stays projected with
        // the one-member group retargeted at the lowest survivor
        // (10.0.0.3) and the standby re-derived as the next-lowest
        // (10.0.0.4). MAC rows are untouched downstream — the diff
        // realizes this as one membership REPLACE per group.
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_es_route(esi, "10.0.0.4", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.4"),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        let entry = tables
            .remote_macs
            .get(vni(100), mac(1))
            .expect("withdrawal with survivors must swap, not flush (ADR-0083 decision 3)");
        assert_eq!(
            entry.remote_vtep_ip,
            ipa("10.0.0.3"),
            "group member retargets to the lowest eligible survivor"
        );
        assert_eq!(entry.alias_vtep_ips.len(), 0);
        assert_eq!(entry.alias_group_key, Some((esi, EthernetTagId(0))));
        assert_eq!(
            entry.single_active_backup_vtep_ip,
            Some(ipa("10.0.0.4")),
            "standby re-pins to the next-lowest survivor"
        );
        assert_eq!(
            tables.single_active_backup_active, 1,
            "the backup-window gauge counts this (ESI, EthTag) group"
        );
    }

    #[tokio::test]
    async fn build_intent_tables_single_active_mass_withdraw_no_survivors_flushes() {
        // Eligible set empty after the withdrawal: the existing flush
        // semantics apply (the dataplane's ordered teardown removes
        // MAC rows before the group — never-through-empty).
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi)];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert!(
            tables.remote_macs.get(vni(100), mac(1)).is_none(),
            "no eligible survivor → today's mass-withdraw flush"
        );
        assert_eq!(tables.single_active_backup_active, 0);
    }

    #[tokio::test]
    async fn build_intent_tables_single_active_swap_rejects_unsupported_ethernet_tag() {
        // The low-level aliasing algorithm supports distinct tags, but the
        // local VLAN-based service imports only tag 0, including in a swap.
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let mut tag1_route = evpn_macip_route_with_esi(100, 2, "10.0.0.2", esi);
                if let EvpnRoute::MacIp(macip) = &mut tag1_route.route {
                    macip.ethernet_tag = EthernetTagId(1);
                }
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi), // tag 0
                    tag1_route,                                         // tag 1
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_es_route(esi, "10.0.0.4", true),
                    // Tag 0 survivors: .3 + .4; tag 1 survivor: .4 only.
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.4"),
                    evpn_ead_per_evi_route(esi, 1, "10.0.0.4"),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        let tag0 = tables.remote_macs.get(vni(100), mac(1)).unwrap();
        assert_eq!(tag0.remote_vtep_ip, ipa("10.0.0.3"));
        assert_eq!(tag0.alias_group_key, Some((esi, EthernetTagId(0))));
        assert_eq!(tag0.single_active_backup_vtep_ip, Some(ipa("10.0.0.4")));
        assert!(tables.remote_macs.get(vni(100), mac(2)).is_none());
        assert_eq!(tables.single_active_backup_active, 1);
    }

    #[tokio::test]
    async fn build_intent_tables_swap_window_matches_post_readvertisement() {
        // The desired-state-as-pure-function-of-RIB property (decision
        // 5): the swap-window snapshot (dead PE's MAC routes still in
        // the RIB) and the reconverged snapshot (the new active
        // re-advertised the MAC with itself as next-hop) project the
        // IDENTICAL remote-MAC table — the post-reconverge state is
        // the same whether or not the swap fired.
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(2);
        let _responder = tokio::spawn(async move {
            // Snapshot 1: the window — MAC still from dead 10.0.0.2.
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_es_route(esi, "10.0.0.4", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.4"),
                ];
                let _ = reply.send(routes);
            }
            // Snapshot 2: reconverged — new active 10.0.0.3
            // re-advertised the MAC; the dead PE's route aged out.
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.3", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_es_route(esi, "10.0.0.4", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.4"),
                ];
                let _ = reply.send(routes);
            }
        });

        let window =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        let reconverged =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert_eq!(
            window.remote_macs, reconverged.remote_macs,
            "swap-window and post-readvertisement intents must be identical"
        );
        // The gauge, however, closes with the window.
        assert_eq!(window.single_active_backup_active, 1);
        assert_eq!(reconverged.single_active_backup_active, 0);
    }

    #[tokio::test]
    async fn publish_dataplane_intent_drives_single_active_backup_gauge() {
        // The `evpn_single_active_backup_active` gauge follows the
        // projected window: 1 while the swap-kept route is in the RIB,
        // back to 0 once the new active's re-advertisement replaces it.
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let ip_vrfs = Arc::new(IpVrfTable::new());
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(2);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnDataplaneRoutes {
                known_generation,
                reply,
            }) = rib_rx.recv().await
            {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                ];
                reply_dataplane_query(known_generation, reply, 1, routes);
            }
            if let Some(RibUpdate::QueryEvpnDataplaneRoutes {
                known_generation,
                reply,
            }) = rib_rx.recv().await
            {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.3", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                ];
                reply_dataplane_query(known_generation, reply, 2, routes);
            }
        });
        let metrics = BgpMetrics::new();
        let (intent_tx, _intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let mut state = SupervisorIntentState::default();

        assert!(
            publish_dataplane_intent(
                &rib_tx,
                &intent_tx,
                instances.clone(),
                ip_vrfs.clone(),
                BumEnforcementTable::new(),
                &BTreeSet::new(),
                &no_bias(),
                &metrics,
                &mut state,
                &drop_counts_tx,
            )
            .await
            .unwrap()
        );
        let text = gather_metrics_text(&metrics);
        assert!(
            text.contains("evpn_single_active_backup_active 1"),
            "gauge must show the open backup window: {text}"
        );

        assert!(
            publish_dataplane_intent(
                &rib_tx,
                &intent_tx,
                instances,
                ip_vrfs,
                BumEnforcementTable::new(),
                &BTreeSet::new(),
                &no_bias(),
                &metrics,
                &mut state,
                &drop_counts_tx,
            )
            .await
            .unwrap()
        );
        let text = gather_metrics_text(&metrics);
        assert!(
            text.contains("evpn_single_active_backup_active 0"),
            "gauge must close once the new active re-advertised: {text}"
        );
    }

    #[test]
    fn single_active_report_counters_feed_metrics() {
        let metrics = BgpMetrics::new();
        record_single_active_metrics(
            &metrics,
            rustbgpd_evpn::SingleActiveCounters {
                backup_swaps: 2,
                teardowns: 1,
            },
        );
        let text = gather_metrics_text(&metrics);
        assert!(text.contains("evpn_single_active_backup_swaps_total 2"));
        assert!(text.contains("evpn_single_active_teardowns_total 1"));
    }

    #[tokio::test]
    async fn build_intent_tables_all_active_aliasing_unchanged() {
        // All-active behavior must be bit-identical with the
        // single-active index in the pipeline: ECMP aliases populate,
        // no backup intent.
        let instances = local_instance_table(100, Some("br100"));
        let ip_vrfs = IpVrfTable::new();
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                    evpn_ead_per_es_route(esi, "10.0.0.2", false),
                    evpn_ead_per_es_route(esi, "10.0.0.3", false),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.2"),
                    evpn_ead_per_evi_route(esi, 0, "10.0.0.3"),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        let entry = tables.remote_macs.get(vni(100), mac(1)).unwrap();
        assert_eq!(entry.alias_vtep_ips, vec![ipa("10.0.0.3")]);
        assert_eq!(entry.alias_group_key, Some((esi, EthernetTagId(0))));
        assert!(
            entry.single_active_backup_vtep_ip.is_none(),
            "all-active entries never carry the backup intent"
        );
    }

    #[test]
    fn type2_import_eligibility_gates_fdb_and_gateway_ip_recursion() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let valid =
            evpn_macip_route_with_host_ip(100, 0xaa, Some("192.0.2.10"), "10.0.0.2", Some(9));
        for case in [
            "matching",
            "partial",
            "missing",
            "mismatched",
            "tag",
            "vni",
            "self",
        ] {
            let mut route = valid.clone();
            match case {
                "partial" => {
                    route.attributes =
                        AttrSet::new(vec![PathAttribute::ExtendedCommunitiesPartial(vec![
                            RouteTarget::TwoOctetAs {
                                asn: 65001,
                                value: 999,
                            }
                            .to_extended_community(),
                            RouteTarget::TwoOctetAs {
                                asn: 65001,
                                value: 100,
                            }
                            .to_extended_community(),
                        ])]);
                }
                "missing" => route.attributes = AttrSet::new(vec![]),
                "mismatched" => {
                    route.attributes =
                        AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                            RouteTarget::TwoOctetAs {
                                asn: 65001,
                                value: 999,
                            }
                            .to_extended_community(),
                        ])]);
                }
                "tag" | "vni" => {
                    let EvpnRoute::MacIp(macip) = &mut route.route else {
                        unreachable!()
                    };
                    if case == "tag" {
                        macip.ethernet_tag = EthernetTagId(77);
                    } else {
                        macip.label1 = MplsLabel::new(200);
                    }
                }
                "self" => route.next_hop = ipa("10.0.0.1"),
                _ => {}
            }
            let routes = vec![
                route,
                evpn_ip_prefix_route("10.1.0.0/24", "192.0.2.10", "10.0.0.9", 5000),
            ];
            let retained = routes.clone();
            let tables =
                project_intent_tables(&routes, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias());
            let accepted = matches!(case, "matching" | "partial");
            assert_eq!(
                tables.remote_macs.get(vni(100), mac(0xaa)).is_some(),
                accepted,
                "{case}"
            );
            // Only a route that selects VNI 100 by RT under another tag is a
            // counted drop; other misses are not addressed to this EVI.
            let expected_drops = if case == "tag" {
                BTreeMap::from([((100, "ethernet_tag_mismatch"), 1)])
            } else {
                BTreeMap::new()
            };
            assert_eq!(tables.l2_remote_route_drops, expected_drops, "{case}");
            let entries: Vec<_> = tables
                .remote_ip_prefixes
                .for_vrf(IpVrfId::new(5000).unwrap())
                .collect();
            assert_eq!(entries.len(), usize::from(accepted), "{case}");
            if accepted {
                assert_eq!(entries[0].1.next_hop, ipa("10.0.0.2"));
            }
            for (route, before) in routes.iter().zip(&retained) {
                assert_eq!(route.route, before.route);
                assert_eq!(route.attributes, before.attributes);
                assert_eq!(route.next_hop, before.next_hop);
            }
        }
    }

    fn with_encapsulations(mut route: EvpnRibRoute, types: &[u16], partial: bool) -> EvpnRibRoute {
        AttrSet::edit(&mut route.attributes, |attrs| {
            let ecs = attrs
                .iter_mut()
                .find_map(PathAttribute::extended_communities_mut)
                .unwrap();
            ecs.extend(
                types
                    .iter()
                    .copied()
                    .map(ExtendedCommunity::bgp_encapsulation),
            );
            if partial {
                for attr in attrs {
                    if let PathAttribute::ExtendedCommunities(ecs) = attr {
                        *attr = PathAttribute::ExtendedCommunitiesPartial(std::mem::take(ecs));
                    }
                }
            }
        });
        route
    }

    #[test]
    fn encapsulation_eligibility_gates_type2_and_type5_forwarding() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        for (encapsulations, accepted) in [
            (&[][..], true),
            (&[8][..], true),
            (&[9, 8][..], true),
            (&[9][..], false),
            (&[10][..], false),
            (&[12, 65535][..], false),
        ] {
            for partial in [false, true] {
                for subject in [0, 1] {
                    let mut routes = vec![
                        evpn_macip_route_with_host_ip(
                            100,
                            0xaa,
                            Some("192.0.2.10"),
                            "10.0.0.2",
                            Some(9),
                        ),
                        evpn_ip_prefix_route("10.1.0.0/24", "192.0.2.10", "10.0.0.9", 5000),
                    ];
                    routes[subject] =
                        with_encapsulations(routes[subject].clone(), encapsulations, partial);
                    let retained = routes.clone();
                    let tables = project_intent_tables(
                        &routes,
                        &instances,
                        &ip_vrfs,
                        &BTreeSet::new(),
                        &no_bias(),
                    );
                    assert_eq!(
                        tables.remote_macs.len(),
                        usize::from(subject == 1 || accepted),
                        "route index {subject}: {encapsulations:?}, partial={partial}"
                    );
                    assert_eq!(
                        tables
                            .remote_ip_prefixes
                            .for_vrf(IpVrfId::new(5000).unwrap())
                            .count(),
                        usize::from(accepted),
                        "route index {subject}: {encapsulations:?}, partial={partial}"
                    );
                    for (route, before) in routes.iter().zip(&retained) {
                        assert_eq!(route.attributes, before.attributes);
                        assert_eq!(route.route, before.route);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn build_intent_tables_resolves_overlay_index_type5_through_type2() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_host_ip(
                        100,
                        0xaa,
                        Some("192.0.2.10"),
                        "10.0.0.2",
                        Some(7),
                    ),
                    evpn_ip_prefix_route("10.1.0.0/24", "192.0.2.10", "10.0.0.9", 5000),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert_eq!(tables.remote_ip_prefixes.drops().len(), 0);
        let entries: Vec<_> = tables
            .remote_ip_prefixes
            .for_vrf(IpVrfId::new(5000).unwrap())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.next_hop, ipa("10.0.0.2"));
        assert_eq!(entries[0].1.router_mac, MacAddress::new([0xaa; 6]));
        assert_eq!(
            entries[0].1.kind,
            rustbgpd_evpn::ip_vrf::RemoteIpPrefixKind::Gateway {
                route_via: ipa("192.0.2.10"),
                l2vni: vni(100),
            }
        );
    }

    /// A Type 2 route whose label is not an L2VNI of the IP-VRF gives no VNI
    /// to send to, so the prefix is refused and counted.
    #[tokio::test]
    async fn gateway_without_a_usable_type2_vni_is_refused() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        for label in [0, 101, 5000] {
            let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
            let _responder = tokio::spawn(async move {
                if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                    let _ = reply.send(vec![
                        evpn_macip_route_with_host_ip(
                            label,
                            0xaa,
                            Some("192.0.2.10"),
                            "10.0.0.2",
                            Some(7),
                        ),
                        evpn_ip_prefix_route("10.1.0.0/24", "192.0.2.10", "10.0.0.9", 5000),
                    ]);
                }
            });
            let tables =
                build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                    .await
                    .unwrap();
            assert!(tables.remote_ip_prefixes.is_empty(), "label {label}");
            let drops = tables.remote_ip_prefixes.drops();
            assert_eq!(drops.len(), 1, "label {label}");
            assert_eq!(
                drops[0].reason_label(),
                "unresolved_overlay_index_gateway",
                "label {label}"
            );
        }
    }

    // RFC 9136 §3.1: a sender SHOULD zero the label of an overlay-index
    // Type 5, and the receiver MUST resolve it recursively. Both overlay
    // shapes arrive with label 0 here and resolve under the IP-VRF's L3VNI.
    #[tokio::test]
    async fn build_intent_tables_resolves_label_zero_overlay_index_type5() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let esi = EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 60]);
        let zero_label = |mut route: EvpnRibRoute| {
            let EvpnRoute::IpPrefix(ip_prefix) = &mut route.route else {
                panic!("helper must build Type 5");
            };
            ip_prefix.label = MplsLabel::new(0);
            route
        };
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_macip_route_with_host_ip(
                        100,
                        0xaa,
                        Some("192.0.2.10"),
                        "10.0.0.2",
                        Some(7),
                    ),
                    zero_label(evpn_ip_prefix_route(
                        "10.1.0.0/24",
                        "192.0.2.10",
                        "10.0.0.9",
                        5000,
                    )),
                    evpn_ead_per_es_route(esi, "10.0.0.3", true),
                    evpn_ead_per_evi_route_with_label(esi, 0, 100, "10.0.0.3"),
                    zero_label(type5_with_esi_and_router_mac(
                        "10.60.0.0/24",
                        "10.0.0.9",
                        5000,
                        esi,
                        0,
                        [0x02, 0x60, 0, 0, 0, 1],
                    )),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert_eq!(
            tables.remote_ip_prefixes.drops().len(),
            0,
            "{:?}",
            tables.remote_ip_prefixes.drops()
        );
        let entries: Vec<_> = tables
            .remote_ip_prefixes
            .for_vrf(IpVrfId::new(5000).unwrap())
            .map(|(prefix, entry)| (prefix.to_string(), entry.next_hop, entry.l3vni))
            .collect();
        assert_eq!(
            entries,
            vec![
                ("10.1.0.0/24".to_string(), ipa("10.0.0.2"), 5000),
                ("10.60.0.0/24".to_string(), ipa("10.0.0.3"), 5000),
            ]
        );
    }

    #[tokio::test]
    async fn build_intent_tables_resolves_single_active_esi_overlay_type5_through_ead() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let esi = EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 58]);
        let overlay_mac = [0x02, 0x58, 0, 0, 0, 1];
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_ead_per_es_route(esi, "10.0.0.2", true),
                    evpn_ead_per_evi_route_with_label(esi, 0, 100, "10.0.0.2"),
                    type5_with_esi_and_router_mac(
                        "10.58.0.0/24",
                        "10.0.0.9",
                        5000,
                        esi,
                        0,
                        overlay_mac,
                    ),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert_eq!(tables.remote_ip_prefixes.drops().len(), 0);
        let entries: Vec<_> = tables
            .remote_ip_prefixes
            .for_vrf(IpVrfId::new(5000).unwrap())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.next_hop, ipa("10.0.0.2"));
        assert_eq!(entries[0].1.router_mac, MacAddress::new(overlay_mac));
    }

    #[tokio::test]
    async fn build_intent_tables_imports_all_active_esi_overlay_type5_target_set() {
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let esi = EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 59]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_ead_per_es_route(esi, "10.0.0.2", false),
                    evpn_ead_per_evi_route_with_label(esi, 0, 100, "10.0.0.2"),
                    type5_with_esi_and_router_mac(
                        "10.59.0.0/24",
                        "10.0.0.9",
                        5000,
                        esi,
                        0,
                        [0x02, 0x59, 0, 0, 0, 1],
                    ),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert_eq!(tables.remote_ip_prefixes.drops().len(), 0);
        let entries: Vec<_> = tables
            .remote_ip_prefixes
            .for_vrf(IpVrfId::new(5000).unwrap())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.next_hop, ipa("10.0.0.2"));
        assert_eq!(
            entries[0].1.router_mac,
            MacAddress::new([0x02, 0x59, 0, 0, 0, 1])
        );
        let expected_next_hops = [ipa("10.0.0.2")];
        assert!(matches!(
            &entries[0].1.targets,
            rustbgpd_evpn::ip_vrf::RemoteIpPrefixTargets::AllActive(targets)
                if targets.next_hops() == expected_next_hops
        ));
    }

    #[tokio::test]
    async fn build_intent_tables_drops_conflicting_esi_overlay_type5_fail_closed() {
        // Conflicting duplicate EAD-per-ES signals for the SAME (next-hop, ESI):
        // one single-active, one all-active. The strict Type 5 import fold must
        // collapse this to non-single-active and drop the Type 5 fail-closed.
        // (The L2 OR-fold would instead treat the pair as single-active — this
        // test guards that the import path does NOT inherit that, e.g. under
        // future Add-Path duplicates.)
        let instances = local_instance_table(100, Some("br100"));
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let esi = EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 59]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
        let _responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnRoutes { reply, .. }) = rib_rx.recv().await {
                let routes = vec![
                    evpn_ead_per_es_route(esi, "10.0.0.2", true),
                    evpn_ead_per_es_route(esi, "10.0.0.2", false),
                    evpn_ead_per_evi_route_with_label(esi, 0, 100, "10.0.0.2"),
                    type5_with_esi_and_router_mac(
                        "10.59.0.0/24",
                        "10.0.0.9",
                        5000,
                        esi,
                        0,
                        [0x02, 0x59, 0, 0, 0, 1],
                    ),
                ];
                let _ = reply.send(routes);
            }
        });

        let tables =
            build_intent_tables(&rib_tx, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
                .await
                .unwrap();
        assert!(
            tables.remote_ip_prefixes.is_empty(),
            "conflicting redundancy signals must not import a Type 5 overlay route"
        );
        assert!(matches!(
            tables.remote_ip_prefixes.drops()[0],
            rustbgpd_evpn::ip_vrf::projection::DropReason::UnsupportedAllActiveEsiOverlayIndex {
                ref vrf,
                candidates: 1,
                ..
            } if vrf == "blue"
        ));
    }

    #[test]
    fn extract_seq_returns_none_without_extcomm() {
        let attrs: Vec<PathAttribute> = vec![];
        assert_eq!(extract_mac_mobility(&attrs), (false, None));
    }

    #[test]
    fn adoption_reap_deferral_override_parses_valid_seconds() {
        assert_eq!(
            adoption_reap_deferral_override(Some("5")),
            Some(Duration::from_secs(5))
        );
        // Zero is meaningful (reap on the first eligible pass), not
        // "unset" — the reconcile actor's tests rely on a zero
        // deferral, so the escape hatch must be able to express it.
        assert_eq!(
            adoption_reap_deferral_override(Some("0")),
            Some(Duration::from_secs(0))
        );
        // Surrounding whitespace is tolerated, matching the
        // RUSTBGPD_WORKER_THREADS precedent.
        assert_eq!(
            adoption_reap_deferral_override(Some(" 500 ")),
            Some(Duration::from_secs(500))
        );
    }

    #[test]
    fn adoption_reap_deferral_override_rejects_invalid_and_unset() {
        assert_eq!(adoption_reap_deferral_override(None), None);
        assert_eq!(adoption_reap_deferral_override(Some("")), None);
        assert_eq!(adoption_reap_deferral_override(Some("abc")), None);
        assert_eq!(adoption_reap_deferral_override(Some("-1")), None);
        assert_eq!(adoption_reap_deferral_override(Some("5s")), None);
        assert_eq!(adoption_reap_deferral_override(Some("1.5")), None);
    }

    #[tokio::test]
    async fn spawn_returns_none_for_empty_instance_table() {
        let instances = Arc::new(EvpnInstanceTable::new());
        let ip_vrfs = Arc::new(IpVrfTable::new());
        let managed_netdevs = Arc::new(ManagedNetdevTable::new());
        let (rib_tx, _rib_rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let (_, duplicate_mac_quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let h = spawn_with_quarantine(
            SupervisorConfig::default(),
            &instances,
            &ip_vrfs,
            &managed_netdevs,
            rib_tx,
            BgpMetrics::new(),
            shutdown,
            duplicate_mac_quarantine_rx,
        )
        .await;
        assert!(h.is_none(), "RR-only path should not spawn the actor");
    }

    #[tokio::test]
    async fn supervisor_publishes_intent_built_from_rib_query() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
        let shutdown = CancellationToken::new();

        // Stub RIB responder: answer the first dataplane query with a fake
        // MacIp route; later equal-token polls avoid materialization. The
        // supervisor's event subscription is ignored (reply dropped →
        // poll-only).
        let _rib_responder = tokio::spawn({
            let route = evpn_macip_route(100, 1, "10.0.0.2", Some(3));
            async move {
                while let Some(msg) = rib_rx.recv().await {
                    if let RibUpdate::QueryEvpnDataplaneRoutes {
                        known_generation,
                        reply,
                    } = msg
                    {
                        reply_dataplane_query(known_generation, reply, 1, vec![route.clone()]);
                    }
                }
            }
        });

        let dp = InMemoryDataplane::new();
        let dp_handle = dp.handle();
        dp_handle.set_probe(vni(100), InstanceProbe::Ready);

        let cfg = SupervisorConfig {
            poll_interval: Duration::from_millis(20),
            actor_config: ReconcileActorConfig::for_tests(),
        };
        let ip_vrfs = Arc::new(IpVrfTable::new());
        let managed_netdevs = Arc::new(ManagedNetdevTable::new());
        let h = spawn_with_dataplane(
            cfg,
            EvpnDataplaneTables {
                instances: &instances,
                ip_vrfs: &ip_vrfs,
                managed_netdevs: &managed_netdevs,
            },
            rib_tx,
            &BgpMetrics::new(),
            shutdown.clone(),
            dp,
        );

        // Wait for the supervisor's first tick + actor reconcile to
        // populate the kernel snapshot with the projected MAC.
        for _ in 0..50 {
            if dp_handle.kernel_has_fdb(vni(100), MacAddress::new([1; 6])) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            dp_handle.kernel_has_fdb(vni(100), MacAddress::new([1; 6])),
            "supervisor never produced a successful reconcile"
        );

        h.shutdown().await;
        assert!(
            !dp_handle.kernel_has_fdb(vni(100), MacAddress::new([1; 6])),
            "shutdown must drain the owned remote FDB row before returning"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one ordered regression keeps worker startup, held query, forwarded report, recovery and closure visible"
    )]
    async fn wedged_intent_worker_fails_dataplane_probe_while_core_and_kernel_progress() {
        use crate::metrics_server::{
            DataplaneWorkerProbe,
            tests::{request, start_server_with_dataplane},
        };
        use rustbgpd_api::{health_probe::CoreReadinessProbe, peer_types::PeerManagerCommand};

        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let ip_vrfs = Arc::new(IpVrfTable::new());
        let managed_netdevs = Arc::new(ManagedNetdevTable::new());
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        let (queries_tx, mut queries_rx) = mpsc::unbounded_channel();
        let rib = tokio::spawn(async move {
            while let Some(message) = rib_rx.recv().await {
                match message {
                    RibUpdate::QueryEvpnDataplaneRoutes {
                        known_generation,
                        reply,
                    } => {
                        queries_tx.send((known_generation, reply)).unwrap();
                    }
                    RibUpdate::QueryLocRibCount { reply } => {
                        let _ = reply.send(0);
                    }
                    _ => {}
                }
            }
        });
        let (peer_tx, mut peer_rx) = mpsc::channel(1);
        let peer = tokio::spawn(async move {
            while let Some(PeerManagerCommand::Ping { reply }) = peer_rx.recv().await {
                let _ = reply.send(());
            }
        });
        let cfg = SupervisorConfig {
            actor_config: ReconcileActorConfig {
                coalesce_window: Duration::ZERO,
                ..ReconcileActorConfig::production()
            },
            ..SupervisorConfig::default()
        };
        let mut handle = spawn_with_dataplane(
            cfg,
            EvpnDataplaneTables {
                instances: &instances,
                ip_vrfs: &ip_vrfs,
                managed_netdevs: &managed_netdevs,
            },
            rib_tx.clone(),
            &BgpMetrics::new(),
            CancellationToken::new(),
            InMemoryDataplane::new(),
        );
        let mut producer = handle.supervisor_progress.clone();
        let mut kernel = handle.reconciler_progress.clone();
        let mut reports = handle.status_reports.take().unwrap();
        assert!(!producer.borrow().initialized);
        let (known, first_reply) = queries_rx.recv().await.unwrap();
        reply_dataplane_query(known, first_reply, 1, Vec::new());
        producer.wait_for(|state| state.initialized).await.unwrap();
        kernel.wait_for(|state| state.initialized).await.unwrap();
        let initial_report = loop {
            let report = reports.recv().await.unwrap();
            if report.intent_generation == 1 {
                break report;
            }
        };
        let addr = start_server_with_dataplane(
            CoreReadinessProbe::new(peer_tx, rib_tx),
            Some(vec![
                DataplaneWorkerProbe {
                    name: "evpn intent",
                    progress: Some(producer.clone()),
                    freshness: cfg.poll_interval * 2,
                },
                DataplaneWorkerProbe {
                    name: "evpn kernel",
                    progress: Some(kernel.clone()),
                    freshness: cfg.actor_config.periodic_dump * 2,
                },
            ]),
        )
        .await;
        assert!(
            request(addr, "/dp-readyz")
                .await
                .starts_with("HTTP/1.1 200")
        );

        // The next actual producer query is admitted but its reply is held.
        // Core RIB queries continue to be answered by the same responder.
        tokio::time::pause();
        tokio::time::advance(cfg.poll_interval).await;
        tokio::time::resume();
        let (known, held_reply) = queries_rx.recv().await.unwrap();
        let producer_checkpoint = producer.borrow().observed_at;
        kernel.borrow_and_update();
        tokio::time::pause();
        tokio::time::advance(cfg.actor_config.periodic_dump + Duration::from_secs(1)).await;
        tokio::time::resume();
        kernel.changed().await.unwrap();
        // The real forwarder publishes another report for the cached intent.
        // Its fresh delivery must not stand in for producer progress.
        let report = reports.recv().await.unwrap();
        assert_eq!(report.intent_generation, initial_report.intent_generation);
        assert!(report.reconcile_generation > initial_report.reconcile_generation);
        assert!(kernel.borrow().observed_at > producer_checkpoint);
        assert_eq!(producer.borrow().observed_at, producer_checkpoint);
        let response = request(addr, "/dp-readyz").await;
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(
            response.ends_with("evpn intent stale progress\n"),
            "{response}"
        );
        assert!(request(addr, "/readyz").await.starts_with("HTTP/1.1 200"));

        reply_dataplane_query(known, held_reply, 1, Vec::new());
        producer
            .wait_for(|state| state.observed_at > producer_checkpoint)
            .await
            .unwrap();
        assert!(
            request(addr, "/dp-readyz")
                .await
                .starts_with("HTTP/1.1 200")
        );
        // A due poll may have started while the first reply was held.
        while let Ok((known, reply)) = queries_rx.try_recv() {
            reply_dataplane_query(known, reply, 1, Vec::new());
        }
        handle.supervisor_join.abort();
        handle.actor_join.abort();
        handle.shutdown().await;
        assert!(producer.has_changed().is_err());
        assert!(kernel.has_changed().is_err());
        let response = request(addr, "/dp-readyz").await;
        assert!(response.starts_with("HTTP/1.1 503"));
        assert!(response.ends_with("evpn intent closed\n"));
        rib.abort();
        peer.abort();
    }

    #[tokio::test]
    async fn invalidated_generation_stays_none_across_send_and_reply_failure() {
        let mut state = SupervisorIntentState {
            evpn_dataplane_generation: Some(41),
            ..SupervisorIntentState::default()
        };
        state.invalidate_evpn_dataplane_snapshot();

        let (send_failed_tx, send_failed_rx) = mpsc::channel(1);
        drop(send_failed_rx);
        assert!(matches!(
            publish_empty_models(&send_failed_tx, &mut state).await,
            Err(RibQueryError::SendFailed)
        ));
        assert_eq!(state.evpn_dataplane_generation, None);

        let (reply_failed_tx, mut reply_failed_rx) = mpsc::channel(1);
        let responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnDataplaneRoutes { reply, .. }) =
                reply_failed_rx.recv().await
            {
                drop(reply);
            }
        });
        assert!(matches!(
            publish_empty_models(&reply_failed_tx, &mut state).await,
            Err(RibQueryError::ReplyDropped)
        ));
        responder.await.unwrap();
        assert_eq!(state.evpn_dataplane_generation, None);

        let (success_tx, mut success_rx) = mpsc::channel(1);
        let responder = tokio::spawn(async move {
            if let Some(RibUpdate::QueryEvpnDataplaneRoutes {
                known_generation,
                reply,
            }) = success_rx.recv().await
            {
                assert_eq!(known_generation, None);
                reply_dataplane_query(known_generation, reply, 42, vec![]);
            }
        });
        assert!(publish_empty_models(&success_tx, &mut state).await.unwrap());
        responder.await.unwrap();
        assert_eq!(state.evpn_dataplane_generation, Some(42));
    }

    /// The daemon awaits other startup work between spawning the dataplane and
    /// starting the report consumers. The first pass can finish in between, and
    /// with nothing left to do the next one is a whole periodic dump away.
    #[tokio::test(start_paused = true)]
    async fn first_report_reaches_a_consumer_that_starts_after_it() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let ip_vrfs = Arc::new(IpVrfTable::new());
        let managed_netdevs = Arc::new(ManagedNetdevTable::new());
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    reply_dataplane_query(known_generation, reply, 1, vec![]);
                }
            }
        });
        let cfg = SupervisorConfig::default();
        let mut handle = spawn_with_dataplane(
            cfg,
            EvpnDataplaneTables {
                instances: &instances,
                ip_vrfs: &ip_vrfs,
                managed_netdevs: &managed_netdevs,
            },
            rib_tx,
            &BgpMetrics::new(),
            CancellationToken::new(),
            InMemoryDataplane::new(),
        );

        // One consumer sees the report for the configured instance first.
        let mut early = handle.svi_reports.take().unwrap();
        while early.recv().await.unwrap().intent_generation == 0 {}

        let mut late = handle.status_reports.take().unwrap();
        let seen = tokio::time::timeout(cfg.actor_config.periodic_dump / 2, async {
            loop {
                let report = late.recv().await.unwrap();
                if !report.instance_status.is_empty() {
                    break report;
                }
            }
        })
        .await
        .expect("the instance status must not wait for the periodic dump");
        assert_eq!(seen.instance_status[0].vni, vni(100));
    }

    #[tokio::test]
    async fn supervisor_republishes_when_bum_enforcement_changes() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
        let shutdown = CancellationToken::new();
        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    reply_dataplane_query(known_generation, reply, 1, vec![]);
                }
            }
        });

        let dp = InMemoryDataplane::new();
        let dp_handle = dp.handle();
        dp_handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut links = BTreeMap::new();
        links.insert(
            "br100".to_string(),
            KernelLinkInfo {
                bridge_name: "br100".to_string(),
                vlan_filtering: false,
                vxlan: Some(KernelVxlanInfo {
                    ifindex: 200,
                    up: true,
                    vni: 100,
                    local_ip: ipa("10.0.0.1"),
                    learning_disabled: Some(true),
                }),
                ce_port_ifindexes: vec![10],
                ..KernelLinkInfo::default()
            },
        );
        dp_handle.set_links(links);

        let cfg = SupervisorConfig {
            poll_interval: Duration::from_mins(1),
            actor_config: ReconcileActorConfig::for_tests(),
        };
        let ip_vrfs = Arc::new(IpVrfTable::new());
        let managed_netdevs = Arc::new(ManagedNetdevTable::new());
        let mut h = spawn_with_dataplane(
            cfg,
            EvpnDataplaneTables {
                instances: &instances,
                ip_vrfs: &ip_vrfs,
                managed_netdevs: &managed_netdevs,
            },
            rib_tx,
            &BgpMetrics::new(),
            shutdown.clone(),
            dp,
        );
        let mut reports = h.status_reports.take().unwrap();

        let mut table = BumEnforcementTable::new();
        let esi = EthernetSegmentIdentifier::new([3; 10]);
        table.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
        h.bum_enforcement_sender()
            .send(Arc::new(table))
            .expect("supervisor is alive");

        let mut seen = None;
        for _ in 0..20 {
            let report = tokio::time::timeout(Duration::from_millis(100), reports.recv())
                .await
                .expect("report timeout")
                .expect("report channel open");
            if !report.bum_enforcement.is_empty() {
                seen = Some(report);
                break;
            }
        }
        let report = seen.expect("BUM enforcement report never arrived");
        assert_eq!(report.bum_enforcement[0].esi, esi);
        assert_eq!(report.bum_enforcement[0].role, DfRole::NonDf);
        assert_eq!(
            report.bum_enforcement[0].readiness,
            BumEnforcementReadiness::Ready
        );

        h.shutdown().await;
    }

    /// The supervisor must NOT bump the intent generation on every
    /// poll when the projected `RemoteMacTable` is unchanged. The
    /// reconcile actor uses the generation to clear permanent-
    /// failure suppression; bumping every 5 s would let an `EPERM` /
    /// `EOPNOTSUPP` keep retrying indefinitely.
    #[tokio::test]
    async fn supervisor_does_not_bump_generation_on_stable_table() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();

        // Stub RIB responder: every changed-generation dataplane query returns
        // the same single route; equal-token polls return no rows.
        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    let route = evpn_macip_route(100, 1, "10.0.0.2", Some(1));
                    reply_dataplane_query(known_generation, reply, 1, vec![route]);
                }
            }
        });

        // Use the watch directly so we can count actual sends. The
        // actor isn't spawned for this test — we only validate the
        // supervisor's deduplication logic.
        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let supervisor_shutdown = shutdown.clone();
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_millis(15),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        // Let the supervisor poll several times. Watch only fires
        // `changed()` when the value is replaced, so we count
        // changed-events.
        let mut observed_generations: Vec<u64> = Vec::new();
        // Capture the cold-start (gen=0).
        observed_generations.push(intent_rx.borrow().generation);
        for _ in 0..6 {
            if tokio::time::timeout(Duration::from_millis(80), intent_rx.changed())
                .await
                .is_ok()
            {
                let g = intent_rx.borrow_and_update().generation;
                if observed_generations.last().is_none_or(|&prev| prev != g) {
                    observed_generations.push(g);
                }
            }
        }

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;

        // We expect at most: gen=0 (cold-start) + gen=1 (first
        // publish on stable table). A second publish would mean the
        // supervisor bumped generation despite an unchanged table.
        assert!(
            observed_generations.len() <= 2,
            "supervisor bumped generation on stable table: {observed_generations:?}"
        );
    }

    #[tokio::test]
    async fn periodic_poll_recovers_a_relevant_generation_without_an_event() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();
        let rib_generation = Arc::new(AtomicUsize::new(1));
        let responder_generation = rib_generation.clone();
        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    let generation = responder_generation.load(Ordering::SeqCst) as u64;
                    let mut routes = vec![evpn_macip_route(100, 1, "10.0.0.2", Some(1))];
                    if generation > 1 {
                        routes.push(evpn_macip_route(100, 2, "10.0.0.3", Some(1)));
                    }
                    reply_dataplane_query(known_generation, reply, generation, routes);
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_millis(20),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            shutdown.clone(),
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(300), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(
            intent_rx
                .borrow_and_update()
                .remote_macs
                .get(vni(100), mac(1))
                .is_some()
        );

        // No event is sent. The periodic equality probe must observe the new
        // actor generation and materialize the changed snapshot.
        rib_generation.store(2, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_millis(300), intent_rx.changed())
            .await
            .expect("periodic poll must recover a missed relevant event")
            .unwrap();
        assert!(
            intent_rx
                .borrow_and_update()
                .remote_macs
                .get(vni(100), mac(2))
                .is_some()
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    #[tokio::test]
    async fn supervisor_reprojects_on_runtime_instance_table_change() {
        let initial_instances = Arc::new(local_instance_table(100, Some("br100")));
        let expanded_instances = Arc::new(local_instance_table_many(&[
            (100, Some("br100")),
            (200, Some("br200")),
        ]));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();

        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    let routes = vec![
                        evpn_macip_route(100, 1, "10.0.0.2", Some(1)),
                        evpn_macip_route(200, 2, "10.0.0.3", Some(1)),
                    ];
                    reply_dataplane_query(known_generation, reply, 1, routes);
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (instances_tx, instances_rx) = watch::channel(initial_instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let supervisor_shutdown = shutdown.clone();
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let initial = intent_rx.borrow_and_update().clone();
        assert!(initial.remote_macs.get(vni(100), mac(1)).is_some());
        assert!(
            initial.remote_macs.get(vni(200), mac(2)).is_none(),
            "VNI 200 must be filtered before the effective table update"
        );

        instances_tx.send_replace(expanded_instances);
        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let updated = intent_rx.borrow_and_update().clone();
        assert!(updated.generation > initial.generation);
        assert_eq!(updated.instances.len(), 2);
        assert!(
            updated.remote_macs.get(vni(200), mac(2)).is_some(),
            "runtime table update should re-project before the next long poll"
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    #[tokio::test]
    async fn supervisor_republishes_on_runtime_ip_vrf_table_change() {
        let instances = Arc::new(EvpnInstanceTable::new());
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();

        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    reply_dataplane_query(known_generation, reply, 1, vec![]);
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let supervisor_shutdown = shutdown.clone();
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let initial = intent_rx.borrow_and_update().clone();
        assert!(initial.ip_vrfs.is_empty());

        ip_vrfs_tx.send_replace(Arc::new(ip_vrf_table_one("blue", 100, 1000)));
        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let updated = intent_rx.borrow_and_update().clone();
        assert!(updated.generation > initial.generation);
        assert_eq!(updated.ip_vrfs.len(), 1);
        assert!(
            updated.remote_ip_prefixes.is_empty(),
            "stable empty RIB should still republish the changed IP-VRF table"
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    #[tokio::test]
    async fn supervisor_bum_enforcement_change_uses_cached_projection() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();

        let _rib_responder = tokio::spawn(async move {
            // Skip the event subscription (reply dropped → poll-only),
            // answer exactly one query, then drop the receiver. A BUM
            // update must republish cached route projection instead
            // of depending on another RIB query.
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    reply_dataplane_query(
                        known_generation,
                        reply,
                        1,
                        vec![evpn_macip_route(100, 1, "10.0.0.2", Some(1))],
                    );
                    break;
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let supervisor_shutdown = shutdown.clone();
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let initial = intent_rx.borrow_and_update().clone();
        assert!(initial.remote_macs.get(vni(100), mac(1)).is_some());

        let mut table = BumEnforcementTable::new();
        let esi = EthernetSegmentIdentifier::new([9; 10]);
        table.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
        bum_tx.send_replace(Arc::new(table));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let updated = intent_rx.borrow_and_update().clone();
        assert!(updated.generation > initial.generation);
        assert!(updated.remote_macs.get(vni(100), mac(1)).is_some());
        assert_eq!(
            updated
                .bum_enforcement
                .get(esi, vni(100))
                .map(|row| row.role),
            Some(DfRole::NonDf)
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    #[test]
    fn cached_bum_republish_uses_cached_effective_tables() {
        let cached_instances = Arc::new(local_instance_table(100, Some("br100")));
        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let mut state = SupervisorIntentState {
            progress: WorkerProgress::default(),
            generation: 1,
            evpn_dataplane_generation: Some(7),
            last_instances: cached_instances.clone(),
            last_ip_vrfs: Arc::new(IpVrfTable::new()),
            managed_netdevs: Arc::new(ManagedNetdevTable::new()),
            last_table: Arc::new(RemoteMacTable::new()),
            last_ip_prefixes: Arc::new(RemoteIpPrefixTable::new()),
            last_ip_prefix_drop_counts: BTreeMap::new(),
            last_l2_drop_counts: BTreeMap::new(),
            l2_drop_counts_tx: watch::channel(Arc::default()).0,
            last_bum_enforcement: BumEnforcementTable::new(),
            warned_flood_skips: BTreeSet::new(),
        };
        let mut table = BumEnforcementTable::new();
        let esi = EthernetSegmentIdentifier::new([9; 10]);
        table.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());

        assert!(publish_cached_dataplane_intent(
            &intent_tx, table, &mut state
        ));

        let updated = intent_rx.borrow_and_update().clone();
        assert_eq!(
            updated.instances.as_ref(),
            cached_instances.as_ref(),
            "cached BUM republish must use the effective tables that produced the cached projection"
        );
        assert_eq!(updated.ip_vrfs.len(), 0);
        assert_eq!(updated.generation, 2);
        assert!(Arc::ptr_eq(&updated.remote_macs, &state.last_table));
        assert!(Arc::ptr_eq(
            &updated.remote_ip_prefixes,
            &state.last_ip_prefixes
        ));
    }

    #[tokio::test]
    async fn supervisor_reprojects_on_duplicate_mac_quarantine_change() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();

        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    let route = evpn_macip_route(100, 1, "10.0.0.2", Some(1));
                    reply_dataplane_query(known_generation, reply, 1, vec![route]);
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let supervisor_shutdown = shutdown.clone();
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let initial = intent_rx.borrow_and_update().clone();
        assert!(
            initial.remote_macs.get(vni(100), mac(1)).is_some(),
            "initial projection should include the remote MAC"
        );

        let mut quarantined = BTreeSet::new();
        quarantined.insert(DuplicateMacKey::new(vni(100), mac(1)));
        quarantine_tx.send_replace(Arc::new(quarantined));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let updated = intent_rx.borrow_and_update().clone();
        assert!(
            updated.remote_macs.get(vni(100), mac(1)).is_none(),
            "quarantine update should re-project before the next long poll interval"
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    #[tokio::test]
    async fn supervisor_reprojects_on_same_esi_bias_change() {
        // Mirrors the quarantine-change recompute test: the segment
        // actor publishing a new bias-eligibility snapshot must drive
        // a full re-projection before the next long poll (the desired
        // state stays a pure function of RIB x snapshots).
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();

        let _rib_responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                if let RibUpdate::QueryEvpnDataplaneRoutes {
                    known_generation,
                    reply,
                } = msg
                {
                    let routes = vec![
                        evpn_macip_route_with_esi(100, 1, "10.0.0.2", esi),
                        evpn_ead_per_es_route(esi, "10.0.0.2", false),
                    ];
                    reply_dataplane_query(known_generation, reply, 1, routes);
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let supervisor_shutdown = shutdown.clone();
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let initial = intent_rx.borrow_and_update().clone();
        assert!(
            initial.remote_macs.get(vni(100), mac(1)).is_some(),
            "initial projection should include the remote MAC (no bias yet)"
        );

        // The segment actor reports the segment locally attached,
        // healthy, and entitled to forward.
        let mut bias = SameEsiBiasTable::new();
        bias.insert(esi, vni(100));
        bias_tx.send_replace(Arc::new(bias));

        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let updated = intent_rx.borrow_and_update().clone();
        assert!(
            updated.remote_macs.get(vni(100), mac(1)).is_none(),
            "a bias-eligibility change must re-project before the next long poll interval"
        );

        // Bias lifts (e.g. the AC drains): the row must come back.
        bias_tx.send_replace(Arc::new(SameEsiBiasTable::new()));
        tokio::time::timeout(Duration::from_millis(200), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let lifted = intent_rx.borrow_and_update().clone();
        assert!(
            lifted.remote_macs.get(vni(100), mac(1)).is_some(),
            "lifting the bias must re-program the remote row (the M66 takeover path)"
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    // ─── Event-driven recompute (debounced RIB EVPN route events) ───

    /// Stub RIB endpoint for the event-trigger tests: answers
    /// `SubscribeEvpnRouteEvents` with a broadcast receiver, answers
    /// every dataplane query with the actor-token response, and counts them.
    fn rib_with_evpn_events(
        routes: Vec<EvpnRibRoute>,
    ) -> (
        mpsc::Sender<RibUpdate>,
        Arc<AtomicUsize>,
        broadcast::Sender<Arc<rustbgpd_rib::EvpnRouteEvent>>,
    ) {
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let query_count = Arc::new(AtomicUsize::new(0));
        let (events_tx, _) = broadcast::channel(64);
        let task_count = query_count.clone();
        let task_events = events_tx.clone();
        tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::QueryEvpnDataplaneRoutes {
                        known_generation,
                        reply,
                    } => {
                        task_count.fetch_add(1, Ordering::SeqCst);
                        reply_dataplane_query(known_generation, reply, 1, routes.clone());
                    }
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        let _ = reply.send(task_events.subscribe());
                    }
                    _ => {}
                }
            }
        });
        (rib_tx, query_count, events_tx)
    }

    /// Minimal `Added` event for VNI 100 / `mac(m)`. The supervisor
    /// discards the payload (full re-projection), so only the shape
    /// matters.
    fn evpn_route_event(m: u8) -> rustbgpd_rib::EvpnRouteEvent {
        let route = evpn_macip_route(100, m, "10.0.0.2", None);
        rustbgpd_rib::EvpnRouteEvent {
            event_type: rustbgpd_rib::RouteEventType::Added,
            key: route.key(),
            peer: Some(route.peer.addr()),
            previous_peer: None,
            peer_interface: None,
            previous_peer_interface: None,
            best: Some(route),
            previous_best: None,
            timestamp_unix_ms: 0,
        }
    }

    #[tokio::test]
    async fn supervisor_reprojects_on_evpn_route_event_without_poll_tick() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let shutdown = CancellationToken::new();
        let (events_tx, _keepalive_rx) = broadcast::channel(16);

        // First query: only mac(1). Later queries: mac(1) + mac(2) —
        // the post-change RIB snapshot the event announces.
        let responder_events = events_tx.clone();
        let _rib_responder = tokio::spawn(async move {
            let mut queries = 0u32;
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        let _ = reply.send(responder_events.subscribe());
                    }
                    RibUpdate::QueryEvpnDataplaneRoutes {
                        known_generation,
                        reply,
                    } => {
                        queries += 1;
                        let mut routes = vec![evpn_macip_route(100, 1, "10.0.0.2", Some(1))];
                        if queries > 1 {
                            routes.push(evpn_macip_route(100, 2, "10.0.0.3", Some(1)));
                        }
                        reply_dataplane_query(known_generation, reply, u64::from(queries), routes);
                    }
                    _ => {}
                }
            }
        });

        let (intent_tx, mut intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let supervisor_shutdown = shutdown.clone();
        // One-minute poll: only the event path can produce the second
        // projection inside this test's budget.
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        tokio::time::timeout(Duration::from_millis(500), intent_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let initial = intent_rx.borrow_and_update().clone();
        assert!(initial.remote_macs.get(vni(100), mac(1)).is_some());
        assert!(initial.remote_macs.get(vni(100), mac(2)).is_none());

        events_tx.send(Arc::new(evpn_route_event(2))).unwrap();

        // Debounce is 200 ms; 2 s of headroom is generous and still
        // far below the 60 s poll, so a pass proves the event path
        // drove the recompute.
        tokio::time::timeout(Duration::from_secs(2), intent_rx.changed())
            .await
            .expect("EVPN route event must trigger a re-projection before the poll tick")
            .unwrap();
        let updated = intent_rx.borrow_and_update().clone();
        assert!(
            updated.remote_macs.get(vni(100), mac(2)).is_some(),
            "the event-triggered re-projection must reflect the new RIB snapshot"
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_coalesces_evpn_event_storm_into_one_recompute() {
        let instances = Arc::new(local_instance_table(100, Some("br100")));
        let (rib_tx, query_count, events_tx) =
            rib_with_evpn_events(vec![evpn_macip_route(100, 1, "10.0.0.2", Some(1))]);
        let shutdown = CancellationToken::new();

        let (intent_tx, _intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (_bum_tx, bum_rx) = watch::channel(Arc::new(BumEnforcementTable::new()));
        let (_bias_tx, bias_rx) = watch::channel(Arc::new(SameEsiBiasTable::new()));
        let (_quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
        let (drop_counts_tx, _drop_counts_rx) =
            watch::channel(Arc::new(RemoteIpPrefixDropCounts::new()));
        let (_instances_tx, instances_rx) = watch::channel(instances);
        let (_ip_vrfs_tx, ip_vrfs_rx) = watch::channel(Arc::new(IpVrfTable::new()));
        let (_managed_tx, managed_netdevs_rx) = watch::channel(Arc::new(ManagedNetdevTable::new()));
        let supervisor_shutdown = shutdown.clone();
        let join = tokio::spawn(super::supervisor_loop(
            Duration::from_mins(1),
            instances_rx,
            ip_vrfs_rx,
            managed_netdevs_rx.borrow().clone(),
            rib_tx,
            intent_tx,
            bum_rx,
            bias_rx,
            quarantine_rx,
            drop_counts_tx,
            watch::channel(Arc::default()).0,
            BgpMetrics::new(),
            supervisor_shutdown,
            WorkerProgress::default(),
        ));

        crate::test_support::check_route_event_window(
            &events_tx,
            Arc::new(evpn_route_event(2)),
            &query_count,
        )
        .await;

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_millis(200), join).await;
    }

    /// Two VLAN-aware bundle members on one VLAN-aware bridge sharing route
    /// target 65001:500: VNI 10010 (Ethernet Tag 10, VLAN 10) and VNI 10020
    /// (Ethernet Tag 20, VLAN 20).
    fn bundle_table() -> EvpnInstanceTable {
        let mut table = EvpnInstanceTable::new();
        for (v, tag) in [(10010, 10), (10020, 20)] {
            let mut member = local_instance(v, Some("br0"))
                .with_bridge_vlan(Some(rustbgpd_evpn::BridgeVlan::new(tag).unwrap()))
                .with_ethernet_tag(EthernetTagId(tag));
            member.route_targets = vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: 500,
            }];
            table.insert(member).unwrap();
        }
        table
    }

    /// Re-address `route` to the bundle: the shared route target, Ethernet
    /// Tag `tag` and VNI `v` (the IMET VNI rides the PMSI label the caller
    /// built it with).
    fn bundle_route(mut route: EvpnRibRoute, v: u32, tag: u32) -> EvpnRibRoute {
        match &mut route.route {
            EvpnRoute::MacIp(macip) => {
                macip.label1 = MplsLabel::new(v);
                macip.ethernet_tag = EthernetTagId(tag);
            }
            EvpnRoute::EadPerEvi(ead) => {
                ead.label = MplsLabel::new(v);
                ead.ethernet_tag = EthernetTagId(tag);
            }
            EvpnRoute::Imet(imet) => imet.ethernet_tag = EthernetTagId(tag),
            other => panic!("not an L2 route: {other:?}"),
        }
        let attrs = route
            .attributes
            .iter()
            .filter(|attr| attr.extended_communities().is_none())
            .cloned()
            .chain([PathAttribute::ExtendedCommunities(vec![
                RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 500,
                }
                .to_extended_community(),
            ])])
            .collect();
        route.attributes = AttrSet::new(attrs);
        route
    }

    fn with_esi(mut route: EvpnRibRoute, esi: EthernetSegmentIdentifier) -> EvpnRibRoute {
        let EvpnRoute::MacIp(macip) = &mut route.route else {
            unreachable!()
        };
        macip.esi = esi;
        route
    }

    /// ADR-0092 amendments C-E through the real projection: each member
    /// consumes Type 2 only under its own VNI and Ethernet Tag, so one MAC
    /// under tags 10 and 20 lands on two VNIs and two VLAN-scoped FDB rows.
    /// A wrong tag, tag 0, a foreign VNI selected by `<RT, tag>`, a
    /// multi-homed Type 2 and an EAD-per-EVI program nothing and each move
    /// their counted reason on the member they select. A Type 5 under a
    /// member's tag stays an IP-VRF drop (Decision 3).
    #[test]
    fn bundle_members_project_type2_per_tag_onto_member_vlans() {
        let instances = bundle_table();
        let ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let routes = vec![
            bundle_route(evpn_macip_route(0, 0xaa, "10.0.0.2", None), 10010, 10),
            bundle_route(evpn_macip_route(0, 0xaa, "10.0.0.3", None), 10020, 20),
            bundle_route(evpn_macip_route(0, 0xbb, "10.0.0.2", None), 10010, 30),
            bundle_route(evpn_macip_route(0, 0xcc, "10.0.0.2", None), 10010, 0),
            // A foreign VNI under the shared RT is attributed by its tag.
            bundle_route(evpn_macip_route(0, 0xdd, "10.0.0.2", None), 5000, 20),
            bundle_route(evpn_macip_route(0, 0xdf, "10.0.0.2", None), 5000, 10),
            // Multi-homed, with the EAD-per-ES that would let a VLAN-Based
            // row program it.
            bundle_route(
                with_esi(evpn_macip_route(0, 0xee, "10.0.0.4", None), esi),
                10010,
                10,
            ),
            evpn_ead_per_es_route(esi, "10.0.0.4", false),
            bundle_route(evpn_ead_per_evi_route(esi, 10, "10.0.0.4"), 10010, 10),
            type5_with_esi_and_router_mac(
                "10.9.0.0/24",
                "10.0.0.9",
                5000,
                EthernetSegmentIdentifier::ZERO,
                10,
                [2; 6],
            ),
        ];
        let tables =
            project_intent_tables(&routes, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias());

        let programmed: Vec<_> = tables
            .remote_macs
            .iter()
            .map(|(&(v, m), entry)| (v.as_u32(), m, entry.remote_vtep_ip))
            .collect();
        assert_eq!(
            programmed,
            vec![
                (10010, mac(0xaa), ipa("10.0.0.2")),
                (10020, mac(0xaa), ipa("10.0.0.3")),
            ]
        );
        assert_eq!(
            tables.l2_remote_route_drops,
            BTreeMap::from([
                ((10010, "ethernet_tag_mismatch"), 2),
                ((10010, "multihoming_unsupported"), 2),
                ((10010, "vni_mismatch"), 1),
                ((10020, "vni_mismatch"), 1),
            ])
        );
        assert!(tables.remote_ip_prefixes.is_empty());
        assert_eq!(
            tables.remote_ip_prefixes.drop_counts_by_vrf_reason(),
            BTreeMap::from([(("blue".to_string(), "non_zero_ethernet_tag"), 1)])
        );

        // The kernel diff places each member's row on its own bridge VLAN.
        let mut probes = rustbgpd_evpn_linux::InstanceProbes::new();
        for v in [10010, 10020] {
            probes.insert(vni(v), InstanceProbe::Ready);
        }
        let plan = rustbgpd_evpn_linux::compute_diff(
            &tables.remote_macs,
            &rustbgpd_evpn_linux::KernelSnapshot::new(),
            &rustbgpd_evpn_linux::OwnedSet::new(),
            &probes,
            &rustbgpd_evpn_linux::group_state::GroupOwnedMap::new(),
            &instances,
        );
        assert_eq!(
            plan.ops,
            vec![
                rustbgpd_evpn_linux::DataplaneOp::AddRemoteFdb {
                    vni: vni(10010),
                    mac: mac(0xaa),
                    vlan: Some(10),
                    dst: ipa("10.0.0.2"),
                },
                rustbgpd_evpn_linux::DataplaneOp::AddRemoteFdb {
                    vni: vni(10020),
                    mac: mac(0xaa),
                    vlan: Some(20),
                    dst: ipa("10.0.0.3"),
                },
            ]
        );
    }

    #[test]
    fn bundle_irb_keeps_interface_less_prefixes_and_rejects_overlay_recursion() {
        let instances = bundle_table();
        let mut ip_vrfs = ip_vrf_table_one("blue", 5000, 5000);
        for member in [10010, 10020] {
            ip_vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(member));
        }
        let l2 = [10, 20].map(|tag| {
            bundle_route(
                evpn_macip_route_with_host_ip(
                    10000 + tag,
                    0xaa,
                    Some("192.0.2.10"),
                    "10.0.0.2",
                    None,
                ),
                10000 + tag,
                tag,
            )
        });
        let direct = type5_with_esi_and_router_mac(
            "10.1.0.0/24",
            "10.0.0.9",
            5000,
            EthernetSegmentIdentifier::ZERO,
            0,
            [2; 6],
        );
        let gateway = evpn_ip_prefix_route("10.2.0.0/24", "192.0.2.10", "10.0.0.9", 5000);
        let nonzero = type5_with_esi_and_router_mac(
            "10.3.0.0/24",
            "10.0.0.9",
            5000,
            EthernetSegmentIdentifier::ZERO,
            10,
            [2; 6],
        );
        let mut routes = vec![
            l2[0].clone(),
            l2[1].clone(),
            direct.clone(),
            gateway,
            nonzero,
        ];
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        routes.extend([
            evpn_ead_per_es_route(esi, "10.0.0.2", true),
            bundle_route(evpn_ead_per_evi_route(esi, 10, "10.0.0.2"), 10010, 10),
            type5_with_esi_and_router_mac("10.4.0.0/24", "10.0.0.9", 5000, esi, 0, [2; 6]),
        ]);
        let project = |routes: &[EvpnRibRoute]| {
            project_intent_tables(routes, &instances, &ip_vrfs, &BTreeSet::new(), &no_bias())
        };
        let initial = project(&routes);
        assert_eq!(initial.remote_macs.len(), 2);
        let entries: Vec<_> = initial
            .remote_ip_prefixes
            .for_vrf(IpVrfId::new(5000).unwrap())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.next_hop, ipa("10.0.0.9"));
        assert_eq!(entries[0].1.router_mac, MacAddress::new([2; 6]));
        assert_eq!(
            initial.remote_ip_prefixes.drop_counts_by_vrf_reason(),
            BTreeMap::from([
                (("blue".to_string(), "non_zero_ethernet_tag"), 1),
                (("blue".to_string(), "unresolved_overlay_index_gateway"), 1),
                (("blue".to_string(), "unresolved_esi_overlay_index"), 1),
            ])
        );
        assert_eq!(
            initial.l2_remote_route_drops,
            BTreeMap::from([((10010, "multihoming_unsupported"), 1)])
        );
        // RT5 withdrawal and restoration do not remove either member's
        // independently scoped Type 2. The L3 route returns with its original
        // remote Router MAC, not the host MAC carried by either member.
        routes.remove(2);
        let withdrawn = project(&routes);
        assert_eq!(withdrawn.remote_macs, initial.remote_macs);
        assert!(withdrawn.remote_ip_prefixes.is_empty());
        routes.insert(2, direct);
        let restored = project(&routes);
        assert_eq!(restored.remote_macs, initial.remote_macs);
        assert_eq!(restored.remote_ip_prefixes, initial.remote_ip_prefixes);
    }

    /// ADR-0092 amendment F: received IMET routes resolve to members by the
    /// same rule as Type 2. A member's flood list takes only IMETs under its
    /// own VNI (PMSI label) and Ethernet Tag; the rest are counted drops.
    #[test]
    fn bundle_members_build_flood_lists_per_tag() {
        let instances = bundle_table();
        let routes = vec![
            bundle_route(ir_imet(10010, "10.0.0.2"), 10010, 10),
            bundle_route(ir_imet(10020, "10.0.0.3"), 10020, 20),
            bundle_route(ir_imet(10010, "10.0.0.4"), 10010, 20),
            bundle_route(ir_imet(10010, "10.0.0.5"), 10010, 0),
            bundle_route(ir_imet(5000, "10.0.0.6"), 5000, 10),
        ];
        let tables = project_intent_tables(
            &routes,
            &instances,
            &IpVrfTable::new(),
            &BTreeSet::new(),
            &no_bias(),
        );
        let flood: Vec<_> = tables
            .remote_macs
            .iter_flood_vteps()
            .map(|(v, vteps)| (v.as_u32(), vteps.iter().copied().collect::<Vec<_>>()))
            .collect();
        assert_eq!(
            flood,
            vec![
                (10010, vec![ipa("10.0.0.2")]),
                (10020, vec![ipa("10.0.0.3")]),
            ]
        );
        assert!(tables.flood_skips.is_empty(), "{:?}", tables.flood_skips);
        assert_eq!(
            tables.l2_remote_route_drops,
            BTreeMap::from([
                ((10010, "ethernet_tag_mismatch"), 2),
                ((10010, "vni_mismatch"), 1),
            ])
        );
    }

    fn evpn_macip_route_rd_mobility(
        v: u32,
        rd: RouteDistinguisher,
        m: u8,
        dst: &str,
        sticky: bool,
        seq: Option<u32>,
    ) -> EvpnRibRoute {
        let mut route = evpn_macip_route(v, m, dst, None);
        if let EvpnRoute::MacIp(macip) = &mut route.route {
            macip.rd = rd;
        }
        if let Some(seq) = seq {
            let mut attrs = route.attributes.to_vec();
            attrs.push(PathAttribute::ExtendedCommunities(vec![
                ExtendedCommunity::mac_mobility(sticky, seq),
            ]));
            route.attributes = AttrSet::new(attrs);
        }
        route
    }

    /// RFC 7432 §15.2: a sticky Type 2 route at seq 0 from 10.0.0.1 must
    /// outrank a non-sticky seq 1 route from 10.0.0.3 under a different RD
    /// in both input orders, programming the remote FDB toward 10.0.0.1.
    #[test]
    fn sticky_mac_outranks_newer_non_sticky_across_rds_in_both_orders() {
        let mut inst = local_instance(100, None);
        inst.local_vtep_ip = ipa("10.0.0.2");
        let mut instances = EvpnInstanceTable::new();
        instances.insert(inst).unwrap();
        let sticky_route =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.1", true, Some(0));
        let non_sticky_route =
            evpn_macip_route_rd_mobility(100, rd(2, 100), 0xaa, "10.0.0.3", false, Some(1));
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0xaa; 6]);
        for (label, routes) in [
            (
                "sticky-first",
                vec![sticky_route.clone(), non_sticky_route.clone()],
            ),
            ("non-sticky-first", vec![non_sticky_route, sticky_route]),
        ] {
            let tables = project_intent_tables(
                &routes,
                &instances,
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &no_bias(),
            );
            let entry = tables
                .remote_macs
                .get(vni, mac)
                .expect("remote FDB entry must be programmed");
            assert_eq!(
                entry.remote_vtep_ip,
                ipa("10.0.0.1"),
                "{label}: sticky seq 0 must beat non-sticky seq 1 across RDs"
            );
            assert_eq!(entry.mobility_sequence, Some(0), "{label}");
        }
    }

    #[test]
    fn both_sticky_across_rds_prefers_higher_sequence_then_lower_next_hop() {
        let mut inst = local_instance(100, None);
        inst.local_vtep_ip = ipa("10.0.0.2");
        let mut instances = EvpnInstanceTable::new();
        instances.insert(inst).unwrap();
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0xaa; 6]);

        // Different sequences: higher sequence beats lower next hop.
        let lower_seq_lower_nh =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.1", true, Some(2));
        let higher_seq_higher_nh =
            evpn_macip_route_rd_mobility(100, rd(2, 100), 0xaa, "10.0.0.3", true, Some(5));
        for routes in [
            vec![lower_seq_lower_nh.clone(), higher_seq_higher_nh.clone()],
            vec![higher_seq_higher_nh, lower_seq_lower_nh],
        ] {
            let tables = project_intent_tables(
                &routes,
                &instances,
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &no_bias(),
            );
            let entry = tables.remote_macs.get(vni, mac).unwrap();
            assert_eq!(entry.remote_vtep_ip, ipa("10.0.0.3"));
            assert_eq!(entry.mobility_sequence, Some(5));
        }

        // Equal sequences: lower next hop wins.
        let lower_nh =
            evpn_macip_route_rd_mobility(100, rd(2, 100), 0xaa, "10.0.0.1", true, Some(2));
        let higher_nh =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.3", true, Some(2));
        for routes in [
            vec![lower_nh.clone(), higher_nh.clone()],
            vec![higher_nh, lower_nh],
        ] {
            let tables = project_intent_tables(
                &routes,
                &instances,
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &no_bias(),
            );
            let entry = tables.remote_macs.get(vni, mac).unwrap();
            assert_eq!(entry.remote_vtep_ip, ipa("10.0.0.1"));
            assert_eq!(entry.mobility_sequence, Some(2));
        }
    }

    #[test]
    fn peer_sync_fdb_prefers_sticky_over_newer_non_sticky() {
        let mut inst = local_instance(100, None);
        inst.local_vtep_ip = ipa("10.0.0.2");
        let mut instances = EvpnInstanceTable::new();
        instances.insert(inst).unwrap();
        let esi = EthernetSegmentIdentifier::new([0x11; 10]);
        let vni_id = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0xaa; 6]);
        let mut same_esi_bias = SameEsiBiasTable::new();
        same_esi_bias.insert(esi, vni_id);
        same_esi_bias.bind_interface(esi, "bond0".to_string());

        let rt = RouteTarget::TwoOctetAs {
            asn: 65001,
            value: 100,
        }
        .to_extended_community();
        let ead_es = EvpnRibRoute {
            route: EvpnRoute::EadPerEs(EvpnEadPerEs {
                rd: rd(1, 100),
                esi,
                ethernet_tag: EthernetTagId::MAX_ET,
                label: MplsLabel::new(0),
            }),
            next_hop: ipa("10.0.0.1"),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![rt])]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::route::RouteOrigin::Ebgp,
            peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
            is_stale: false,
            is_llgr_stale: false,
        };
        let ead_evi = EvpnRibRoute {
            route: EvpnRoute::EadPerEvi(EvpnEadPerEvi {
                rd: rd(1, 100),
                esi,
                ethernet_tag: EthernetTagId(0),
                label: MplsLabel::new(100),
            }),
            ..ead_es.clone()
        };

        // Sticky seq 0 on the shared ES (10.0.0.1) vs non-sticky seq 5 on a
        // remote single-homed PE (10.0.0.3): peer-sync local forwarding wins
        // because sticky outranks non-sticky.
        let mut peer_sticky =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.1", true, Some(0));
        if let EvpnRoute::MacIp(macip) = &mut peer_sticky.route {
            macip.esi = esi;
        }
        let remote_non_sticky =
            evpn_macip_route_rd_mobility(100, rd(2, 100), 0xaa, "10.0.0.3", false, Some(5));

        for routes in [
            vec![
                ead_es.clone(),
                ead_evi.clone(),
                peer_sticky.clone(),
                remote_non_sticky.clone(),
            ],
            vec![ead_es, ead_evi, remote_non_sticky, peer_sticky],
        ] {
            let tables = project_intent_tables(
                &routes,
                &instances,
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &same_esi_bias,
            );
            assert_eq!(
                tables
                    .remote_macs
                    .peer_sync_fdb()
                    .get(&(vni_id, mac))
                    .map(String::as_str),
                Some("bond0")
            );
        }
    }

    fn assert_sticky_order(form: &str, stale_sticky: EvpnRibRoute, sticky_wins: bool) {
        let mut inst = local_instance(100, None);
        inst.local_vtep_ip = ipa("10.0.0.2");
        let mut instances = EvpnInstanceTable::new();
        instances.insert(inst).unwrap();
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0xaa; 6]);
        let fresh_non_sticky =
            evpn_macip_route_rd_mobility(100, rd(2, 100), 0xaa, "10.0.0.3", false, Some(1));

        for (order, routes) in [
            (
                "stale-first",
                vec![stale_sticky.clone(), fresh_non_sticky.clone()],
            ),
            ("fresh-first", vec![fresh_non_sticky, stale_sticky]),
        ] {
            let tables = project_intent_tables(
                &routes,
                &instances,
                &IpVrfTable::new(),
                &BTreeSet::new(),
                &no_bias(),
            );
            let entry = tables
                .remote_macs
                .get(vni, mac)
                .expect("remote FDB entry must be programmed");
            assert_eq!(
                entry.remote_vtep_ip,
                ipa(if sticky_wins { "10.0.0.1" } else { "10.0.0.3" }),
                "{form} ({order})"
            );
            assert_eq!(
                entry.mobility_sequence,
                Some(u32::from(!sticky_wins)),
                "{form} ({order})"
            );
        }
    }

    #[test]
    fn gr_stale_sticky_beats_fresh_non_sticky_in_both_orders() {
        let mut gr_stale =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.1", true, Some(0));
        gr_stale.is_stale = true;
        assert_sticky_order("gr_stale", gr_stale, true);
    }

    #[test]
    fn fresh_non_sticky_beats_llgr_stale_sticky_in_both_orders() {
        let mut llgr_stale =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.1", true, Some(0));
        llgr_stale.is_llgr_stale = true;
        assert_sticky_order("llgr_stale", llgr_stale, false);
    }

    #[test]
    fn fresh_non_sticky_beats_received_llgr_community_sticky_in_both_orders() {
        let mut received_llgr_community =
            evpn_macip_route_rd_mobility(100, rd(1, 100), 0xaa, "10.0.0.1", true, Some(0));
        let mut attrs = received_llgr_community.attributes.to_vec();
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
        received_llgr_community.attributes = AttrSet::new(attrs);
        assert_sticky_order(
            "received_llgr_stale_community",
            received_llgr_community,
            false,
        );
    }

    /// A Type 5 route for 10.58.0.0/24 with its own RD, next hop and Router MAC.
    fn type5_from_pe(pe: u8, extra: Vec<PathAttribute>) -> EvpnRibRoute {
        let mut route = type5_with_esi_and_router_mac(
            "10.58.0.0/24",
            &format!("10.0.0.{pe}"),
            5000,
            EthernetSegmentIdentifier::ZERO,
            0,
            [2, 0, 0, 0, 0, pe],
        );
        let EvpnRoute::IpPrefix(prefix) = &mut route.route else {
            unreachable!()
        };
        prefix.rd = rd(u16::from(pe), 5000);
        let mut attrs = route.attributes.to_vec();
        attrs.extend(extra);
        route.attributes = AttrSet::new(attrs);
        route
    }

    /// Project both orders and require one table; return the next hop per L3VNI.
    fn type5_next_hops(
        name: &str,
        (a, b): (&EvpnRibRoute, &EvpnRibRoute),
        others: &[EvpnRibRoute],
        ip_vrfs: &IpVrfTable,
    ) -> BTreeMap<u32, std::net::IpAddr> {
        let instances = local_instance_table_many(&[(100, None), (200, None)]);
        let project = |pair: [&EvpnRibRoute; 2]| {
            let routes: Vec<_> = pair.into_iter().chain(others).cloned().collect();
            project_intent_tables(&routes, &instances, ip_vrfs, &BTreeSet::new(), &no_bias())
                .remote_ip_prefixes
        };
        let forward = project([a, b]);
        assert_eq!(forward, project([b, a]), "{name}: the input order decided");
        forward
            .iter()
            .map(|((vrf, _), entry)| (vrf.as_u32(), entry.next_hop))
            .collect()
    }

    #[test]
    fn fresh_type5_beats_llgr_stale_in_both_orders() {
        let vrfs = ip_vrf_table_one("blue", 5000, 5000);
        // Every later step prefers the stale route of 10.0.0.2.
        let mut flagged = type5_from_pe(2, vec![PathAttribute::LocalPref(200)]);
        flagged.is_llgr_stale = true;
        let tagged = type5_from_pe(
            2,
            vec![
                PathAttribute::LocalPref(200),
                PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_LLGR_STALE]),
            ],
        );
        let fresh = type5_from_pe(3, vec![PathAttribute::LocalPref(100)]);
        for (name, stale) in [("long-lived stale", flagged), ("LLGR_STALE", tagged)] {
            assert_eq!(
                type5_next_hops(name, (&stale, &fresh), &[], &vrfs),
                BTreeMap::from([(5000, ipa("10.0.0.3"))]),
                "{name}"
            );
        }
    }

    /// The best-path order picks between two installable routes, and the RD
    /// settles a full tie. Ordinary graceful restart does not lower a route.
    #[test]
    fn type5_routes_for_one_prefix_follow_the_best_path_order() {
        let vrfs = ip_vrf_table_one("blue", 5000, 5000);
        let as_path = |len: u32| {
            PathAttribute::AsPath(rustbgpd_wire::AsPath {
                segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(
                    (0..len).map(|n| 65100 + n).collect(),
                )],
            })
        };
        let mut gr_stale = type5_from_pe(3, vec![PathAttribute::LocalPref(200)]);
        gr_stale.is_stale = true;
        for (name, better, worse) in [
            (
                "local preference",
                type5_from_pe(3, vec![PathAttribute::LocalPref(200)]),
                type5_from_pe(2, vec![PathAttribute::LocalPref(100)]),
            ),
            (
                "AS path length",
                type5_from_pe(3, vec![as_path(1)]),
                type5_from_pe(2, vec![as_path(2)]),
            ),
            (
                "ordinary graceful restart",
                gr_stale,
                type5_from_pe(2, vec![PathAttribute::LocalPref(100)]),
            ),
            (
                "lower RD",
                type5_from_pe(2, vec![]),
                type5_from_pe(3, vec![]),
            ),
        ] {
            assert_eq!(
                type5_next_hops(name, (&better, &worse), &[], &vrfs),
                BTreeMap::from([(5000, better.next_hop)]),
                "{name}"
            );
        }
    }

    /// A preferred route that cannot be installed leaves the prefix to the other.
    #[test]
    fn type5_that_cannot_be_installed_does_not_displace_another() {
        let mut vrfs = ip_vrf_table_one("blue", 5000, 5000);
        vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let usable = type5_from_pe(3, vec![PathAttribute::LocalPref(100)]);
        let preferred = |edit: &dyn Fn(&mut EvpnIpPrefixRoute)| {
            let mut route = type5_from_pe(2, vec![PathAttribute::LocalPref(200)]);
            let EvpnRoute::IpPrefix(prefix) = &mut route.route else {
                unreachable!()
            };
            edit(prefix);
            route
        };
        let mut own = preferred(&|_| {});
        own.next_hop = ipa("10.0.0.1");
        let mut other_family = preferred(&|_| {});
        other_family.next_hop = ipa("2001:db8::2");
        // One surviving all-active PE: projected, but the kernel writer refuses it.
        let lone_pe = [
            evpn_ead_per_evi_route(esi, 0, "10.0.0.2"),
            evpn_ead_per_es_route(esi, "10.0.0.2", false),
        ];
        for (name, route, others) in [
            (
                "other L3VNI",
                preferred(&|p| p.label = MplsLabel::new(5001)),
                &[][..],
            ),
            (
                "unresolved gateway",
                preferred(&|p| p.gateway = ipa("192.0.2.10")),
                &[],
            ),
            ("unresolved segment", preferred(&|p| p.esi = esi), &[]),
            ("own next hop", own, &[]),
            ("other address family", other_family, &[]),
            (
                "one all-active PE",
                preferred(&|p| p.esi = esi),
                &lone_pe[..],
            ),
        ] {
            assert_eq!(
                type5_next_hops(name, (&route, &usable), others, &vrfs),
                BTreeMap::from([(5000, ipa("10.0.0.3"))]),
                "{name}"
            );
        }
    }

    /// Each VRF ranks only what it can install. A gateway route without a
    /// label resolves in one VRF and is preferred there.
    #[test]
    fn type5_routes_are_ranked_in_each_importing_vrf() {
        let shared = RouteTarget::TwoOctetAs {
            asn: 65001,
            value: 5000,
        };
        let mut vrfs = ip_vrf_table_one("blue", 5000, 5000);
        let mut red = local_ip_vrf("red", 5001, 5001);
        red.route_targets = vec![shared];
        vrfs.insert(red).unwrap();
        vrfs.mark_referenced_by_l2vni("blue".to_string(), vni(100));
        vrfs.mark_referenced_by_l2vni("red".to_string(), vni(200));

        let relabel = |pe, local_pref, label, gateway| {
            let mut route = type5_from_pe(pe, vec![PathAttribute::LocalPref(local_pref)]);
            let EvpnRoute::IpPrefix(prefix) = &mut route.route else {
                unreachable!()
            };
            prefix.label = MplsLabel::new(label);
            prefix.gateway = ipa(gateway);
            route
        };
        let overlay = relabel(2, 200, 0, "192.0.2.10");
        let blue = relabel(3, 100, 5000, "0.0.0.0");
        let red = relabel(4, 100, 5001, "0.0.0.0");
        let host = |v, dst| evpn_macip_route_with_host_ip(v, 0xaa, Some("192.0.2.10"), dst, None);

        for (name, others, blue_hop, red_hop) in [
            ("no gateway", vec![red.clone()], "10.0.0.3", "10.0.0.4"),
            (
                "gateway in blue",
                vec![red.clone(), host(100, "10.0.0.5")],
                "10.0.0.5",
                "10.0.0.4",
            ),
            (
                "gateway in both",
                vec![red, host(100, "10.0.0.5"), host(200, "10.0.0.6")],
                "10.0.0.5",
                "10.0.0.6",
            ),
        ] {
            assert_eq!(
                type5_next_hops(name, (&overlay, &blue), &others, &vrfs),
                BTreeMap::from([(5000, ipa(blue_hop)), (5001, ipa(red_hop))]),
                "{name}"
            );
        }
    }
}
