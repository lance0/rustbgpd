//! rustbgpd — API-first BGP daemon
//!
//! Binary entry point. Loads config, wires components, starts runtime.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[cfg(all(feature = "jemalloc", not(feature = "dhat-heap")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod bfd_runtime;
mod blackhole;
mod config;
mod config_history;
mod config_migration;
mod config_persister;
mod config_transaction_control;
mod confirm_journal;
mod dampening_control;
mod evpn_ack;
mod evpn_auto_esi;
mod evpn_core_isolation;
mod evpn_dataplane;
mod evpn_es_drain;
mod evpn_es_link_drain;
mod evpn_imet;
mod evpn_l3_originator;
mod evpn_originator;
mod evpn_plan_decomposer;
mod evpn_runtime_converger;
mod evpn_segment;
mod evpn_svi;
mod fib;
mod fib_common;
mod fib_lookup_rules;
mod fib_runtime;
mod fib_table_control;
mod forwarding_state;
mod gnmi_set_bridge;
mod host_ipv6;
mod host_ipv6_runtime;
#[cfg(target_os = "linux")]
pub mod kernel_next_hop;
mod kernel_route_notify;
mod link_failover;
mod metrics_server;
#[cfg(target_os = "linux")]
pub mod next_hop_tracking;
#[cfg(target_os = "linux")]
use rustbgpd_evpn_linux::linux::netlink_request;
mod gr_restart_marker;
mod mrt_check;
mod peer_manager;
mod policy_admin;
mod ra_discovery;
mod reload;
mod route_event_window;
mod rpki_dial;
mod runtime_probe;
mod runtime_state;
#[cfg(all(test, target_os = "linux"))]
#[path = "../crates/evpn-linux/src/linux/scripted_socket.rs"]
mod scripted_socket;
mod sd_notify;
#[cfg(target_os = "linux")]
mod srv6_edge;
#[cfg(test)]
mod test_support;
mod vrf_runtime;

use rustbgpd_rib::PeerId;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use rustbgpd_mrt::codec::WarmSnapshotBudget;
use rustbgpd_mrt::{
    MAX_WARM_BUNDLE_SNAPSHOT_BYTES, WarmBundleDirectory, WarmBundleFamilyV1, WarmBundleIdentityV1,
    WarmBundlePolicyInputV1, WarmBundleViewKindV1, WarmBundleViewV1,
    resolved_import_policy_digest_v1, write_warm_bundle_bounded,
};
use rustbgpd_rib::{RibManager, RibUpdate, WarmMrtSnapshotBudget, WarmMrtSnapshotView};
use rustbgpd_telemetry::metrics::SighupReloadOutcome as SighupReloadMetricOutcome;
use rustbgpd_telemetry::{BgpMetrics, LOG_FLUSH_LIMIT, flush_logs, init_logging, write_stderr};
use rustbgpd_transport::{
    BgpListener, ListenerSocketOptions, TcpAoAlgorithm, TcpAoConfig as TransportTcpAoConfig,
    TcpAoKeyring, TcpAoListenerKey, TcpAoListenerOwnerKind,
};
#[cfg(test)]
use serde::Deserialize;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::{Id, JoinError, JoinHandle, JoinSet};
use tracing::{error, info, warn};

use crate::config::{
    AcceptedConfigSnapshot, Config, GrpcListener, GrpcMaxTier, GrpcRoleConfig,
    UnpolicedEbgpBoundary,
};
use crate::config::{
    md5_listener_key_for_dynamic_range, md5_listener_key_for_neighbor,
    ttl_security_listener_policy_for_dynamic_range, ttl_security_listener_policy_for_neighbor,
};
use crate::config_persister::{ConfigMutation, ConfigPersister};
pub(crate) use crate::gr_restart_marker::{
    GR_RESTART_MARKER_FILE, GR_RESTART_MARKER_V1, GR_RESTART_MARKER_V2, GR_RESTART_MARKER_V3,
    GrRestartClockDomain, GrRestartMarker, ValidGrRestartMarker, canonical_boot_id,
    encode_gr_restart_marker, read_gr_restart_marker_file, valid_checkpoint_generation,
};
use crate::gr_restart_marker::{GrRestartClockSample, sample_gr_restart_clock};
#[cfg(test)]
use crate::gr_restart_marker::{parse_boottime_offset, validate_gr_restart_marker};
use crate::peer_manager::PeerManager;
use crate::reload::{
    BMP_SWITCH_PENDING_TARGET, ReloadStepError, SighupAuthority, SighupEffect, SighupReloadError,
    SighupReloadOutcome, SighupReloadPlan, SighupReloadTrace, SighupReloadTraceHandle,
    finalize_sighup_authority, reload_config_with_tcp_ao_recorded, run_config_bridge_accepted,
    runtime_config_snapshot_accepted,
};
#[cfg(test)]
pub(crate) use crate::runtime_state::WARM_BUNDLE_DIRECTORY;
pub(crate) use crate::runtime_state::{
    PinnedRuntimeStateDirectory, open_state_child_directory, verify_mrt_output_dir_ancestors,
};
use rustbgpd_api::health_probe::DaemonGate;
use rustbgpd_api::owner_publication::{
    OWNER_PUBLICATION_TIMEOUT, dispatch_configured_owner_publication,
};
use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation;
use rustbgpd_api::peer_types::{
    EnqueuedOperatorQuery, ImportValidationDependency, PeerManagerCommand,
    PeerManagerNeighborConfig, PeerManagerReadinessQuery, WarmCheckpointCapture,
    WarmCheckpointSession,
};
use rustbgpd_api::rpki_service::{CacheEndpoint, CacheQueries};
use rustbgpd_api::runtime_config_settlement::{
    AMBIGUOUS_CONFIG_EXIT_STATUS, OwnedRuntimeConfigOutcome, OwnedRuntimeConfigRequestContext,
    RuntimeConfigOperationKind, RuntimeConfigSettlementPhase, RuntimeConfigSettlementWatchdog,
};
use rustbgpd_api::server::{
    ConfigMutationGateFn, ConfigTransactionApplyError, ListenerConfig as GrpcListenerConfig,
    ListenerEndpoint, RuntimeConfigCoordinator, ServeConfig,
};
use rustbgpd_wire::{Afi, Safi};

const WARM_CHECKPOINT_DEADLINE: Duration = Duration::from_secs(30);
/// Terminal bound for shutdown GR restart marker publication and removal.
/// The marker is tiny next to the 30-second warm-checkpoint budget, but its
/// open/write/sync/rename sequence hits the same filesystem: a hung mount
/// must not stall daemon exit.
const GR_MARKER_IO_DEADLINE: Duration = Duration::from_secs(5);
/// What `PrepareRestart` writes and removes to test the write of the marker.
/// No start reads it.
const GR_RESTART_CHECK_FILE: &str = "gr-restart-check.toml";
/// Bound on each shutdown wait for runtime-config work that no settlement
/// owner holds: a coordinator permit whose holder has not registered its
/// owner yet, and the join of a SIGHUP task once the coordinator is quiet.
/// Every caller that takes the permit goes on to register an owner, so this
/// covers only the window between `acquire()` and `register_owned()`, which
/// the drain loop re-checks. An owned mutation is never subject to it; only
/// the settlement watchdog ends that wait. What is left completes in one
/// actor round trip, so the bound matches the five-second actor drains below
/// rather than any mutation budget.
const RUNTIME_CONFIG_DRAIN_DEADLINE: Duration = Duration::from_secs(5);
/// Shared by primary queue admission and the entire `BeginClose` turn,
/// including time behind a paced departure or first group build.
const RIB_BEGIN_CLOSE_DEADLINE: Duration = Duration::from_secs(5);
static MARKER_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static WARM_CHECKPOINT_REVISION: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ManagedNetdevMetricLabel {
    class: &'static str,
    name: String,
    desired: bool,
    state: &'static str,
}

fn update_managed_netdev_metrics(
    metrics: &BgpMetrics,
    previous: &mut BTreeSet<ManagedNetdevMetricLabel>,
    rows: &[rustbgpd_evpn::ManagedNetdevStatus],
) {
    let mut current = BTreeSet::new();
    for row in rows {
        let label = ManagedNetdevMetricLabel {
            class: row.class.as_str(),
            name: row.name.clone(),
            desired: row.desired,
            state: row.state.as_str(),
        };
        metrics.set_evpn_managed_netdev_state(
            label.class,
            &label.name,
            label.desired,
            label.state,
            1,
        );
        current.insert(label);
    }

    for stale in previous.difference(&current) {
        metrics.remove_evpn_managed_netdev_state(
            stale.class,
            &stale.name,
            stale.desired,
            stale.state,
        );
    }
    *previous = current;
}

type ApplyFailureMetricLabel = (
    Option<rustbgpd_evpn::EvpnInstanceId>,
    &'static str,
    &'static str,
);

/// Remote Type 5 drops for the API: those of the projection, and those of the
/// kernel install from the last dataplane report. Their reasons differ.
fn remote_ip_prefix_drops(
    projection: &evpn_dataplane::RemoteIpPrefixDropCounts,
    install: &evpn_dataplane::RemoteIpPrefixDropCounts,
) -> Vec<rustbgpd_api::evpn_service::RemoteIpPrefixDropCount> {
    projection
        .iter()
        .chain(install)
        .map(
            |((vrf, reason), count)| rustbgpd_api::evpn_service::RemoteIpPrefixDropCount {
                vrf: vrf.clone(),
                reason: reason.clone(),
                count: *count,
            },
        )
        .collect()
}

fn update_current_apply_failure_metrics(
    metrics: &BgpMetrics,
    previous: &mut BTreeSet<ApplyFailureMetricLabel>,
    report: &rustbgpd_evpn::DataplaneReport,
) {
    let current = &report.current_apply_failures;
    let current_labels: BTreeSet<_> = current.keys().copied().collect();
    for (vni, kind, class) in previous.difference(&current_labels) {
        let vni = vni.map_or_else(|| "unscoped".to_string(), |vni| vni.as_u32().to_string());
        metrics.remove_evpn_current_apply_failures(&vni, kind, class);
    }
    for ((vni, kind, class), count) in current {
        let vni = vni.map_or_else(|| "unscoped".to_string(), |vni| vni.as_u32().to_string());
        metrics.set_evpn_current_apply_failures(
            &vni,
            kind,
            class,
            i64::try_from(*count).unwrap_or(i64::MAX),
        );
    }
    *previous = current_labels;
}

#[derive(Default)]
struct IpVrfMetricLabels {
    observed: BTreeSet<String>,
    installed: BTreeSet<String>,
}

/// Publish route gauges using this pass's IP-VRF definitions. Remove gauges
/// for deleted VRFs; the forwarder counts filtered routes before broadcast.
fn update_evpn_ip_vrf_route_metrics(
    metrics: &BgpMetrics,
    previous: &mut IpVrfMetricLabels,
    report: &rustbgpd_evpn::DataplaneReport,
) {
    let definitions = &report.ip_vrf_definitions;
    let live: BTreeSet<&str> = definitions.iter().map(|vrf| vrf.name.as_str()).collect();
    if let Some(dump) = report.ip_vrf_routes.as_ref() {
        // Only a VRF the dump covers gets an observed value; a configured
        // VRF whose readiness was never read keeps its last value.
        for (vrf_id, rows) in &dump.observations {
            if let Some(vrf) = definitions.get_by_id(*vrf_id) {
                metrics.set_evpn_ip_vrf_observed_routes(
                    &vrf.name,
                    i64::try_from(rows.len()).unwrap_or(i64::MAX),
                );
                previous.observed.insert(vrf.name.clone());
            }
        }
    }
    // Prune on every pass, even when the dump failed or was skipped, so a
    // deleted VRF does not keep its observed gauge.
    previous.observed.retain(|name| {
        live.contains(name.as_str()) || {
            metrics.remove_evpn_ip_vrf_observed_routes(name);
            false
        }
    });
    for vrf in definitions.iter() {
        let count = report
            .ip_vrf_installed_routes
            .get(&vrf.id)
            .copied()
            .unwrap_or(0);
        metrics.set_evpn_ip_vrf_installed_routes(&vrf.name, i64::from(count));
        previous.installed.insert(vrf.name.clone());
    }
    previous.installed.retain(|name| {
        live.contains(name.as_str()) || {
            metrics.remove_evpn_ip_vrf_installed_routes(name);
            false
        }
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrRestartMarkerWriteOutcome {
    version: u8,
    checkpoint_generation: Option<String>,
    degraded_reason: Option<String>,
}

impl GrRestartMarkerWriteOutcome {
    fn warn_on_clock_fallback(&self, marker: &std::path::Path) {
        if let Some(reason) = self.degraded_reason.as_deref() {
            warn!(
                marker = %marker.display(),
                marker_version = self.version,
                %reason,
                "published GR restart marker with wall-clock fallback because boottime protection was unavailable"
            );
        }
    }
}

#[derive(Debug)]
struct GrRestartMarkerWriteError {
    error: std::io::Error,
    visible_outcome: Option<GrRestartMarkerWriteOutcome>,
}

impl std::fmt::Display for GrRestartMarkerWriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(formatter)
    }
}

impl std::error::Error for GrRestartMarkerWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<std::io::Error> for GrRestartMarkerWriteError {
    fn from(error: std::io::Error) -> Self {
        Self {
            error,
            visible_outcome: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrRestartMarkerDurability {
    DirectorySynced,
    VisibleDirectorySyncUncertain,
}

impl GrRestartMarkerDurability {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DirectorySynced => "directory_synced",
            Self::VisibleDirectorySyncUncertain => "visible_directory_sync_uncertain",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VisibleGrRestartMarker {
    outcome: GrRestartMarkerWriteOutcome,
    durability: GrRestartMarkerDurability,
}

#[derive(Debug)]
struct GrRestartMarkerPublicationResult {
    visible: Option<VisibleGrRestartMarker>,
    initial_error: Option<GrRestartMarkerWriteError>,
    fallback_error: Option<GrRestartMarkerWriteError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrRestartExpiryAuthority {
    Boottime,
    Wall,
}

impl GrRestartExpiryAuthority {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Boottime => "boottime",
            Self::Wall => "wall_fallback",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrRestartMarkerResolution {
    remaining: Duration,
    authority: GrRestartExpiryAuthority,
    fallback_reason: Option<String>,
}

#[derive(Debug)]
struct WarmCheckpointPlan {
    views: Vec<WarmBundleViewV1>,
    rib_views: Vec<WarmMrtSnapshotView>,
    policy_inputs: Vec<WarmBundlePolicyInputV1>,
    add_path_receive: Vec<rustbgpd_mrt::codec::MrtAddPathReceiveProfile>,
}

fn stream_plan_runtime_state_authority(
    directory: Option<&PinnedRuntimeStateDirectory>,
) -> Option<rustbgpd_api::server::StreamPlanStorage> {
    directory.and_then(|directory| match directory.file.try_clone() {
        Ok(file) => Some(rustbgpd_api::server::StreamPlanStorage {
            directory: Arc::new(file),
            display_path: directory.display_path.clone(),
        }),
        Err(error) => {
            warn!(%error, "streamed config-plan runtime-state authority unavailable");
            None
        }
    })
}

/// Serialized descriptor-relative restart marker I/O. The shared lock closes
/// the boot-expiry versus coordinated-shutdown publication race inside this
/// process; exact identity comparison prevents an inherited timer from
/// deleting a replacement marker.
#[derive(Debug, Clone)]
struct GrRestartMarkerStore {
    directory: Arc<PinnedRuntimeStateDirectory>,
    io_lock: Arc<Mutex<()>>,
    /// The name that writes and removals use.
    file_name: Cow<'static, str>,
    /// Ends the names of the loss files of a VRF. Empty for the global table.
    loss_suffix: String,
    /// The loss files have their own lock: a disk that hangs on one of them
    /// must not hold up the marker, which keeps the routes at the neighbors.
    loss_lock: Arc<Mutex<()>>,
}

/// The longest time a neighbor may hold our routes after the end of its
/// session. A forwarding loss lasts that long, not only for the restart
/// window: with LLGR a neighbor can return hours later. Dynamic neighbors have
/// no planned-restart roster, but can retain routes after a close, too.
fn loss_retention(config: &Config) -> Duration {
    let dynamic = config
        .dynamic_neighbors
        .iter()
        .filter_map(|range| config.peer_groups.get(&range.peer_group))
        .filter(|group| group.graceful_restart.unwrap_or(true))
        .map(|group| {
            gr_retention_secs(
                group.gr_restart_time.unwrap_or(120),
                group.llgr_stale_time.unwrap_or(0),
            )
        })
        .max();
    Duration::from_secs(
        dynamic
            .max(max_gr_seconds(config, gr_retention_secs))
            .unwrap_or(0),
    )
}

/// What a stop takes away, and for how long a neighbor may hold routes to it.
/// The config can have shorter timers than the sessions: dynamic neighbors and
/// neighbors that are down still use those of their last OPEN.
fn losses_of_stop(
    state: &forwarding_state::ForwardingState,
    config: &Config,
) -> ([bool; 4], Duration) {
    (
        state.shutdown_families(),
        loss_retention(config).max(state.advertised_retention()),
    )
}

// Independent expiries: a second crash can lose a different family. These
// files never grant Restart State or bind a checkpoint. Older daemons ignore
// them, and the strict gr-restart.toml schema stays unchanged.
const LOSS_FILES: [&str; 4] = [
    "gr-loss-ipv4.toml",
    "gr-loss-ipv6.toml",
    "gr-loss-evpn.toml",
    "gr-loss-vpn.toml",
];

/// Time left of a loss, and whether the wall clock was set back since its
/// write. Only then can more than the whole recorded time be left; the loss
/// then begins again, at most for that time. The timers of the present config
/// don't count. `unrecorded` is the limit for a file without that time.
fn loss_remaining(marker: &ValidGrRestartMarker, unrecorded: Duration) -> Option<(Duration, bool)> {
    let loss = resolve_gr_restart_marker(
        marker,
        SystemTime::now(),
        sample_gr_restart_clock(),
        Some(u64::MAX),
    )?;
    let whole = marker.duration.unwrap_or(unrecorded);
    let clock_changed = loss.authority == GrRestartExpiryAuthority::Wall && loss.remaining > whole;
    Some(if clock_changed {
        (whole, true)
    } else {
        (loss.remaining, false)
    })
}

fn warn_late_forwarding_loss(deadline: Duration) {
    warn!(
        deadline_secs = deadline.as_secs(),
        "writing the forwarding loss took too long; the next OPEN may overstate forwarding preservation"
    );
}

impl forwarding_state::RecoveryWriter for GrRestartMarkerStore {
    fn record(&self, families: [bool; 4], until: StdInstant) {
        self.record_within(GR_MARKER_IO_DEADLINE, families, until);
    }
}

impl GrRestartMarkerStore {
    /// The same store, for the losses of one VRF: its neighbors must not
    /// answer for the routes of the global table, nor the other way around.
    fn for_vrf(&self, vrf: &str) -> Self {
        Self {
            loss_suffix: format!("-vrf-{vrf}"),
            ..self.clone()
        }
    }

    fn loss_file(&self, file_name: &'static str) -> Self {
        let file_name = match file_name.strip_suffix(".toml") {
            Some(name) if !self.loss_suffix.is_empty() => {
                format!("{name}{}.toml", self.loss_suffix).into()
            }
            _ => file_name.into(),
        };
        Self {
            file_name,
            io_lock: Arc::clone(&self.loss_lock),
            ..self.clone()
        }
    }

    /// [`load_forwarding_loss`] for callers that cannot await.
    fn restart_loss_within(
        &self,
        deadline: Duration,
        until: StdInstant,
    ) -> forwarding_state::RestartLoss {
        let (loss, read) = self.start_loss(until);
        let (reply, done) = std::sync::mpsc::channel();
        let started = std::thread::Builder::new()
            .name("gr-marker-io".to_string())
            .spawn(move || {
                read();
                let _ = reply.send(());
            });
        if started.is_err() || done.recv_timeout(deadline).is_err() {
            warn_late_loss_read();
        }
        loss
    }

    /// The losses of earlier runs and the work that reads them. Every family
    /// counts as lost until that ends, also if it ends late.
    fn start_loss(
        &self,
        until: StdInstant,
    ) -> (
        forwarding_state::RestartLoss,
        impl FnOnce() + Send + 'static,
    ) {
        let loss = forwarding_state::RestartLoss {
            inherited: Arc::default(),
            until,
            writer: Box::new(self.clone()),
        };
        let (reader, inherited) = (self.clone(), Arc::clone(&loss.inherited));
        let read = move || {
            let _ = inherited.set(reader.inherited_losses(until));
        };
        (loss, read)
    }

    /// [`persist_forwarding_loss`] for callers that cannot await. A late write
    /// goes on and can only extend a record.
    fn record_within(&self, deadline: Duration, families: [bool; 4], until: StdInstant) {
        let remaining = until.saturating_duration_since(StdInstant::now());
        if remaining.is_zero() {
            return;
        }
        let writer = self.clone();
        let (reply, done) = std::sync::mpsc::channel();
        let started = std::thread::Builder::new()
            .name("gr-marker-io".to_string())
            .spawn(move || {
                writer.record_losses(families, remaining);
                let _ = reply.send(());
            });
        if started.is_err() || done.recv_timeout(deadline).is_err() {
            warn_late_forwarding_loss(deadline);
        }
    }

    fn record_losses(&self, families: [bool; 4], duration: Duration) {
        for (name, lost) in LOSS_FILES.into_iter().zip(families) {
            if lost && let Err(error) = self.loss_file(name).extend_loss(duration) {
                warn!(name, %error, "could not persist forwarding loss; the next OPEN may overstate forwarding preservation");
            }
        }
    }

    /// A loss on disk is only ever extended, never shortened, until its own
    /// end: a neighbor still down since then uses the timers of its old OPEN.
    fn extend_loss(&self, duration: Duration) -> Result<(), String> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| "forwarding-loss I/O lock was poisoned".to_string())?;
        if let Ok(Some(marker)) = self.read_locked()
            && loss_remaining(&marker, duration).is_some_and(|(remaining, _)| remaining >= duration)
        {
            return Ok(());
        }
        self.write_locked(
            duration,
            None,
            MarkerFaultPoint::None,
            SystemTime::now(),
            sample_gr_restart_clock(),
        )
        .map(drop)
        .map_err(|error| error.to_string())
    }

    #[cfg(test)]
    fn restart_loss(&self, until: StdInstant) -> forwarding_state::RestartLoss {
        forwarding_state::RestartLoss {
            inherited: Arc::new(self.inherited_losses(until).into()),
            until,
            writer: Box::new(self.clone()),
        }
    }

    /// Read and repair the losses of earlier runs. `until` is the end of one
    /// that has no time of its own.
    fn inherited_losses(&self, until: StdInstant) -> [Option<StdInstant>; 4] {
        LOSS_FILES.map(|name| {
            let file = self.loss_file(name);
            // For the whole decision: a caller that gave up waiting for this
            // may record a longer loss next.
            let _guard = file
                .io_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rewrite = |duration| {
                file.write_locked(
                    duration,
                    None,
                    MarkerFaultPoint::None,
                    SystemTime::now(),
                    sample_gr_restart_clock(),
                )
            };
            let marker = match file.read_locked() {
                Ok(Some(marker)) => marker,
                Ok(None) => return None,
                Err(error) => {
                    // Assume the loss and give it a time. Left as it is, the
                    // file would clear the bits at every start.
                    let remaining = until.saturating_duration_since(StdInstant::now());
                    let replaced = rewrite(remaining);
                    warn!(name, %error, replaced = replaced.is_ok(), "unreadable forwarding loss; keeping forwarding bits clear while neighbors may hold routes");
                    return Some(until);
                }
            };
            let now = StdInstant::now();
            let limit = until.saturating_duration_since(now);
            let Some((remaining, clock_changed)) = loss_remaining(&marker, limit) else {
                if let Err(error) = file.remove_locked() {
                    warn!(name, %error, "could not remove expired forwarding loss");
                }
                return None;
            };
            // Bind the loss to this boot, so that the next start does not
            // begin it again.
            if clock_changed && let Err(error) = rewrite(remaining) {
                warn!(name, %error, "could not rewrite forwarding loss after a clock change");
            }
            Some(now + remaining)
        })
    }
}

impl GrRestartMarkerStore {
    fn new(directory: Arc<PinnedRuntimeStateDirectory>) -> Self {
        Self {
            directory,
            io_lock: Arc::new(Mutex::new(())),
            file_name: GR_RESTART_MARKER_FILE.into(),
            loss_suffix: String::new(),
            loss_lock: Arc::new(Mutex::new(())),
        }
    }

    fn display_path(&self) -> PathBuf {
        self.directory.display_path.join(&*self.file_name)
    }

    /// Whether a stop could write its marker now: the same writes under a name
    /// that no start reads, once for the marker and once for its renewal while
    /// the first one is there. The marker itself is not touched. The lock is
    /// its own, so a disk that hangs here does not hold up marker I/O.
    fn check_writable(&self, fault: MarkerFaultPoint) -> Result<(), String> {
        use nix::fcntl::AtFlags;
        use nix::sys::stat::{SFlag, fstatat};

        // Rename onto a directory fails with EISDIR after the spare writes
        // succeeded. Check the real marker entry without modifying it.
        match fstatat(
            &self.directory.file,
            &*self.file_name,
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(stat)
                if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFDIR =>
            {
                return Err(format!(
                    "{} cannot be written: the marker path is a directory",
                    self.display_path().display()
                ));
            }
            Ok(_) | Err(nix::errno::Errno::ENOENT) => {}
            Err(error) => {
                return Err(format!(
                    "{} cannot be written: {error}",
                    self.display_path().display()
                ));
            }
        }
        let check = Self {
            file_name: GR_RESTART_CHECK_FILE.into(),
            ..Self::new(Arc::clone(&self.directory))
        };
        let result = (0..2).try_for_each(|_| {
            match check.write_inner(Duration::ZERO, None, fault) {
                // The stop counts a visible marker as written, too.
                Err(error) if error.visible_outcome.is_none() => Err(format!(
                    "{} cannot be written: {error}",
                    self.display_path().display()
                )),
                _ => Ok(()),
            }
        });
        let _ = check.remove();
        result
    }

    fn read(&self) -> Result<Option<ValidGrRestartMarker>, String> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| "restart-marker I/O lock was poisoned".to_string())?;
        self.read_locked()
    }

    fn read_locked(&self) -> Result<Option<ValidGrRestartMarker>, String> {
        if self.file_name == GR_RESTART_MARKER_FILE {
            read_gr_restart_marker_file(&self.directory)
        } else {
            gr_restart_marker::read_named_marker(&self.directory, &self.file_name)
        }
    }

    fn write_selected(
        &self,
        restart_duration: Duration,
        checkpoint_generation: Option<&str>,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        self.write_inner(
            restart_duration,
            checkpoint_generation,
            MarkerFaultPoint::None,
        )
    }

    fn write_inner(
        &self,
        restart_duration: Duration,
        checkpoint_generation: Option<&str>,
        fault: MarkerFaultPoint,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        let wall_now = SystemTime::now();
        let clock_sample = sample_gr_restart_clock();
        self.write_inner_with_sample(
            restart_duration,
            checkpoint_generation,
            fault,
            wall_now,
            clock_sample,
        )
    }

    fn write_inner_with_sample(
        &self,
        restart_duration: Duration,
        checkpoint_generation: Option<&str>,
        fault: MarkerFaultPoint,
        wall_now: SystemTime,
        clock_sample: Result<GrRestartClockSample, String>,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| std::io::Error::other("restart-marker I/O lock was poisoned"))?;
        self.write_locked(
            restart_duration,
            checkpoint_generation,
            fault,
            wall_now,
            clock_sample,
        )
    }

    fn write_locked(
        &self,
        restart_duration: Duration,
        checkpoint_generation: Option<&str>,
        fault: MarkerFaultPoint,
        wall_now: SystemTime,
        clock_sample: Result<GrRestartClockSample, String>,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        use nix::fcntl::{OFlag, openat, renameat};
        use nix::sys::stat::Mode;
        use nix::unistd::{UnlinkatFlags, unlinkat};

        if checkpoint_generation.is_some_and(|generation| !valid_checkpoint_generation(generation))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid checkpoint generation",
            )
            .into());
        }
        let expires_at = wall_now
            .checked_add(restart_duration)
            .ok_or_else(|| std::io::Error::other("marker wall expiry overflows system clock"))?;
        let expires_at_unix = expires_at
            .duration_since(UNIX_EPOCH)
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .as_secs();
        let (mut marker, outcome) = build_gr_restart_marker(
            expires_at_unix,
            restart_duration,
            checkpoint_generation,
            clock_sample,
        );
        if self.file_name.starts_with("gr-loss-") {
            marker.duration_ms = u64::try_from(restart_duration.as_millis()).ok();
        }
        let encoded = encode_gr_restart_marker(&marker).map_err(std::io::Error::other)?;
        let sequence = MARKER_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(
            ".{}.tmp.{}.{}",
            self.file_name,
            std::process::id(),
            sequence
        );
        let mut renamed = false;
        let result = (|| -> std::io::Result<()> {
            marker_fail_if(fault, MarkerFaultPoint::Write)?;
            let fd = openat(
                &self.directory.file,
                temp_name.as_str(),
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_CLOEXEC
                    | OFlag::O_NOFOLLOW,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
            let mut temp = File::from(fd);
            temp.write_all(encoded.as_bytes())?;
            marker_fail_if(fault, MarkerFaultPoint::FileSync)?;
            temp.sync_all()?;
            drop(temp);
            marker_fail_if(fault, MarkerFaultPoint::Rename)?;
            renameat(
                &self.directory.file,
                temp_name.as_str(),
                &self.directory.file,
                &*self.file_name,
            )
            .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
            renamed = true;
            marker_fail_if(fault, MarkerFaultPoint::DirectorySync)?;
            self.directory.file.sync_all()
        })();
        if result.is_err() {
            let _ = unlinkat(
                &self.directory.file,
                temp_name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            );
        }
        result
            .map(|()| outcome.clone())
            .map_err(|error| GrRestartMarkerWriteError {
                error,
                visible_outcome: renamed.then_some(outcome),
            })
    }

    fn remove(&self) -> std::io::Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| std::io::Error::other("restart-marker I/O lock was poisoned"))?;
        self.remove_locked()
    }

    fn remove_if_matches(&self, expected: &ValidGrRestartMarker) -> std::io::Result<bool> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| std::io::Error::other("restart-marker I/O lock was poisoned"))?;
        let current = self.read_locked().map_err(std::io::Error::other)?;
        // Compare the exact file-byte identity, not just parsed semantics. A
        // replacement marker can deliberately carry the same expiry and
        // generation with different bytes; it belongs to a newer publisher
        // and must survive this inherited timer.
        if expected.storage_sha256.is_none()
            || current.as_ref().and_then(|marker| marker.storage_sha256) != expected.storage_sha256
        {
            return Ok(false);
        }
        self.remove_locked()?;
        Ok(true)
    }

    fn remove_locked(&self) -> std::io::Result<()> {
        use nix::errno::Errno;
        use nix::unistd::{UnlinkatFlags, unlinkat};

        match unlinkat(
            &self.directory.file,
            &*self.file_name,
            UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) | Err(Errno::ENOENT) => Ok(()),
            Err(error) => Err(std::io::Error::from_raw_os_error(error as i32)),
        }
    }
}

fn publish_gr_restart_marker_with_fallback<F>(
    checkpoint_generation: Option<&str>,
    mut publish: F,
) -> GrRestartMarkerPublicationResult
where
    F: FnMut(Option<&str>) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError>,
{
    match publish(checkpoint_generation) {
        Ok(outcome) => GrRestartMarkerPublicationResult {
            visible: Some(VisibleGrRestartMarker {
                outcome,
                durability: GrRestartMarkerDurability::DirectorySynced,
            }),
            initial_error: None,
            fallback_error: None,
        },
        Err(initial_error) => {
            let initial_visible = initial_error.visible_outcome.clone();
            if checkpoint_generation.is_none() {
                return GrRestartMarkerPublicationResult {
                    visible: initial_visible.map(|outcome| VisibleGrRestartMarker {
                        outcome,
                        durability: GrRestartMarkerDurability::VisibleDirectorySyncUncertain,
                    }),
                    initial_error: Some(initial_error),
                    fallback_error: None,
                };
            }

            match publish(None) {
                Ok(outcome) => GrRestartMarkerPublicationResult {
                    visible: Some(VisibleGrRestartMarker {
                        outcome,
                        durability: GrRestartMarkerDurability::DirectorySynced,
                    }),
                    initial_error: Some(initial_error),
                    fallback_error: None,
                },
                Err(fallback_error) => {
                    let final_visible = fallback_error.visible_outcome.clone().or(initial_visible);
                    GrRestartMarkerPublicationResult {
                        visible: final_visible.map(|outcome| VisibleGrRestartMarker {
                            outcome,
                            durability: GrRestartMarkerDurability::VisibleDirectorySyncUncertain,
                        }),
                        initial_error: Some(initial_error),
                        fallback_error: Some(fallback_error),
                    }
                }
            }
        }
    }
}

/// Run one small GR restart marker operation on a dedicated OS thread,
/// bounded by `deadline`. Returns `None` when the deadline fires or the
/// thread cannot start. Like the warm-checkpoint writer, this avoids Tokio's
/// blocking pool: a timed-out `spawn_blocking` task cannot be cancelled and
/// the runtime waits for it during shutdown, defeating the bound. A late
/// worker is left detached and its result discarded.
async fn bounded_gr_marker_io<T, F>(deadline: Duration, operation: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (reply, receiver) = oneshot::channel();
    if std::thread::Builder::new()
        .name("gr-marker-io".to_string())
        .spawn(move || {
            let _ = reply.send(operation());
        })
        .is_err()
    {
        return None;
    }
    match tokio::time::timeout(deadline, receiver).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(_)) | Err(_) => None,
    }
}

/// Answer the marker checks of `PrepareRestart` one at a time on their own OS
/// thread. The caller bounds its wait; a disk that hangs holds only this
/// thread, and no second check follows the first one onto it. If the thread
/// cannot start, the closed channel refuses every preparation.
fn spawn_restart_marker_checks(
    store: GrRestartMarkerStore,
) -> rustbgpd_api::health_probe::RestartMarkerCheckTx {
    let (requests, mut receiver) = mpsc::channel::<oneshot::Sender<Result<(), String>>>(1);
    let _ = std::thread::Builder::new()
        .name("gr-marker-check".to_string())
        .spawn(move || {
            while let Some(reply) = receiver.blocking_recv() {
                if !reply.is_closed() {
                    let _ = reply.send(store.check_writable(MarkerFaultPoint::None));
                }
            }
        });
    requests
}

/// Write a marker that is already in place again, so that its time starts now.
/// `Err` says why no new marker is visible; the old one is then still there.
async fn renew_gr_restart_marker(
    store: &GrRestartMarkerStore,
    restart_duration: Duration,
    checkpoint_generation: Option<String>,
) -> Result<(), String> {
    let writer = store.clone();
    match bounded_gr_marker_io(GR_MARKER_IO_DEADLINE, move || {
        writer.write_selected(restart_duration, checkpoint_generation.as_deref())
    })
    .await
    {
        Some(Ok(_)) => Ok(()),
        Some(Err(error)) if error.visible_outcome.is_some() => Ok(()),
        Some(Err(error)) => Err(error.to_string()),
        None => Err("the write took too long".to_owned()),
    }
    .inspect_err(|error| {
        warn!(
            marker = %store.display_path().display(),
            %error,
            "the GR restart marker could not be written again before the sessions close; it runs out earlier"
        );
    })
}

fn warn_late_loss_read() {
    warn!(
        deadline_secs = GR_MARKER_IO_DEADLINE.as_secs(),
        "reading the forwarding losses takes too long; keeping all forwarding bits clear until it ends"
    );
}

/// Load the forwarding losses of earlier runs. If the disk takes too long, the
/// start goes on and every family counts as lost until the read ends.
async fn load_forwarding_loss(
    store: &GrRestartMarkerStore,
    until: StdInstant,
) -> forwarding_state::RestartLoss {
    let (loss, read) = store.start_loss(until);
    if bounded_gr_marker_io(GR_MARKER_IO_DEADLINE, read)
        .await
        .is_none()
    {
        warn_late_loss_read();
    }
    loss
}

/// What the global table or one VRF forwarded until this stop, and the store
/// for its loss files. The time is that of the sessions of this table.
#[derive(Clone)]
struct TableLoss {
    store: GrRestartMarkerStore,
    families: [bool; 4],
    retention: Duration,
}

fn forwarding_losses(
    store: &GrRestartMarkerStore,
    config: &Config,
    global: &forwarding_state::ForwardingState,
    vrfs: &vrf_runtime::VrfRuntimes,
    restart_time: Duration,
) -> Vec<TableLoss> {
    let loss = |store, state: &forwarding_state::ForwardingState| {
        let (families, retention) = losses_of_stop(state, config);
        TableLoss {
            store,
            families,
            retention: retention.max(restart_time),
        }
    };
    std::iter::once(loss(store.clone(), global))
        .chain(
            (vrfs.tables().into_iter())
                .map(|(vrf, table)| loss(store.for_vrf(&vrf), &table.forwarding_state)),
        )
        .collect()
}

/// Write the forwarding losses of a stop. They come after the marker and have
/// their own time limit, so a slow disk costs at most the record of a loss,
/// never the restart. A late writer goes on while the daemon stops.
async fn persist_forwarding_loss(mut losses: Vec<TableLoss>) {
    losses.retain(|loss| loss.families.contains(&true) && !loss.retention.is_zero());
    if losses.is_empty() {
        return;
    }
    if bounded_gr_marker_io(GR_MARKER_IO_DEADLINE, move || {
        for loss in losses {
            loss.store.record_losses(loss.families, loss.retention);
        }
    })
    .await
    .is_none()
    {
        warn_late_forwarding_loss(GR_MARKER_IO_DEADLINE);
    }
}

/// Discovery can register a peer before the configured roster starts.
/// Install outbound limits and originate the own prefixes before handing the
/// RIB to either producer, so every session finds them in its first table.
async fn start_rib(
    rib: RibManager,
    tx: &mpsc::Sender<RibUpdate>,
    config: &Config,
) -> Result<JoinHandle<()>, String> {
    let task = tokio::spawn(rib.run());
    if let Err(error) = reload::apply_outbound_prefix_limits(tx, config).await {
        task.abort();
        return Err(error);
    }
    if !config.networks.is_empty() {
        let routes = (config.resolve_networks()).map_err(|error| error.to_string())?;
        info!(configured = routes.len(), "announcing own prefixes");
        let update = RibUpdate::UpdateConfiguredRoutes {
            routes,
            withdrawn: Vec::new(),
        };
        if tx.send(update).await.is_err() {
            return Err("RIB manager exited before the own prefixes were stored".to_string());
        }
    }
    Ok(task)
}

const fn grpc_max_tier_to_auth_tier(value: GrpcMaxTier) -> rustbgpd_api::authz::AuthTier {
    match value {
        GrpcMaxTier::Read => rustbgpd_api::authz::AuthTier::Read,
        GrpcMaxTier::SensitiveRead => rustbgpd_api::authz::AuthTier::SensitiveRead,
        GrpcMaxTier::Mutating => rustbgpd_api::authz::AuthTier::Mutating,
        GrpcMaxTier::OperatorOnly => rustbgpd_api::authz::AuthTier::OperatorOnly,
    }
}

fn fib_runtime_event_to_bgp_event(
    event: &fib_runtime::FibRuntimeEvent,
) -> rustbgpd_api::proto::BgpEvent {
    let (event_type, action, severity) = match event.kind {
        fib_runtime::FibRuntimeEventKind::Installed => (
            rustbgpd_api::proto::BgpEventType::DataplaneRouteInstalled,
            "installed",
            rustbgpd_api::proto::EventSeverity::Info,
        ),
        fib_runtime::FibRuntimeEventKind::Withdrawn => (
            rustbgpd_api::proto::BgpEventType::DataplaneRouteWithdrawn,
            "withdrawn",
            rustbgpd_api::proto::EventSeverity::Info,
        ),
        fib_runtime::FibRuntimeEventKind::Failed => (
            rustbgpd_api::proto::BgpEventType::DataplaneRouteFailed,
            "failed",
            rustbgpd_api::proto::EventSeverity::Warning,
        ),
    };
    let prefix = event.prefix.addr_string();
    let prefix_length = u32::from(event.prefix.prefix_len());
    let next_hop = event.next_hop.map_or_else(String::new, |ip| ip.to_string());
    let peer_address = event.peer.map_or_else(String::new, |ip| ip.to_string());
    let afi_safi = match event.prefix {
        rustbgpd_wire::Prefix::V4(_) => rustbgpd_api::proto::AddressFamily::Ipv4Unicast,
        rustbgpd_wire::Prefix::V6(_) => rustbgpd_api::proto::AddressFamily::Ipv6Unicast,
    } as i32;
    let route = rustbgpd_api::proto::DataplaneRouteEvent {
        source: "fib".to_string(),
        action: action.to_string(),
        table_name: event.table_name.clone(),
        table_id: event.table_id,
        metric: event.metric,
        prefix: prefix.clone(),
        prefix_length,
        next_hop,
        peer_address: peer_address.clone(),
        timestamp_unix_ms: event.timestamp_unix_ms,
        reason: event.reason.clone(),
        peer_interface: event
            .peer_scope
            .peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_string(),
    };

    rustbgpd_api::proto::BgpEvent {
        timestamp_unix_ms: event.timestamp_unix_ms,
        category: rustbgpd_api::proto::EventCategory::Dataplane as i32,
        event_type: event_type as i32,
        severity: severity as i32,
        peer_address,
        previous_peer_address: String::new(),
        prefix: prefix.clone(),
        prefix_length,
        afi_safi,
        summary: format!(
            "dataplane fib route {action} {prefix}/{prefix_length}: {}",
            event.reason
        ),
        target_peer_address: String::new(),
        payload: Some(rustbgpd_api::proto::bgp_event::Payload::DataplaneRoute(
            route,
        )),
    }
}

fn spawn_fib_dataplane_event_bridge(
    mut fib_events: broadcast::Receiver<fib_runtime::FibRuntimeEvent>,
    bgp_events: rustbgpd_api::server::BridgeEvents,
    metrics: BgpMetrics,
) -> JoinHandle<()> {
    metrics.seed_event_stream_lagged("watch_events", "dataplane_route");
    tokio::spawn(async move {
        loop {
            match fib_events.recv().await {
                Ok(event) => {
                    bgp_events.publish(fib_runtime_event_to_bgp_event(&event));
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    warn!(
                        missed,
                        "FIB dataplane event bridge lagged; dropping stale route events"
                    );
                    metrics.record_event_stream_lagged("watch_events", "dataplane_route", missed);
                    bgp_events.record_gap(missed);
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

/// Convert a BFD actor state-change event into a unified gRPC `BgpEvent`
/// (ADR-0067 step 3b). Up → `BfdSessionUp`, any down (Down/`AdminDown`) →
/// `BfdSessionDown`, otherwise `BfdSessionStateChanged`; the full old/new
/// states are always carried in the `BfdSessionEvent` payload.
fn bfd_runtime_event_to_bgp_event(
    event: &bfd_runtime::BfdRuntimeEvent,
) -> rustbgpd_api::proto::BgpEvent {
    use rustbgpd_api::proto;
    let (event_type, severity) = match event.new_state {
        rustbgpd_bfd::SessionState::Up => (
            proto::BgpEventType::BfdSessionUp,
            proto::EventSeverity::Info,
        ),
        rustbgpd_bfd::SessionState::Down | rustbgpd_bfd::SessionState::AdminDown => (
            proto::BgpEventType::BfdSessionDown,
            proto::EventSeverity::Warning,
        ),
        rustbgpd_bfd::SessionState::Init => (
            proto::BgpEventType::BfdSessionStateChanged,
            proto::EventSeverity::Info,
        ),
    };
    let peer_address = event.peer.to_string();
    let old_state = bfd_session_state_to_proto(event.old_state);
    let new_state = bfd_session_state_to_proto(event.new_state);
    let diagnostic = bfd_diagnostic_to_str(event.diagnostic).to_string();
    // The summary names the neighbor as operators select it: scoped
    // (`fe80::1%eth0`) for a link-local peer; the address fields stay bare.
    let mut peer_label = peer_address.clone();
    if !event.peer_interface.is_empty() {
        peer_label = format!("{peer_address}%{}", event.peer_interface);
    }
    let summary = format!("bfd {peer_label} {old_state:?} → {new_state:?} ({diagnostic})");
    proto::BgpEvent {
        timestamp_unix_ms: event.timestamp_unix_ms,
        category: proto::EventCategory::Bfd as i32,
        event_type: event_type as i32,
        severity: severity as i32,
        peer_address: peer_address.clone(),
        previous_peer_address: String::new(),
        prefix: String::new(),
        prefix_length: 0,
        afi_safi: proto::AddressFamily::Unspecified as i32,
        summary,
        target_peer_address: String::new(),
        payload: Some(proto::bgp_event::Payload::Bfd(proto::BfdSessionEvent {
            event_type: event_type as i32,
            peer_address,
            timestamp_unix_ms: event.timestamp_unix_ms,
            old_state: old_state as i32,
            new_state: new_state as i32,
            diagnostic,
            reason: String::new(),
            peer_interface: event.peer_interface.clone(),
        })),
    }
}

fn spawn_bfd_event_bridge(
    mut bfd_events: broadcast::Receiver<bfd_runtime::BfdRuntimeEvent>,
    bgp_events: rustbgpd_api::server::BridgeEvents,
    metrics: BgpMetrics,
) -> JoinHandle<()> {
    metrics.seed_event_stream_lagged("watch_events", "bfd");
    tokio::spawn(async move {
        loop {
            match bfd_events.recv().await {
                Ok(event) => {
                    bgp_events.publish(bfd_runtime_event_to_bgp_event(&event));
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    warn!(
                        missed,
                        "BFD event bridge lagged; dropping stale session events"
                    );
                    metrics.record_event_stream_lagged("watch_events", "bfd", missed);
                    bgp_events.record_gap(missed);
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

const fn grpc_role_to_principal_role(value: GrpcRoleConfig) -> rustbgpd_api::authz::PrincipalRole {
    match value {
        GrpcRoleConfig::Observer => rustbgpd_api::authz::PrincipalRole::Observer,
        GrpcRoleConfig::Automation => rustbgpd_api::authz::PrincipalRole::Automation,
        GrpcRoleConfig::Operator => rustbgpd_api::authz::PrincipalRole::Operator,
    }
}

fn grpc_principal_roles(config: &Config) -> BTreeMap<String, rustbgpd_api::authz::PrincipalRole> {
    config
        .security
        .grpc
        .roles
        .iter()
        .map(|(principal, role)| (principal.clone(), grpc_role_to_principal_role(*role)))
        .collect()
}

/// How long after our shutdown a neighbor keeps our routes, by our settings:
/// the Restart Time plus the Long-Lived Stale Time (RFC 9494 §4.2).
fn gr_retention_secs(restart_time: u16, llgr_stale_time: u32) -> u64 {
    u64::from(restart_time) + u64::from(llgr_stale_time)
}

/// The longest restart window after a start: the Restart Time. A neighbor with
/// LLGR keeps our routes past a short one, so for it the window lasts at least
/// as long as End-of-RIB waits for a neighbor that has not returned.
fn gr_restart_window_secs(restart_time: u16, llgr_stale_time: u32) -> u64 {
    let restart_time = u64::from(restart_time);
    if llgr_stale_time > 0 {
        restart_time.max(rustbgpd_rib::EOR_SOURCE_RETURN_LIMIT.as_secs())
    } else {
        restart_time
    }
}

/// The neighbors that take part in a planned restart: every Graceful Restart
/// neighbor, addressed or interface-only. The selection-deferral roster, the
/// End-of-RIB grace windows, the interface-only Restart State eligibility and
/// the restart window are all derived from this one filter.
fn planned_restart_neighbors<'a>(
    neighbors: impl IntoIterator<Item = &'a config::ResolvedNeighbor>,
) -> impl Iterator<Item = &'a rustbgpd_transport::TransportConfig> {
    neighbors
        .into_iter()
        .map(|neighbor| &neighbor.transport_config)
        .filter(|transport| transport.peer.graceful_restart)
}

/// The RIB's startup name for a planned-restart neighbor: an addressed
/// neighbor's preallocated handle, or an interface-only neighbor's interface
/// (its handle is allocated at its first binding).
fn planned_restart_target(
    transport: &rustbgpd_transport::TransportConfig,
) -> rustbgpd_rib::EorGraceTarget {
    if transport.interface_only {
        rustbgpd_rib::EorGraceTarget::Interface(
            transport
                .peer_interface
                .as_deref()
                .map(std::sync::Arc::from)
                .expect("interface-only neighbor has an interface"),
        )
    } else {
        transport
            .rib_peer
            .current(transport.remote_addr.ip())
            .into()
    }
}

/// The families a planned restart covers toward a neighbor: the Graceful
/// Restart families this daemon advertises to it.
fn planned_restart_families(transport: &rustbgpd_transport::TransportConfig) -> Vec<(Afi, Safi)> {
    transport
        .peer
        .effective_families()
        .into_iter()
        .filter(|family| rustbgpd_fsm::graceful_restart_preserves_family(*family))
        .collect()
}

/// What the RIB derives from a marker-backed planned restart's roster, the
/// startup static and interface-only neighbors. The peer manager derives the
/// interface-only Restart State eligibility from the same roster.
struct PlannedRestart {
    /// RFC 4724 restarting-speaker selection deferral.
    deferral: rustbgpd_rib::SelectionDeferralConfig,
    /// End-of-RIB grace windows.
    eor_grace: rustbgpd_rib::EorGraceConfig,
    /// The neighbors our End-of-RIB waits for; one that is shut down in the
    /// configuration does not connect.
    eor_sources: Vec<rustbgpd_rib::SelectionDeferralWaiterConfig>,
}

fn planned_restart(
    static_neighbors: &[config::ResolvedNeighbor],
    interface_neighbors: &[config::ResolvedNeighbor],
    start_time: tokio::time::Instant,
    restart_deadline: StdInstant,
    replay_owners: &[String],
) -> PlannedRestart {
    let roster = || static_neighbors.iter().chain(interface_neighbors);
    let waiter = |transport: &rustbgpd_transport::TransportConfig| {
        rustbgpd_rib::SelectionDeferralWaiterConfig {
            peer: planned_restart_target(transport),
            families: planned_restart_families(transport),
        }
    };
    PlannedRestart {
        deferral: rustbgpd_rib::SelectionDeferralConfig {
            timeout: restart_deadline.saturating_duration_since(StdInstant::now()),
            waiters: planned_restart_neighbors(roster()).map(waiter).collect(),
        },
        eor_grace: eor_grace_config(roster(), start_time, restart_deadline, replay_owners),
        eor_sources: planned_restart_neighbors(
            roster().filter(|neighbor| neighbor.admin_down.is_none()),
        )
        .map(waiter)
        .collect(),
    }
}

/// The neighbors of one table in a roster sorted by VRF.
fn neighbors_in<'a>(
    sorted: &'a [config::ResolvedNeighbor],
    vrf: Option<&str>,
) -> &'a [config::ResolvedNeighbor] {
    let start = sorted.partition_point(|n| n.transport_config.vrf.as_deref() < vrf);
    let end = sorted.partition_point(|n| n.transport_config.vrf.as_deref() <= vrf);
    &sorted[start..end]
}

/// The window in which routes left by an earlier run wait for `neighbors` to
/// send theirs again, at most `seconds` or their longest restart time.
fn fib_restart_window<'a>(
    rib_manager: &mut RibManager,
    neighbors: impl Iterator<Item = &'a config::ResolvedNeighbor>,
    mut seconds: u16,
    start_time: tokio::time::Instant,
    local_gr_restart_until: Option<StdInstant>,
) -> fib_runtime::RestartWindow {
    let sources = neighbors
        .filter(|neighbor| neighbor.admin_down.is_none())
        .filter_map(|neighbor| {
            let transport = &neighbor.transport_config;
            let families: Vec<_> = transport
                .peer
                .effective_families()
                .into_iter()
                .filter(|family| matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)))
                .collect();
            if families.is_empty() {
                return None;
            }
            if transport.peer.graceful_restart {
                seconds = seconds.max(transport.peer.gr_restart_time);
            }
            Some(rustbgpd_rib::SelectionDeferralWaiterConfig {
                peer: planned_restart_target(transport),
                families,
            })
        })
        .collect();
    let deadline = local_gr_restart_until.map_or_else(
        || {
            start_time
                + Duration::from_secs(if seconds == 0 {
                    120
                } else {
                    u64::from(seconds)
                })
        },
        tokio::time::Instant::from_std,
    );
    fib_runtime::RestartWindow::new(rib_manager.observe_fib_restart(sources), deadline)
}

/// Start the RIB of the `[[vrfs]]` entry `vrf`, which has no `SRv6` settings,
/// and prepare its kernel route writer. `loss` is what an earlier run recorded
/// for it. `None` once shutdown has begun.
fn open_vrf(
    vrfs: &vrf_runtime::VrfRuntimes,
    config: &Config,
    vrf: &config::VrfConfig,
    neighbors: &[config::ResolvedNeighbor],
    (start_time, local_gr_restart_until): (tokio::time::Instant, Option<StdInstant>),
    directory: &Arc<PinnedRuntimeStateDirectory>,
    loss: forwarding_state::RestartLoss,
) -> Option<(vrf_runtime::VrfTable, fib_runtime::Startup)> {
    let tables = config.vrf_fib_tables(vrf);
    let (senders, receivers) = vrf_runtime::rib_channels(resolve_rib_channel_capacity());
    let mut manager = RibManager::new(
        receivers.updates,
        receivers.queries,
        None,
        config.cluster_id(),
        vrfs.metrics(),
    )
    .with_local_as(config.global.asn)
    .with_validation_ranking(config.validation_ranking())
    .with_readiness_queries(receivers.readiness)
    .with_summary_queries(receivers.summaries);
    if !tables.is_empty() {
        manager = manager.with_eager_dataplane_prefix_index();
    }
    if let Some(deadline) = local_gr_restart_until {
        let restart = planned_restart(neighbors, &[], start_time, deadline, &[]);
        manager = manager
            .with_selection_deferral(restart.deferral)
            .with_eor_grace(restart.eor_grace)
            .with_eor_source_wait(
                restart.eor_sources,
                start_time,
                tokio::time::Instant::from_std(deadline),
            );
    }
    let kernel = config.kernel_families_of(Some(&vrf.name));
    let forwarding_state =
        Arc::new(forwarding_state::ForwardingState::for_vrf(&kernel).with_restart_loss(loss));
    let window = (!tables.is_empty()).then(|| {
        fib_restart_window(
            &mut manager,
            neighbors.iter(),
            0,
            start_time,
            local_gr_restart_until,
        )
    });
    let receipt = vrf_runtime::route_receipt(&vrf.name);
    let startup = fib_runtime::prepare(
        fib_runtime::FibRuntimeConfig {
            tables,
            policies: fib_runtime::Policies::default(),
            accepted: None,
            owned_state_path: Some(config.runtime_state_dir().join(receipt)),
            owned_state_directory: Some(Arc::clone(directory)),
            multipath_relax: config.global.multipath_relax,
            link_bandwidth_weighted: config.global.link_bandwidth_weighted,
        },
        Some(forwarding_state.clone()),
        window,
    );
    let tables = config.vrf_fib_tables(vrf);
    let table = vrfs.open(vrf.clone(), tables, senders, manager, forwarding_state)?;
    Some((table, startup))
}

/// What the global BGP listener installs for `neighbors`, the dynamic ranges
/// and the interface-only neighbors.
fn listener_socket_options(
    config: &Config,
    neighbors: &[config::ResolvedNeighbor],
) -> ListenerSocketOptions {
    // Bound listener sockets carry family-partitioned clamps: the smallest
    // effective value across resolved static IPv4 neighbors is applied to
    // IPv4 listeners, and likewise for IPv6. This prevents a
    // reduced IPv4 tunnel MTU from down-clamping IPv6 sessions below the
    // MSS implied by the IPv6 minimum MTU.
    let (tcp_mss_v4, tcp_mss_v6) = listener_mss_clamps(config, neighbors);
    ListenerSocketOptions {
        tcp_ao_keys: neighbors
            .iter()
            .filter_map(tcp_ao_listener_key_for_neighbor)
            .chain(
                config
                    .dynamic_neighbors
                    .iter()
                    .filter_map(tcp_ao_listener_key_for_dynamic_range),
            )
            .collect(),
        md5_keys: neighbors
            .iter()
            .filter_map(md5_listener_key_for_neighbor)
            .chain(
                config.dynamic_neighbors.iter().filter_map(|range| {
                    md5_listener_key_for_dynamic_range(range, &config.peer_groups)
                }),
            )
            .collect(),
        ttl_security: neighbors
            .iter()
            .map(ttl_security_listener_policy_for_neighbor)
            .chain(config.dynamic_neighbors.iter().filter_map(|range| {
                ttl_security_listener_policy_for_dynamic_range(range, &config.peer_groups)
            }))
            .collect(),
        tcp_mss_v4,
        tcp_mss_v6,
        gtsm_outbound_v6: interface_only_gtsm(config),
        vrf: None,
        vrf_device: None,
    }
}

/// What the listener of `vrf` installs for its `neighbors`.
fn vrf_listener_socket_options(
    vrf: &config::VrfConfig,
    neighbors: &[config::ResolvedNeighbor],
) -> ListenerSocketOptions {
    let (tcp_mss_v4, tcp_mss_v6) = family_partitioned_listener_mss(neighbors);
    ListenerSocketOptions {
        md5_keys: (neighbors.iter())
            .filter_map(md5_listener_key_for_neighbor)
            .collect(),
        ttl_security: (neighbors.iter())
            .map(ttl_security_listener_policy_for_neighbor)
            .collect(),
        tcp_mss_v4,
        tcp_mss_v6,
        vrf: Some(vrf.name.as_str().into()),
        vrf_device: Some(vrf.device.as_str().into()),
        ..ListenerSocketOptions::default()
    }
}

/// A dynamic range has no finite roster at startup. Wait for the absolute
/// deadline only in families that could feed a configured FIB table.
fn dynamic_fib_restart(config: &Config) -> ([bool; 2], u16) {
    let mut dynamic = [false; 2];
    let mut seconds = 0;
    for range in &config.dynamic_neighbors {
        let prefix = config::effective_prefix_str(&range.prefix).expect("validated dynamic prefix");
        let group = &config.peer_groups[&range.peer_group];
        let families =
            Config::dynamic_range_families(prefix.0, group).expect("validated dynamic families");
        for table in &config.global_fib_tables() {
            if !fib_table_allows_dynamic_range(table, range, prefix) {
                continue;
            }
            for (index, (afi, name)) in [(Afi::Ipv4, "ipv4_unicast"), (Afi::Ipv6, "ipv6_unicast")]
                .into_iter()
                .enumerate()
            {
                if families.contains(&(afi, Safi::Unicast))
                    && table.families.iter().any(|f| f == name)
                {
                    dynamic[index] = true;
                    if group.graceful_restart.unwrap_or(true) {
                        seconds = seconds.max(group.gr_restart_time.unwrap_or(120));
                    }
                }
            }
        }
    }
    (dynamic, seconds)
}

/// Match a table allow-list as the FIB projection does: an empty pair of
/// lists admits every source, a listed peer group admits its dynamic ranges,
/// and a listed neighbor address admits any range that can accept it.
fn fib_table_allows_dynamic_range(
    table: &config::FibTableConfig,
    range: &config::DynamicNeighborConfig,
    range_prefix: (std::net::IpAddr, u8),
) -> bool {
    if table.allowed_peer_groups.is_empty() && table.allowed_neighbors.is_empty() {
        return true;
    }
    if table
        .allowed_peer_groups
        .iter()
        .any(|peer_group| peer_group == &range.peer_group)
    {
        return true;
    }
    table.allowed_neighbors.iter().any(|neighbor| {
        neighbor.parse::<std::net::IpAddr>().is_ok_and(|addr| {
            let host_len = if addr.is_ipv4() { 32 } else { 128 };
            config::dynamic_prefixes_intersect(range_prefix, (addr, host_len))
        })
    })
}

/// Planned-restart End-of-RIB grace windows for the planned-restart
/// neighbors that set `gr_eor_grace_time`. One absolute deadline per peer,
/// counted from daemon start (so startup work cannot stretch it) and never
/// past the restart window.
fn eor_grace_config<'a>(
    peer_configs: impl IntoIterator<Item = &'a config::ResolvedNeighbor>,
    start_time: tokio::time::Instant,
    restart_deadline: StdInstant,
    replay_owners: &[String],
) -> rustbgpd_rib::EorGraceConfig {
    let restart_deadline = tokio::time::Instant::from_std(restart_deadline);
    rustbgpd_rib::EorGraceConfig {
        replay_owners: replay_owners.to_vec(),
        peers: planned_restart_neighbors(peer_configs)
            .filter(|transport| transport.gr_eor_grace_time > 0)
            .map(|transport| rustbgpd_rib::EorGracePeerConfig {
                peer: planned_restart_target(transport),
                deadline: (start_time + Duration::from_secs(transport.gr_eor_grace_time.into()))
                    .min(restart_deadline),
                families: planned_restart_families(transport),
            })
            .collect(),
    }
}

/// The largest `seconds(gr_restart_time, llgr_stale_time)` of the
/// planned-restart neighbors.
fn max_gr_seconds(config: &Config, seconds: fn(u16, u32) -> u64) -> Option<u64> {
    // The comparison resolution needs no live interface index, so a scoped
    // neighbor whose interface is gone keeps its peer-group GR settings.
    match config
        .resolved_neighbors_for_comparison()
        .and_then(|mut neighbors| {
            neighbors.extend(config.interface_only_resolved_for_comparison()?);
            Ok(neighbors)
        }) {
        Ok(neighbors) => max_resolved_gr_seconds(&neighbors, seconds),
        Err(error) => {
            warn!(
                %error,
                "failed to resolve effective neighbors while computing the planned-restart window; falling back to raw neighbor GR settings"
            );
            config
                .neighbors
                .all()
                .filter(|neighbor| neighbor.graceful_restart.unwrap_or(true))
                .map(|neighbor| {
                    seconds(
                        neighbor.gr_restart_time.unwrap_or(120),
                        neighbor.llgr_stale_time.unwrap_or(0),
                    )
                })
                .filter(|seconds| *seconds > 0)
                .max()
        }
    }
}

fn max_resolved_gr_seconds(
    neighbors: &[config::ResolvedNeighbor],
    seconds: fn(u16, u32) -> u64,
) -> Option<u64> {
    planned_restart_neighbors(neighbors)
        .map(|transport| {
            seconds(
                transport.peer.gr_restart_time,
                transport.peer.llgr_stale_time,
            )
        })
        .filter(|seconds| *seconds > 0)
        .max()
}

fn gr_restart_marker_remaining_time(
    expires_at: SystemTime,
    now: SystemTime,
    max_restart_time_secs: Option<u64>,
) -> Option<Duration> {
    let maximum = max_restart_time_secs.filter(|maximum| *maximum > 0)?;
    let remaining = expires_at.duration_since(now).ok()?;
    if remaining.is_zero() {
        return None;
    }
    Some(remaining.min(Duration::from_secs(maximum)))
}

fn resolve_gr_restart_marker(
    marker: &ValidGrRestartMarker,
    wall_now: SystemTime,
    clock_sample: Result<GrRestartClockSample, String>,
    max_restart_time_secs: Option<u64>,
) -> Option<GrRestartMarkerResolution> {
    let maximum = max_restart_time_secs.filter(|maximum| *maximum > 0)?;
    let Some(domain) = marker.clock_domain.as_ref() else {
        return gr_restart_marker_remaining_time(marker.expires_at, wall_now, Some(maximum)).map(
            |remaining| GrRestartMarkerResolution {
                remaining,
                authority: GrRestartExpiryAuthority::Wall,
                fallback_reason: Some("legacy marker has no boottime clock domain".to_string()),
            },
        );
    };

    let fallback_reason = match clock_sample {
        Ok(sample) => match gr_restart_clock_domain_mismatch(domain, &sample) {
            None => {
                let remaining_ms = domain
                    .expires_at_boottime_ms
                    .checked_sub(sample.boottime_ms)?;
                if remaining_ms == 0 {
                    return None;
                }
                let maximum_ms = maximum.saturating_mul(1_000);
                return Some(GrRestartMarkerResolution {
                    remaining: Duration::from_millis(remaining_ms.min(maximum_ms)),
                    authority: GrRestartExpiryAuthority::Boottime,
                    fallback_reason: None,
                });
            }
            Some(reason) => reason,
        },
        Err(error) => format!("boottime clock sample unavailable: {error}"),
    };

    gr_restart_marker_remaining_time(marker.expires_at, wall_now, Some(maximum)).map(|remaining| {
        GrRestartMarkerResolution {
            remaining,
            authority: GrRestartExpiryAuthority::Wall,
            fallback_reason: Some(fallback_reason),
        }
    })
}

fn gr_restart_clock_domain_mismatch(
    domain: &GrRestartClockDomain,
    sample: &GrRestartClockSample,
) -> Option<String> {
    if domain.boot_id != sample.boot_id {
        Some("boot ID changed".to_string())
    } else if domain.time_namespace_dev != sample.time_namespace_dev {
        Some("time namespace device changed".to_string())
    } else if domain.time_namespace_ino != sample.time_namespace_ino {
        Some("time namespace inode changed".to_string())
    } else if domain.boottime_offset_secs != sample.boottime_offset_secs {
        Some("time namespace boottime seconds offset changed".to_string())
    } else if domain.boottime_offset_nanos != sample.boottime_offset_nanos {
        Some("time namespace boottime nanoseconds offset changed".to_string())
    } else {
        None
    }
}

fn build_gr_restart_marker(
    expires_at_unix: u64,
    restart_duration: Duration,
    checkpoint_generation: Option<&str>,
    clock_sample: Result<GrRestartClockSample, String>,
) -> (GrRestartMarker, GrRestartMarkerWriteOutcome) {
    let legacy_version = if checkpoint_generation.is_some() {
        GR_RESTART_MARKER_V2
    } else {
        GR_RESTART_MARKER_V1
    };
    let mut marker = GrRestartMarker {
        version: legacy_version,
        expires_at_unix,
        checkpoint_generation: checkpoint_generation.map(str::to_string),
        boot_id: None,
        time_namespace_dev: None,
        time_namespace_ino: None,
        boottime_offset_secs: None,
        boottime_offset_nanos: None,
        expires_at_boottime_ms: None,
        duration_ms: None,
    };

    let domain = clock_sample.and_then(|sample| {
        canonical_boot_id(&sample.boot_id)?;
        if sample.boottime_offset_nanos >= 1_000_000_000 {
            return Err("boottime offset nanoseconds are outside 0..1,000,000,000".to_string());
        }
        let duration_ms = u64::try_from(restart_duration.as_millis())
            .map_err(|_| "restart duration does not fit boottime milliseconds".to_string())?;
        let expires_at_boottime_ms = sample
            .boottime_ms
            .checked_add(duration_ms)
            .ok_or_else(|| "boottime expiry overflows milliseconds".to_string())?;
        let time_namespace_dev = i64::try_from(sample.time_namespace_dev)
            .map_err(|_| "time namespace device exceeds TOML's signed integer range".to_string())?;
        let time_namespace_ino = i64::try_from(sample.time_namespace_ino)
            .map_err(|_| "time namespace inode exceeds TOML's signed integer range".to_string())?;
        let expires_at_boottime_ms = i64::try_from(expires_at_boottime_ms)
            .map_err(|_| "boottime expiry exceeds TOML's signed integer range".to_string())?;
        Ok((
            GrRestartClockDomain {
                boot_id: sample.boot_id,
                time_namespace_dev: sample.time_namespace_dev,
                time_namespace_ino: sample.time_namespace_ino,
                boottime_offset_secs: sample.boottime_offset_secs,
                boottime_offset_nanos: sample.boottime_offset_nanos,
                expires_at_boottime_ms: u64::try_from(expires_at_boottime_ms)
                    .expect("checked nonnegative boottime expiry"),
            },
            time_namespace_dev,
            time_namespace_ino,
            expires_at_boottime_ms,
        ))
    });

    match domain {
        Ok((domain, time_namespace_dev, time_namespace_ino, expires_at_boottime_ms)) => {
            marker.version = GR_RESTART_MARKER_V3;
            marker.boot_id = Some(domain.boot_id);
            marker.time_namespace_dev = Some(time_namespace_dev);
            marker.time_namespace_ino = Some(time_namespace_ino);
            marker.boottime_offset_secs = Some(domain.boottime_offset_secs);
            marker.boottime_offset_nanos = Some(domain.boottime_offset_nanos);
            marker.expires_at_boottime_ms = Some(expires_at_boottime_ms);
            (
                marker,
                GrRestartMarkerWriteOutcome {
                    version: GR_RESTART_MARKER_V3,
                    checkpoint_generation: checkpoint_generation.map(str::to_string),
                    degraded_reason: None,
                },
            )
        }
        Err(reason) => (
            marker,
            GrRestartMarkerWriteOutcome {
                version: legacy_version,
                checkpoint_generation: checkpoint_generation.map(str::to_string),
                degraded_reason: Some(reason),
            },
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerFaultPoint {
    None,
    Write,
    FileSync,
    Rename,
    DirectorySync,
}

fn marker_fail_if(selected: MarkerFaultPoint, current: MarkerFaultPoint) -> std::io::Result<()> {
    if selected == current {
        Err(std::io::Error::other(format!(
            "injected restart-marker failure at {current:?}"
        )))
    } else {
        Ok(())
    }
}

fn resolve_grpc_listeners(config: &Config) -> Result<Vec<GrpcListenerConfig>, String> {
    use rustbgpd_api::credentials::{CredentialSource, CredentialStore, TlsSource};
    let roles = Arc::new(grpc_principal_roles(config));
    let declared = config.grpc_listeners();
    let sources = declared
        .iter()
        .map(|listener| match listener {
            GrpcListener::Tcp {
                token_file, tls, ..
            } => (
                Some("grpc_tcp.token_file"),
                CredentialSource {
                    token_file: token_file.clone(),
                    tls: tls.as_ref().map(|paths| TlsSource {
                        cert_file: paths.cert_file.clone(),
                        key_file: paths.key_file.clone(),
                        client_ca_file: paths.client_ca_file.clone(),
                        client_crl_file: paths.client_crl_file.clone(),
                    }),
                },
            ),
            GrpcListener::Uds { token_file, .. } => (
                Some("grpc_uds.token_file"),
                CredentialSource {
                    token_file: token_file.clone(),
                    tls: None,
                },
            ),
        })
        .collect();
    let credential_store = CredentialStore::stage_labeled(sources)?;
    declared
        .into_iter()
        .enumerate()
        .map(|(credential_index, listener)| match listener {
            GrpcListener::Tcp {
                addr,
                max_tier,
                token_file: _,
                principal,
                tls,
            } => {
                let _ = tls;
                Ok(GrpcListenerConfig {
                    endpoint: ListenerEndpoint::Tcp(addr),
                    max_tier: grpc_max_tier_to_auth_tier(max_tier),
                    roles: Arc::clone(&roles),
                    credential_store: credential_store.clone(),
                    credential_index,
                    tls_expiry_warning_seconds: config
                        .global
                        .telemetry
                        .grpc_tcp
                        .as_ref()
                        .map_or(0, |tcp| tcp.tls_expiry_warning_seconds),
                    principal,
                })
            }
            GrpcListener::Uds {
                path,
                mode,
                max_tier,
                token_file: _,
                principal,
            } => Ok(GrpcListenerConfig {
                endpoint: ListenerEndpoint::Uds { path, mode },
                max_tier: grpc_max_tier_to_auth_tier(max_tier),
                roles: Arc::clone(&roles),
                credential_store: credential_store.clone(),
                credential_index,
                tls_expiry_warning_seconds: 0,
                principal,
            }),
        })
        .collect()
}

fn check_tls_expiry_warnings(listeners: &[GrpcListenerConfig]) -> usize {
    let mut warnings = 0;
    for listener in listeners {
        let generation = listener.credential_store.load();
        if let Some(expiry) = generation.tls_expiry(listener.credential_index) {
            for (kind, not_after) in expiry.warnings(listener.tls_expiry_warning_seconds) {
                print_framed_warning(
                    &format!("gRPC TLS {kind} notAfter is within the configured warning window"),
                    &format!(
                        "Certificate notAfter: {not_after} Unix seconds. Warning window: {} seconds, including past dates.\n\
                         Rotate the relevant certificate material and reload credentials with SIGHUP.\n\
                         Bundle minima describe supplied certificates, not effective peer path cutoffs.",
                        listener.tls_expiry_warning_seconds,
                    ),
                );
                warnings += 1;
            }
        }
    }
    warnings
}

/// `--check` warnings from the same files used for credential staging.
fn check_credential_file_warnings(listeners: &[GrpcListenerConfig]) -> usize {
    let Some(listener) = listeners.first() else {
        return 0;
    };
    let generation = listener.credential_store.load();
    for warning in generation.file_warnings() {
        print_framed_warning(
            "check gRPC credential file permissions",
            &format!(
                "--check uses your effective user and group as the daemon identity.\n\
                 If the service runs under another account, rerun as the service user before changing permissions.\n\
                 {warning}."
            ),
        );
    }
    for warning in generation.trust_anchor_warnings() {
        print_framed_warning("gRPC client CA is a trust anchor", warning);
    }
    generation.file_warnings().len() + generation.trust_anchor_warnings().len()
}

/// Log the staged generation's credential-file warnings, once per load or
/// reload.
fn warn_grpc_credential_files(credentials: &rustbgpd_api::credentials::CredentialStore) {
    let generation = credentials.load();
    for warning in generation.file_warnings() {
        warn!(
            event = "grpc_credential_file_permissions",
            generation = generation.sequence(),
            "{warning}"
        );
    }
    for warning in generation.trust_anchor_warnings() {
        warn!(
            event = "grpc_client_ca_trust_anchor",
            generation = generation.sequence(),
            "{warning}"
        );
    }
}

fn warn_grpc_tls_expiry(
    credentials: &rustbgpd_api::credentials::CredentialStore,
    index: usize,
    warning_seconds: u32,
) {
    let generation = credentials.load();
    if let Some(expiry) = generation.tls_expiry(index) {
        for (kind, not_after) in expiry.warnings(warning_seconds) {
            warn!(
                event = "grpc_tls_certificate_expiry",
                generation = generation.sequence(),
                kind,
                certificate_not_after_seconds = not_after,
                tls_expiry_warning_seconds = warning_seconds,
                "gRPC TLS certificate notAfter is within the configured warning window, including past dates; bundle minima are supplied metadata, not effective path cutoffs"
            );
        }
    }
}

const fn warm_bundle_family_v1(afi: Afi, safi: Safi) -> Option<WarmBundleFamilyV1> {
    match (afi, safi) {
        (Afi::Ipv4, Safi::Unicast) => Some(WarmBundleFamilyV1::Ipv4Unicast),
        (Afi::Ipv6, Safi::Unicast) => Some(WarmBundleFamilyV1::Ipv6Unicast),
        (Afi::L2Vpn, Safi::Evpn) => Some(WarmBundleFamilyV1::L2vpnEvpn),
        _ => None,
    }
}

fn build_warm_checkpoint_plan(
    sessions: &[WarmCheckpointSession],
) -> Result<WarmCheckpointPlan, String> {
    let mut views = Vec::new();
    let mut rib_views = Vec::new();
    let mut policy_inputs = Vec::new();
    let mut add_path_receive = Vec::new();

    for session in sessions {
        if session.peer.interface.is_some() || session.peer.vrf.is_some() {
            return Err(format!(
                "scoped peer {} reached the numbered-only warm checkpoint planner",
                session.peer
            ));
        }
        let peer = session.rib_peer;
        for &(afi, safi) in &session.peer_gr_families {
            if !session.negotiated_families.contains(&(afi, safi)) {
                continue;
            }
            let Some(family) = warm_bundle_family_v1(afi, safi) else {
                continue;
            };
            let receives_add_path = session.add_path_receive_families.contains(&(afi, safi));
            // TABLE_DUMP_V2 has Add-Path subtypes only for unicast. V1
            // deliberately excludes an EVPN/Add-Path profile rather than
            // serializing it under ambiguous RIB_GENERIC framing.
            if family == WarmBundleFamilyV1::L2vpnEvpn && receives_add_path {
                continue;
            }
            let view = WarmBundleViewV1 {
                kind: WarmBundleViewKindV1::AdjRibInPostImportPolicy,
                peer: peer.addr(),
                peer_asn: session.peer_asn,
                peer_router_id: session.peer_router_id,
                family,
                add_path_receive: receives_add_path,
            };
            policy_inputs.push(WarmBundlePolicyInputV1 {
                view: view.clone(),
                canonical_policy: session.canonical_import_policy.clone(),
            });
            views.push(view);
            rib_views.push(WarmMrtSnapshotView {
                peer,
                session_id: session.session_id,
                peer_asn: session.peer_asn,
                peer_router_id: session.peer_router_id,
                afi,
                safi,
                add_path_receive: receives_add_path,
            });
            if receives_add_path {
                add_path_receive.push(rustbgpd_mrt::codec::MrtAddPathReceiveProfile {
                    peer: peer.addr(),
                    afi,
                    safi,
                });
            }
        }
    }

    views.sort();
    if views.is_empty() {
        return Err("warm checkpoint has no eligible peer/family views".to_string());
    }
    if views.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("warm checkpoint views are not unique".to_string());
    }
    policy_inputs.sort_by(|left, right| left.view.cmp(&right.view));
    rib_views.sort_by_key(WarmMrtSnapshotView::sort_key);
    add_path_receive.sort_by_key(|profile| (profile.peer, profile.afi as u16, profile.safi as u8));

    Ok(WarmCheckpointPlan {
        views,
        rib_views,
        policy_inputs,
        add_path_receive,
    })
}

fn effective_config_sha256(effective_redacted_toml: &str) -> String {
    use std::fmt::Write as _;
    let mut digest = Sha256::new();
    digest.update(effective_redacted_toml.as_bytes());
    // sha2 0.11 (digest 0.11) dropped LowerHex on the output array;
    // render the hex pairwise. Cold path (config-hash computation).
    digest
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

async fn publish_warm_checkpoint(
    capture: WarmCheckpointCapture,
    rib_query_tx: &mpsc::Sender<RibUpdate>,
    directory: Arc<WarmBundleDirectory>,
    deadline: StdInstant,
) -> Result<String, String> {
    publish_warm_checkpoint_bounded(
        capture,
        rib_query_tx,
        directory,
        deadline,
        usize::try_from(MAX_WARM_BUNDLE_SNAPSHOT_BYTES).unwrap_or(usize::MAX),
    )
    .await
}

async fn publish_warm_checkpoint_bounded(
    capture: WarmCheckpointCapture,
    rib_query_tx: &mpsc::Sender<RibUpdate>,
    directory: Arc<WarmBundleDirectory>,
    deadline: StdInstant,
    max_snapshot_bytes: usize,
) -> Result<String, String> {
    let plan = build_warm_checkpoint_plan(&capture.sessions)?;

    let (rib_reply, rib_rx) = oneshot::channel();
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut cancel_on_drop = CancelWarmSnapshotOnDrop {
        cancelled: Arc::clone(&cancelled),
        armed: true,
    };
    rib_query_tx
        .send(RibUpdate::QueryWarmMrtSnapshot {
            views: plan.rib_views,
            budget: WarmMrtSnapshotBudget {
                deadline,
                cancelled,
                max_materialized_bytes: max_snapshot_bytes,
            },
            reply: rib_reply,
        })
        .await
        .map_err(|_| "RIB actor exited before warm checkpoint query".to_string())?;
    let snapshot = rib_rx
        .await
        .map_err(|_| "RIB actor dropped warm checkpoint query".to_string())??;
    let now_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock precedes Unix epoch: {error}"))?
        .as_secs();
    let created_at_utc_seconds = i64::try_from(now_seconds)
        .map_err(|_| "warm checkpoint timestamp exceeds i64".to_string())?;
    let mrt_timestamp = u32::try_from(now_seconds)
        .map_err(|_| "warm checkpoint timestamp exceeds MRT u32".to_string())?;
    let snapshot_revision = WARM_CHECKPOINT_REVISION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |revision| {
            revision.checked_add(1)
        })
        .map(|prior| prior + 1)
        .map_err(|_| "warm checkpoint revision exhausted".to_string())?;
    let checkpoint_generation = uuid::Uuid::new_v4().simple().to_string();
    let identity = WarmBundleIdentityV1 {
        checkpoint_generation: checkpoint_generation.clone(),
        created_at_utc_seconds,
        snapshot_revision,
        local_asn: capture.local_asn,
        local_router_id: capture.local_router_id,
        peer_index_table_view: checkpoint_generation.clone(),
        config_sha256: effective_config_sha256(&capture.effective_config_toml),
        resolved_import_policy: resolved_import_policy_digest_v1(&plan.policy_inputs)
            .map_err(|error| error.to_string())?,
        views: plan.views,
    };
    let local_router_id = capture.local_router_id;
    let view_name = checkpoint_generation.clone();
    let writer_budget = WarmSnapshotBudget::new(
        deadline,
        Arc::clone(&cancel_on_drop.cancelled),
        max_snapshot_bytes,
    );
    let (writer_reply, writer_rx) = oneshot::channel();
    // Do not use Tokio's blocking pool here. A timed-out spawn_blocking task
    // cannot be cancelled and the runtime waits for it during shutdown,
    // defeating the 30-second terminal bound. This dedicated OS thread is
    // detached if the coordinator deadline fires; dropping this future flips
    // the shared cancellation token. Encoding, validation, hashing, and
    // chunked writes observe that token and the same monotonic deadline, so a
    // late worker stops bounded work and can never bind its generation into a
    // restart marker.
    std::thread::Builder::new()
        .name("warm-checkpoint-writer".to_string())
        .spawn(move || {
            let result = (|| {
                let encoded = rustbgpd_mrt::codec::encode_warm_snapshot_bounded(
                    local_router_id,
                    &view_name,
                    &snapshot.peers,
                    &snapshot.routes,
                    &snapshot.evpn_routes,
                    mrt_timestamp,
                    &plan.add_path_receive,
                    &writer_budget,
                )
                .map_err(|error| error.to_string())?;
                writer_budget.check().map_err(|error| error.to_string())?;
                write_warm_bundle_bounded(directory.as_ref(), identity, &encoded, &writer_budget)
                    .map_err(|error| error.to_string())?;
                Ok::<(), String>(())
            })();
            let _ = writer_reply.send(result);
        })
        .map_err(|error| format!("failed to spawn warm checkpoint writer: {error}"))?;
    writer_rx
        .await
        .map_err(|_| "warm checkpoint writer exited without a result".to_string())??;
    cancel_on_drop.armed = false;
    Ok(checkpoint_generation)
}

struct CancelWarmSnapshotOnDrop {
    cancelled: Arc<AtomicBool>,
    armed: bool,
}

impl Drop for CancelWarmSnapshotOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.cancelled.store(true, Ordering::Release);
        }
    }
}

async fn query_warm_checkpoint_capture(
    peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>,
) -> Result<WarmCheckpointCapture, String> {
    let (reply, rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::QueryWarmCheckpointCapture { reply })
        .await
        .map_err(|_| "peer manager exited before warm checkpoint query".to_string())?;
    rx.await
        .map_err(|_| "peer manager dropped warm checkpoint query".to_string())?
}

/// The shortest time an established neighbor is known to keep our routes after
/// the stop. `None` when no neighbor keeps them, or when one session
/// did not answer: a longer time than the real one would mislead.
async fn shortest_kept_routes(peer_mgr_tx: &mpsc::Sender<PeerManagerCommand>) -> Option<Duration> {
    let (reply, rx) = oneshot::channel();
    peer_mgr_tx
        .send(PeerManagerCommand::ListPeers { reply })
        .await
        .ok()?;
    let peers = rx.await.ok()?;
    if peers.iter().any(|peer| peer.stale) {
        return None;
    }
    peers
        .iter()
        .filter_map(|peer| peer.negotiated_session.as_ref())
        .map(|session| session.prepared_restart.keeps_routes_for)
        .filter(|keeps| !keeps.is_zero())
        .min()
}

/// Whether an interface-only neighbor runs GTSM (ADR-0142): the IPv6
/// listener then answers with Hop Limit 255, so a GTSM peer that sends no
/// RAs and dials in can complete its handshake and be learned. Startup binds
/// the listener that way; a reload or transaction that makes this true has
/// the peer manager raise it live. It is never lowered.
pub(crate) fn interface_only_gtsm(config: &Config) -> bool {
    config
        .interface_only_resolved_for_comparison()
        .is_ok_and(|resolved| {
            resolved
                .iter()
                .any(|neighbor| neighbor.transport_config.ttl_security_hops.is_some())
        })
}

fn tcp_ao_listener_key_for_neighbor(
    neighbor: &config::ResolvedNeighbor,
) -> Option<TcpAoListenerKey> {
    let tcp_ao = neighbor.transport_config.tcp_ao.as_ref()?;
    let peer = neighbor.transport_config.remote_addr.ip();
    Some(TcpAoListenerKey {
        owner: TcpAoListenerOwnerKind::Static,
        peer,
        prefix_len: if peer.is_ipv4() { 32 } else { 128 },
        config: tcp_ao.clone(),
    })
}

fn tcp_ao_listener_key_for_dynamic_range(
    range: &config::DynamicNeighborConfig,
) -> Option<TcpAoListenerKey> {
    let tcp_ao = range.tcp_ao.as_ref()?;
    let (peer, prefix_len) = config::effective_prefix_str(&range.prefix)?;
    Some(TcpAoListenerKey {
        owner: TcpAoListenerOwnerKind::Dynamic,
        peer,
        prefix_len,
        config: TcpAoKeyring(
            tcp_ao
                .iter()
                .map(|key| TransportTcpAoConfig {
                    key: key.key.clone().into(),
                    send_id: key.send_id,
                    recv_id: key.recv_id,
                    algorithm: TcpAoAlgorithm::from_linux_name(&key.algorithm)
                        .expect("validated in Config::load"),
                    preferred: key.preferred,
                    deprecated: key.deprecated,
                })
                .collect(),
        ),
    })
}

/// Compute family-partitioned listener TCP MSS clamps from resolved static
/// neighbors: the smallest effective `tcp_mss` among IPv4 neighbors becomes the
/// IPv4 listener clamp, and likewise for IPv6. This prevents a
/// reduced IPv4 tunnel MTU from down-clamping IPv6 sessions below the MSS
/// implied by the IPv6 minimum MTU. Returns `(min_v4, min_v6)`, each `None`
/// when no neighbor of that family sets `tcp_mss`.
fn family_partitioned_listener_mss(
    neighbors: &[config::ResolvedNeighbor],
) -> (Option<u16>, Option<u16>) {
    let min_v4 = neighbors
        .iter()
        .filter(|n| n.transport_config.remote_addr.is_ipv4())
        .filter_map(|n| n.transport_config.tcp_mss)
        .min();
    let min_v6 = neighbors
        .iter()
        .filter(|n| n.transport_config.remote_addr.is_ipv6())
        .filter_map(|n| n.transport_config.tcp_mss)
        .min();
    (min_v4, min_v6)
}

/// [`family_partitioned_listener_mss`] plus interface-only neighbors: they are
/// IPv6 and accept passively on the same listener once bound, so their clamp
/// joins the IPv6 minimum.
fn listener_mss_clamps(
    config: &Config,
    static_neighbors: &[config::ResolvedNeighbor],
) -> (Option<u16>, Option<u16>) {
    let (min_v4, min_v6) = family_partitioned_listener_mss(static_neighbors);
    let interface_only = config
        .interface_only_resolved_for_comparison()
        .unwrap_or_default()
        .iter()
        .filter_map(|neighbor| neighbor.transport_config.tcp_mss)
        .min();
    (min_v4, [min_v6, interface_only].into_iter().flatten().min())
}

/// Emit every `--check` warning and return the total count.
///
/// The single place the check-time warning set is defined. `--strict` turns
/// this count into the exit code, so a new check warning is covered by
/// `--strict` the moment it is summed here — there is no per-warning strict
/// handling to keep in sync.
///
/// Config-load diagnostics reach this through [`Config::advisories`] rather
/// than through `tracing`. `Config::load` runs before `init_logging` on
/// every path, so a warning logged during validation had no subscriber to
/// write to and was silently dropped — which also capped `--strict`, since a
/// warning nobody can see can never fail the gate.
///
/// The `ebgp_requires_policy` partial-enforcement notice stays out of this
/// set on purpose: it reports what this release has not finished building,
/// not a defect in the operator's config, so gating on it would make a
/// correct deployment unshippable.
fn check_warnings(config: &Config, listeners: &[GrpcListenerConfig]) -> usize {
    let mut warnings = warn_unpoliced_ebgp(config)
        + check_tls_expiry_warnings(listeners)
        + check_credential_file_warnings(listeners)
        + host_ipv6_runtime::check(config);
    for advisory in config.advisories() {
        print_framed_warning(advisory.headline, &advisory.detail);
        warnings += 1;
    }
    warnings
}

/// Printed by `--check` and logged at startup when validation state is
/// computed and nothing uses it. Not one of the counted warnings: a looking
/// glass that shows the states may run like this on purpose.
const VALIDATION_STATE_UNUSED: &str = "RPKI caches are configured, but no neighbor's policy matches \
     validation state and [rpki] rank_by_validation is off: the states are shown and change no \
     route. To reject Invalid routes, use separate import deny rules for match_rpki_validation \
     and match_aspa_validation.";

/// Log each advisory `config` raises that `prior` did not, one WARN line each.
///
/// The single advisory log event: startup passes no prior, and the config
/// bridge passes the snapshot it is replacing each time it adopts a reload or
/// API commit, so an advisory is logged when it first appears rather than on
/// every later mutation of a config that still raises it.
pub(crate) fn log_config_advisories(config: &Config, prior: Option<&Config>) {
    let prior = prior.map(Config::advisories).unwrap_or_default();
    for advisory in config.advisories() {
        if !prior.contains(&advisory) {
            tracing::warn!("{}", advisory.one_line());
        }
    }
}

/// Print why the config did not load. A new user's first start often has no
/// config at all, for example a container without a mounted one.
fn print_config_load_error(diagnostic: &str, config_path: &str) {
    eprintln!("{diagnostic}");
    if matches!(Path::new(config_path).try_exists(), Ok(false)) {
        let in_container = ["/.dockerenv", "/run/.containerenv"]
            .iter()
            .any(|marker| Path::new(marker).exists());
        eprintln!("  hint: {}", missing_config_hint(in_container));
    }
}

/// A container that exited cannot run a command, so there the command starts a
/// new one.
fn missing_config_hint(in_container: bool) -> &'static str {
    if in_container {
        "put a config at this path: mount its directory into the container; \
         `docker run --rm IMAGE rustbgpd --init-config lab > config.toml` prints one to start \
         from, with the IMAGE of this container"
    } else {
        "put a config at this path; `rustbgpd --init-config lab` prints one to start from"
    }
}

/// Print one `--check` warning as a framed stderr block.
///
/// Framed and on stderr so the exit-0 summary line on stdout cannot be the
/// only thing an operator reads. `headline` states the condition; `body`
/// carries the consequence and the action that clears it.
fn print_framed_warning(headline: &str, body: &str) {
    use owo_colors::{OwoColorize, Stream::Stderr};

    let rule = "=".repeat(74);
    eprintln!("\n{}", rule.if_supports_color(Stderr, OwoColorize::yellow));
    eprintln!(
        "{}: {headline}",
        "WARNING".if_supports_color(Stderr, OwoColorize::yellow)
    );
    eprintln!();
    eprintln!("{body}");
    eprintln!("{}\n", rule.if_supports_color(Stderr, OwoColorize::yellow));
}

/// Print the `--check` warning for configured eBGP boundaries that resolve no
/// explicit policy, and return how many there are.
///
/// `--check` is the last gate before an operator copies a config to
/// production, so a wide-open (or, under `ebgp_requires_policy`, a fully
/// denied) eBGP edge has to be visible here. It stays a warning: a permit-all
/// route server is a legitimate configuration and refusing it would break
/// deployments that mean it.
fn warn_unpoliced_ebgp(config: &Config) -> usize {
    use std::fmt::Write as _;

    let unpoliced = config.unpoliced_ebgp_boundaries();
    if unpoliced.is_empty() {
        return 0;
    }
    let has_dynamic_range = unpoliced
        .iter()
        .any(UnpolicedEbgpBoundary::is_dynamic_range);
    let subject = match (has_dynamic_range, unpoliced.len()) {
        (false, 1) => "eBGP neighbor",
        (false, _) => "eBGP neighbors",
        (true, 1) => "configured eBGP policy boundary",
        (true, _) => "configured eBGP policy boundaries",
    };
    let headline = format!(
        "{} {subject} resolve{} no explicit policy.",
        unpoliced.len(),
        if unpoliced.len() == 1 { "s" } else { "" },
    );
    let mut body = String::new();
    for boundary in &unpoliced {
        let _ = writeln!(
            body,
            "  {}: {}",
            boundary.identity_phrase(),
            boundary.missing_phrase()
        );
    }
    body.push('\n');
    if config.rfc8212_posture().policy_effective {
        body.push_str(
            "[global] ebgp_requires_policy = true, so every direction listed above runs the\n\
             RFC 8212 reserved deny: the session establishes and then carries no routes in\n\
             that direction, in any negotiated family. Configure an import_policy_chain /\n\
             export_policy_chain there to start passing traffic.",
        );
    } else {
        body.push_str(
            "Every direction listed above is unfiltered. An unfiltered import direction\n\
             accepts every route the peer sends; an unfiltered export direction re-advertises\n\
             every route selected for that peer, as received. If that is what you meant, this\n\
             is the expected result for a permit-all route server. If it is not, configure an\n\
             import_policy_chain / export_policy_chain there, or set\n\
             [global] ebgp_requires_policy = true to fail closed until you do.",
        );
    }
    print_framed_warning(&headline, &body);
    unpoliced.len()
}

fn write_config_diff(writer: &mut dyn io::Write, diff: &config::ConfigDiff) -> io::Result<()> {
    use owo_colors::{OwoColorize, Stream::Stdout};

    let reload_header = "Reload-applied changes:"
        .if_supports_color(Stdout, OwoColorize::green)
        .to_string();
    let restart_header = "Restart-required changes:"
        .if_supports_color(Stdout, OwoColorize::yellow)
        .to_string();
    let add_marker = "+"
        .if_supports_color(Stdout, OwoColorize::green)
        .to_string();
    let remove_marker = "-".if_supports_color(Stdout, OwoColorize::red).to_string();
    let change_marker = "~"
        .if_supports_color(Stdout, OwoColorize::yellow)
        .to_string();
    let restart_marker = "!"
        .if_supports_color(Stdout, OwoColorize::yellow)
        .to_string();
    let style = config::ConfigDiffTextStyle {
        reload_header: reload_header.into(),
        restart_header: restart_header.into(),
        add_marker: add_marker.into(),
        remove_marker: remove_marker.into(),
        change_marker: change_marker.into(),
        restart_marker: restart_marker.into(),
        no_changes: "No changes.".into(),
    };
    write!(
        writer,
        "{}",
        config::format_config_diff_with_style(diff, &style)
    )
}

#[derive(Debug)]
enum StdoutWriteError {
    BrokenPipe,
    Other(std::io::Error),
}

impl From<std::io::Error> for StdoutWriteError {
    fn from(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            Self::BrokenPipe
        } else {
            Self::Other(error)
        }
    }
}

fn write_stdout_with(
    writer: &mut dyn std::io::Write,
    output: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> Result<(), StdoutWriteError> {
    output(writer)?;
    writer.flush()?;
    Ok(())
}

fn write_stdout(
    output: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> Result<(), StdoutWriteError> {
    let stdout = std::io::stdout();
    write_stdout_with(&mut stdout.lock(), output)
}

fn stdout_exit(result: Result<(), StdoutWriteError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(StdoutWriteError::BrokenPipe) => ExitCode::from(1),
        Err(StdoutWriteError::Other(error)) => {
            eprintln!("rustbgpd: failed to write stdout: {error}");
            ExitCode::from(1)
        }
    }
}

/// Whether two directory spellings name the same directory: equal paths
/// (component-wise, so a trailing slash does not matter) or, when both
/// exist, equal canonical paths.
fn same_directory(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

fn invalid_invocation(message: impl std::fmt::Display) -> ! {
    eprintln!("error: {message}");
    process::exit(2);
}

/// The validation forwarder's handoff of one table's deltas to the peer
/// manager, one queue for VRPs and one for ASPAs: at most one
/// revalidation pass in flight, and the deltas that arrive meanwhile merged
/// into one pending delta, sent when that pass ends.
///
/// The forwarder never waits for a pass, so the next delta's RIB update is
/// not held behind it, and its passes never fill the peer manager's shared
/// command lane ahead of operator, reload and shutdown commands. Merging is
/// sound because a session re-evaluates a delta's routes against the current
/// table: the union of the deltas, or a full re-evaluation when any of them
/// is one, reaches the same state as each in turn, with one Route Refresh per
/// dependent instead of one per delta. Deltas reach the peer manager, and so
/// each session, in order.
struct ValidationRefreshQueue {
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    in_flight: Option<oneshot::Receiver<Result<(), String>>>,
    pending: Option<rustbgpd_transport::ValidationDelta>,
}

type ValidationPassOutcome = Result<Result<(), String>, oneshot::error::RecvError>;

impl ValidationRefreshQueue {
    fn new(peer_mgr_tx: mpsc::Sender<PeerManagerCommand>) -> Self {
        Self {
            peer_mgr_tx,
            in_flight: None,
            pending: None,
        }
    }

    /// Send `delta` now if no pass is in flight, else merge it into the
    /// pending one. `table_len` is the size of the table `delta` leads to:
    /// a merged delta larger than it becomes a full re-evaluation.
    async fn push(&mut self, delta: rustbgpd_transport::ValidationDelta, table_len: usize) {
        if self.in_flight.is_none() {
            self.dispatch(delta).await;
        } else {
            self.pending = Some(match self.pending.take() {
                Some(pending) => merge_validation_deltas(pending, delta, table_len),
                None => delta,
            });
        }
    }

    /// The outcome of the pass in flight; pending forever while none is.
    async fn finished(&mut self) -> ValidationPassOutcome {
        match self.in_flight.as_mut() {
            Some(reply) => reply.await,
            None => std::future::pending().await,
        }
    }

    /// Record the end of the pass in flight and send the pending delta.
    async fn complete(&mut self, outcome: ValidationPassOutcome) {
        self.in_flight = None;
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!(
                error = %error,
                "validation-cache import refresh reported failures"
            ),
            Err(error) => warn!(
                error = %error,
                "validation-cache import refresh reply dropped"
            ),
        }
        if let Some(pending) = self.pending.take() {
            self.dispatch(pending).await;
        }
    }

    async fn dispatch(&mut self, delta: rustbgpd_transport::ValidationDelta) {
        let dependency = policy_validation_dependency(&delta);
        let (reply, response) = oneshot::channel();
        if self
            .peer_mgr_tx
            .send(PeerManagerCommand::SoftResetImportValidationDependents { delta, reply })
            .await
            .is_err()
        {
            warn!(
                ?dependency,
                "peer manager unavailable while forwarding validation-cache update"
            );
            return;
        }
        self.in_flight = Some(response);
    }
}

fn policy_validation_dependency(
    delta: &rustbgpd_transport::ValidationDelta,
) -> ImportValidationDependency {
    match delta {
        rustbgpd_transport::ValidationDelta::Rpki(_) => ImportValidationDependency::Rpki,
        rustbgpd_transport::ValidationDelta::Aspa(_) => ImportValidationDependency::Aspa,
    }
}

/// One delta covering `older` then `newer`: their set union, each VRP or
/// ASN once however often it changed, or a full re-evaluation when either is
/// one or the union outgrows the `table_len` entries of the newest table.
/// Entry order carries no meaning to a session.
fn merge_validation_deltas(
    older: rustbgpd_transport::ValidationDelta,
    newer: rustbgpd_transport::ValidationDelta,
    table_len: usize,
) -> rustbgpd_transport::ValidationDelta {
    use rustbgpd_transport::ValidationDelta::{Aspa, Rpki};
    match (older, newer) {
        (Rpki(Some((older, _))), Rpki(Some((newer, table)))) => {
            let union: std::collections::HashSet<_> =
                older.iter().chain(newer.iter()).cloned().collect();
            Rpki((union.len() <= table_len).then(|| (union.into_iter().collect(), table)))
        }
        (Aspa(Some((older, _))), Aspa(Some((newer, table)))) => {
            let mut union = (*older).clone();
            union.extend(newer.iter().copied());
            Aspa((union.len() <= table_len).then(|| (std::sync::Arc::new(union), table)))
        }
        // A full re-evaluation of the cache covers any delta of it.
        (Rpki(_), Rpki(_)) => Rpki(None),
        (Aspa(_), Aspa(_)) => Aspa(None),
        (older, newer) => {
            unreachable!("one forwarder carries one validation cache, not {older:?} then {newer:?}")
        }
    }
}

/// The VRP table update to forward for `newer`, merged into the still-pending
/// `older` if there is one: the newer table, with a delta that holds every
/// entry of both. The delta becomes a full re-evaluation when either side is
/// one, or when it is larger than the newer table, as after most of a table
/// is withdrawn, so no forwarded delta outgrows its table.
fn merge_vrp_table_updates(
    older: Option<rustbgpd_rpki::RpkiTableUpdate>,
    newer: rustbgpd_rpki::RpkiTableUpdate,
) -> rustbgpd_rpki::RpkiTableUpdate {
    let table_len = newer.table.len();
    let delta = match older {
        None => newer.delta,
        Some(older) => older.delta.zip(newer.delta).map(|(older, newer)| {
            older
                .into_iter()
                .chain(newer)
                .collect::<std::collections::HashSet<_>>()
                .into_iter()
                .collect()
        }),
    }
    .filter(|delta| delta.len() <= table_len);
    rustbgpd_rpki::RpkiTableUpdate::new(newer.table, delta)
}

/// The ASPA table update to forward for `newer`, as for
/// [`merge_vrp_table_updates`].
fn merge_aspa_table_updates(
    older: Option<rustbgpd_rpki::AspaTableUpdate>,
    newer: rustbgpd_rpki::AspaTableUpdate,
) -> rustbgpd_rpki::AspaTableUpdate {
    let changed_customer_asns = match older {
        None => newer.changed_customer_asns,
        Some(older) => older
            .changed_customer_asns
            .zip(newer.changed_customer_asns)
            .map(|(mut older, newer)| {
                older.extend(newer);
                older
            }),
    }
    .filter(|changed| changed.len() <= newer.table.len());
    rustbgpd_rpki::AspaTableUpdate::new(newer.table, changed_customer_asns)
}

/// The update to forward for `newer`, merged into the still-pending `older`
/// if there is one: each table as [`merge_vrp_table_updates`] and
/// [`merge_aspa_table_updates`] merge it, and the older one where `newer` did
/// not change it. The result is the pair of tables that `newer` led to.
fn merge_validation_table_updates(
    older: Option<rustbgpd_rpki::ValidationTableUpdate>,
    newer: rustbgpd_rpki::ValidationTableUpdate,
) -> rustbgpd_rpki::ValidationTableUpdate {
    let (older_vrps, older_aspas) = older.map_or((None, None), |older| (older.vrps, older.aspas));
    rustbgpd_rpki::ValidationTableUpdate::new(
        match newer.vrps {
            Some(newer) => Some(merge_vrp_table_updates(older_vrps, newer)),
            None => older_vrps,
        },
        match newer.aspas {
            Some(newer) => Some(merge_aspa_table_updates(older_aspas, newer)),
            None => older_aspas,
        },
    )
}

/// Forward the VRP manager's table updates to the RIB, the sessions'
/// validation snapshot and the peer manager with [`forward_validation_cache`].
///
/// What one update changes stays together: the RIB gets it in one message and
/// the snapshot in one write, so no route is judged against the new VRPs with
/// the old ASPAs or the reverse. The `panic_on`-th forwarded update panics,
/// for tests.
async fn forward_validation_tables(
    updates: mpsc::Receiver<rustbgpd_rpki::ValidationTableUpdate>,
    rib_tx: mpsc::Sender<RibUpdate>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    snapshot_tx: tokio::sync::watch::Sender<rustbgpd_rpki::ValidationSnapshot>,
    panic_on: Option<usize>,
    on_restart: impl Fn(),
) {
    use rustbgpd_transport::ValidationDelta;

    let mut forwarded = 0_usize;
    forward_validation_cache(
        updates,
        rib_tx,
        peer_mgr_tx,
        merge_validation_table_updates,
        move |update, admission| {
            forwarded += 1;
            assert!(Some(forwarded) != panic_on, "injected VRP forwarder panic");
            // Routes evaluated before the first table saw none, so the first
            // table re-evaluates everything (the RIB applies the same rule to
            // its own revalidation).
            let (mut first_vrps, mut first_aspas) = (false, false);
            snapshot_tx.send_modify(|snapshot| {
                if let Some(vrps) = &update.vrps {
                    let old = snapshot.vrp_table.replace(Arc::clone(&vrps.table));
                    first_vrps = old.is_none();
                }
                if let Some(aspas) = &update.aspas {
                    let old = snapshot.aspa_table.replace(Arc::clone(&aspas.table));
                    first_aspas = old.is_none();
                }
            });
            let vrps = update.vrps.as_ref().map(|vrps| {
                let delta = vrps.delta.as_deref().filter(|_| !first_vrps);
                let delta = delta.map(|delta| (delta.into(), Arc::downgrade(&vrps.table)));
                (ValidationDelta::Rpki(delta), vrps.table.len())
            });
            let aspas = update.aspas.as_ref().map(|aspas| {
                let changed = aspas.changed_customer_asns.as_ref();
                let delta = changed.filter(|_| !first_aspas).map(|changed| {
                    // The sessions look up every AS of their routes: copy
                    // the set into their faster hasher.
                    let changed = changed.iter().copied().collect();
                    (Arc::new(changed), Arc::downgrade(&aspas.table))
                });
                (ValidationDelta::Aspa(delta), aspas.table.len())
            });
            let rib_update = RibUpdate::ValidationTables {
                update,
                admission: Some(admission),
            };
            (rib_update, [vrps, aspas])
        },
        |update| {
            rustbgpd_rpki::ValidationTableUpdate::new(
                update
                    .vrps
                    .as_ref()
                    .map(|vrps| rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&vrps.table), None)),
                update.aspas.as_ref().map(|aspas| {
                    rustbgpd_rpki::AspaTableUpdate::new(Arc::clone(&aspas.table), None)
                }),
            )
        },
        on_restart,
    )
    .await;
}

/// Forward validation table updates: `split` turns each into the RIB's
/// update and the sessions' VRP and ASPA deltas, each with the size of the
/// table it leads to, and the peer manager gets the deltas through one
/// [`ValidationRefreshQueue`] per kind. Ends when the update channel closes,
/// after sending any update still pending.
///
/// At most one update is queued in the RIB mailbox at a time: `split` puts the
/// admission permit in the RIB update, and the RIB drops it once the update is
/// applied. Each update that arrives passes through `merge`, which combines it
/// with the one already pending, if any, and caps its deltas. An update holds
/// whole tables, so a slow RIB holds a fixed number of them however many the
/// caches send, instead of one per update. Skipping an intermediate table is
/// sound: the merged delta covers every entry that changed since the last
/// table the RIB applied.
///
/// A panic while forwarding does not end the forwarder. The receiver, the
/// admission semaphore and the refresh queues outlive it; the update that was
/// being forwarded may or may not have reached the RIB and the sessions, so
/// after a [`rustbgpd_api::restart::RestartBackoff`] delay the latest tables received are forwarded
/// again as `full` builds them: a full re-evaluation, which reaches the right
/// state whatever the RIB last applied. A panic in `full` is fatal because
/// the newest complete tables cannot be retained for recovery. `on_restart`
/// is told of each recovered panic; failure of that observer is isolated.
async fn forward_validation_cache<U>(
    mut updates: mpsc::Receiver<U>,
    rib_tx: mpsc::Sender<RibUpdate>,
    peer_mgr_tx: mpsc::Sender<PeerManagerCommand>,
    merge: impl Fn(Option<U>, U) -> U,
    mut split: impl FnMut(
        U,
        tokio::sync::OwnedSemaphorePermit,
    ) -> (
        RibUpdate,
        [Option<(rustbgpd_transport::ValidationDelta, usize)>; 2],
    ),
    full: impl Fn(&U) -> U,
    on_restart: impl Fn(),
) {
    use futures::FutureExt as _;

    let mut vrp_refresh = ValidationRefreshQueue::new(peer_mgr_tx.clone());
    let mut aspa_refresh = ValidationRefreshQueue::new(peer_mgr_tx);
    let admission = Arc::new(tokio::sync::Semaphore::new(1));
    let mut pending: Option<U> = None;
    let mut latest: Option<U> = None;
    let mut open = true;
    let mut backoff = rustbgpd_api::restart::RestartBackoff::default();
    loop {
        let started = tokio::time::Instant::now();
        let forward = async {
            while open || pending.is_some() {
                tokio::select! {
                    update = updates.recv(), if open => match update {
                        Some(update) => {
                            // Losing the newest table cannot be repaired by
                            // redelivering an older one. An update that
                            // changes one table leaves the other's latest.
                            latest = Some(std::panic::catch_unwind(
                                std::panic::AssertUnwindSafe(|| {
                                    merge(latest.take(), full(&update))
                                }),
                            )?);
                            pending = Some(merge(pending.take(), update));
                        }
                        None => open = false,
                    },
                    permit = Arc::clone(&admission).acquire_owned(), if pending.is_some() => {
                        let Some(update) = pending.take() else { continue };
                        let permit = permit.expect("the admission semaphore is never closed");
                        let (rib_update, [vrps, aspas]) = split(update, permit);
                        let _ = rib_tx.send(rib_update).await;
                        if let Some((delta, table_len)) = vrps {
                            vrp_refresh.push(delta, table_len).await;
                        }
                        if let Some((delta, table_len)) = aspas {
                            aspa_refresh.push(delta, table_len).await;
                        }
                    }
                    outcome = vrp_refresh.finished() => vrp_refresh.complete(outcome).await,
                    outcome = aspa_refresh.finished() => aspa_refresh.complete(outcome).await,
                }
            }
            Ok::<(), Box<dyn std::any::Any + Send>>(())
        };
        // Unwind safety: the panicked future is not polled again. What it
        // borrowed is rebuilt or self-correcting: `pending` is replaced
        // below by the latest tables in full, which supersede anything it
        // held; an admission permit dropped by the unwind is returned to the
        // semaphore, and one already sent stays with the RIB; each refresh
        // queue holds at most a reply receiver and a pending delta, and the
        // full pass that follows covers any delta it lost.
        match std::panic::AssertUnwindSafe(forward).catch_unwind().await {
            Ok(Ok(())) => return,
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            Err(_) => {}
        }
        // Counter reporting owns no delivery state.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&on_restart));
        let delay = backoff.next_delay(started.elapsed());
        error!(
            restart_in_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            "validation-table forwarder panicked; forwarding the latest table again in full"
        );
        // Keep taking tables during the backoff, so the manager is never
        // held behind it; only the newest matters.
        let backoff_over = tokio::time::sleep(delay);
        tokio::pin!(backoff_over);
        loop {
            tokio::select! {
                () = &mut backoff_over => break,
                update = updates.recv(), if open => match update {
                    Some(update) => latest = Some(merge(latest.take(), full(&update))),
                    None => open = false,
                },
            }
        }
        pending = latest.as_ref().map(&full);
    }
}

fn zero_static_peer_summary(dynamic_range_count: usize) -> String {
    if dynamic_range_count == 0 {
        "0 configured static neighbors; 0 dynamic-neighbor acceptance ranges".to_string()
    } else {
        format!(
            "0 configured static neighbors; {dynamic_range_count} dynamic-neighbor acceptance range{} (dynamic-only)",
            if dynamic_range_count == 1 { "" } else { "s" }
        )
    }
}

/// `[global.unnumbered]` as the discovery engine takes it; validation has
/// already bounded `ra_interval_secs`.
pub(crate) fn unnumbered_discovery_config(config: &Config) -> ra_discovery::DiscoveryConfig {
    let unnumbered = config.global.unnumbered.clone().unwrap_or_default();
    ra_discovery::DiscoveryConfig {
        send: unnumbered.router_advertisements.unwrap_or(true),
        timing: unnumbered
            .ra_interval_secs
            .map_or_else(ra_discovery::RaTiming::default, |secs| {
                ra_discovery::RaTiming::new(secs).expect("validated in Config::load")
            }),
    }
}

fn startup_peer_summary(config: &Config) -> String {
    let total = config.neighbors.all().count();
    let ebgp = config
        .neighbors
        .all()
        .filter(|n| n.remote_asn.resolve(config.global.asn) != config.global.asn)
        .count();
    match (ebgp, total - ebgp) {
        (0, 0) => zero_static_peer_summary(config.dynamic_neighbors.len()),
        (0, ibgp) => format!("{total} peers ({ibgp} iBGP)"),
        (_, 0) => format!("{total} peers ({ebgp} eBGP)"),
        (_, ibgp) => format!("{total} peers ({ebgp} eBGP, {ibgp} iBGP)"),
    }
}

/// Startup messages like this one go to stderr directly. The queued log lines
/// go out first, so that none lands inside when both streams share a file.
fn print_startup_banner(config: &Config, grpc_listeners: &[GrpcListenerConfig]) {
    flush_logs(LOG_FLUSH_LIMIT);
    let peer_groups = config.peer_groups.len();
    let policies = config.policy.definitions.len();
    let neighbor_sets = config.policy.neighbor_sets.len();

    eprintln!();
    eprintln!(
        "  rustbgpd {} | AS {} | router-id {}",
        env!("CARGO_PKG_VERSION"),
        config.global.asn,
        config.global.router_id,
    );

    let peer_summary = startup_peer_summary(config);
    let pg_suffix = if peer_groups > 0 {
        format!(
            " in {peer_groups} peer group{}",
            if peer_groups == 1 { "" } else { "s" }
        )
    } else {
        String::new()
    };
    eprintln!("  |- {peer_summary}{pg_suffix}");

    // Policy
    if policies > 0 || neighbor_sets > 0 {
        let mut parts = Vec::new();
        if policies > 0 {
            parts.push(format!(
                "{policies} named polic{}",
                if policies == 1 { "y" } else { "ies" }
            ));
        }
        if neighbor_sets > 0 {
            parts.push(format!(
                "{neighbor_sets} neighbor set{}",
                if neighbor_sets == 1 { "" } else { "s" }
            ));
        }
        eprintln!("  |- {}", parts.join(", "));
    }
    // Listeners
    for listener in grpc_listeners {
        let label = match &listener.endpoint {
            ListenerEndpoint::Tcp(addr) => format!("grpc: tcp://{addr}"),
            ListenerEndpoint::Uds { path, .. } => format!("grpc: unix://{}", path.display()),
        };
        let auth = grpc_listener_auth_label(listener.auth_enabled(), listener.mtls_enabled());
        let access = if listener.max_tier.is_read_only_ceiling() {
            " (read-only)"
        } else {
            ""
        };
        eprintln!("  |- {label}{access}{auth}");
    }

    // Metrics
    if let Some(addr) = config.prometheus_addr() {
        eprintln!("  |- metrics: http://{addr}/metrics");
    }

    // Optional subsystems
    if let Some(ref rpki) = config.rpki {
        let n = rpki.cache_servers.len();
        if n > 0 {
            eprintln!("  |- rpki: {n} cache{}", if n == 1 { "" } else { "s" });
        }
    }
    if let Some(ref bmp) = config.bmp {
        let n = bmp.collectors.len();
        if n > 0 {
            eprintln!("  |- bmp: {n} collector{}", if n == 1 { "" } else { "s" });
        }
    }
    if let Some(ref mrt) = config.mrt {
        eprintln!("  |- mrt: {}", mrt.output_dir);
    }

    eprintln!();
}

fn grpc_listener_auth_label(bearer: bool, mtls: bool) -> &'static str {
    match (mtls, bearer) {
        (true, true) => " (mTLS + token auth)",
        (true, false) => " (mTLS)",
        (false, true) => " (token auth)",
        (false, false) => "",
    }
}

#[allow(
    clippy::fn_params_excessive_bools,
    reason = "pure decision table keyed on the four independent listener security axes"
)]
fn non_loopback_grpc_tcp_warning(
    loopback: bool,
    tls: bool,
    bearer: bool,
    mtls: bool,
) -> Option<&'static str> {
    if loopback {
        return None;
    }
    match (tls, bearer, mtls) {
        (false, false, false) => Some(
            "gRPC TCP listener bound to a non-loopback address without authentication; \
             prefer UDS for local administration or native mTLS for remote access",
        ),
        (true, false, false) => Some(
            "gRPC TCP listener bound to a non-loopback address with TLS but without client \
             authentication; prefer native mTLS or bearer authentication for remote access",
        ),
        (false, true, false) => Some(
            "gRPC TCP listener bound to a non-loopback address with bearer authentication \
             but no transport encryption; prefer native mTLS or a proxy with mTLS for remote access",
        ),
        (false, _, true) => Some(
            "gRPC TCP listener bound to a non-loopback address without transport encryption; \
             prefer native mTLS or a proxy with mTLS for remote access",
        ),
        (true, true, false) => Some(
            "gRPC TCP listener bound to a non-loopback address with TLS and bearer \
             authentication; restrict network access to management hosts",
        ),
        (true, false, true) => Some(
            "gRPC TCP listener bound to a non-loopback address with mTLS; \
             restrict network access to management hosts",
        ),
        (true, true, true) => Some(
            "gRPC TCP listener bound to a non-loopback address with mTLS and bearer \
             authentication; restrict network access to management hosts",
        ),
    }
}

fn fatal_startup_error(message: &'static str, error: impl std::fmt::Display) -> ! {
    error!(error = %error, "{message}");
    exit_after_logs(1);
}

/// Exit once the queued log lines are out, or [`LOG_FLUSH_LIMIT`] has passed.
/// Every exit after `init_logging` goes through here, `main`'s return and
/// unwinding through [`FlushLogsOnDrop`]; the settlement fail-stop does not
/// (its `_exit` is unconditional, and its lines are logged a grace period
/// earlier).
fn exit_after_logs(code: i32) -> ! {
    flush_logs(LOG_FLUSH_LIMIT);
    process::exit(code);
}

/// Writes the queued log lines when `main` returns or unwinds.
struct FlushLogsOnDrop;

impl Drop for FlushLogsOnDrop {
    fn drop(&mut self) {
        flush_logs(LOG_FLUSH_LIMIT);
    }
}

/// Map a BFD session state to its gRPC proto enum (ADR-0067).
fn bfd_session_state_to_proto(
    state: rustbgpd_bfd::SessionState,
) -> rustbgpd_api::proto::BfdSessionState {
    use rustbgpd_api::proto::BfdSessionState;
    match state {
        rustbgpd_bfd::SessionState::AdminDown => BfdSessionState::AdminDown,
        rustbgpd_bfd::SessionState::Down => BfdSessionState::Down,
        rustbgpd_bfd::SessionState::Init => BfdSessionState::Init,
        rustbgpd_bfd::SessionState::Up => BfdSessionState::Up,
    }
}

/// Stable `snake_case` name for a BFD diagnostic (RFC 5880 §4.1), for the gRPC
/// surface. Mirrors the names documented on `BfdSession.diagnostic`.
fn bfd_diagnostic_to_str(diag: rustbgpd_bfd::Diagnostic) -> &'static str {
    use rustbgpd_bfd::Diagnostic;
    match diag {
        Diagnostic::None => "none",
        Diagnostic::ControlDetectionTimeExpired => "control_detection_time_expired",
        Diagnostic::EchoFailed => "echo_function_failed",
        Diagnostic::NeighborSignaledDown => "neighbor_signaled_session_down",
        Diagnostic::ForwardingPlaneReset => "forwarding_plane_reset",
        Diagnostic::PathDown => "path_down",
        Diagnostic::ConcatenatedPathDown => "concatenated_path_down",
        Diagnostic::AdministrativelyDown => "administratively_down",
        Diagnostic::ReverseConcatenatedPathDown => "reverse_concatenated_path_down",
        Diagnostic::Reserved(_) => "reserved",
    }
}

/// Project one BLACKHOLE status row into the public API.
fn blackhole_status_to_proto(
    status: &blackhole::BlackholeStatus,
) -> rustbgpd_api::proto::BlackholeDiscard {
    rustbgpd_api::proto::BlackholeDiscard {
        prefix: status.prefix.addr_string(),
        prefix_length: u32::from(status.prefix.prefix_len()),
        peer_address: status.peer.to_string(),
        state: match status.state {
            blackhole::BlackholeState::Installed => {
                rustbgpd_api::proto::BlackholeDiscardState::Installed as i32
            }
            blackhole::BlackholeState::Rejected => {
                rustbgpd_api::proto::BlackholeDiscardState::Rejected as i32
            }
            blackhole::BlackholeState::Failed => {
                rustbgpd_api::proto::BlackholeDiscardState::Failed as i32
            }
        },
        reason: status.reason.clone(),
        peer_interface: status
            .peer_interface
            .as_deref()
            .unwrap_or_default()
            .to_string(),
    }
}

/// Publish the shared FIB status rows independently of FIB reconciliation.
async fn fib_route_snapshots(
    mut source: tokio::sync::watch::Receiver<Arc<rustbgpd_api::fib_status::FibStatusRows>>,
) -> Result<
    tokio::sync::watch::Receiver<rustbgpd_api::rib_service::FibRouteSnapshot>,
    tokio::task::JoinError,
> {
    let rows = source.borrow_and_update().clone();
    let initial = tokio::task::spawn_blocking(move || project_fib_route_snapshot(rows)).await?;
    let (tx, rx) = tokio::sync::watch::channel(initial);
    tokio::spawn(refresh_fib_route_snapshots(
        source,
        tx,
        project_fib_route_snapshot,
    ));
    Ok(rx)
}

fn project_fib_route_snapshot(
    rows: Arc<rustbgpd_api::fib_status::FibStatusRows>,
) -> rustbgpd_api::rib_service::FibRouteSnapshot {
    rustbgpd_api::rib_service::FibRouteSnapshot::new(rows)
}

async fn refresh_fib_route_snapshots(
    mut source: tokio::sync::watch::Receiver<Arc<rustbgpd_api::fib_status::FibStatusRows>>,
    tx: tokio::sync::watch::Sender<rustbgpd_api::rib_service::FibRouteSnapshot>,
    project: impl Fn(
        Arc<rustbgpd_api::fib_status::FibStatusRows>,
    ) -> rustbgpd_api::rib_service::FibRouteSnapshot
    + Send
    + Sync
    + 'static,
) {
    let project = Arc::new(project);
    while source.changed().await.is_ok() {
        let rows = source.borrow_and_update().clone();
        let project = project.clone();
        let published = tx.clone();
        match tokio::task::spawn_blocking(move || {
            // Publication and retired-row destruction stay off executor threads.
            published.send_replace(project(rows));
        })
        .await
        {
            // Publish every finished generation before coalescing later changes.
            Ok(()) => {}
            Err(error) => {
                error!(%error, "FIB status projection stopped; retaining last complete snapshot");
                break;
            }
        }
    }
}

/// Share a prepared FIB publication with all API listeners and event readers.
async fn make_fib_route_snapshot(
    source: tokio::sync::watch::Receiver<Arc<rustbgpd_api::fib_status::FibStatusRows>>,
) -> Result<rustbgpd_api::rib_service::FibRouteSnapshotReader, tokio::task::JoinError> {
    fib_route_snapshots(source)
        .await
        .map(rustbgpd_api::rib_service::FibRouteSnapshotReader::new)
}

/// Project the actor-owned BFD snapshot into the presence-aware public API.
/// New daemons always publish `Some(false|true)`; `None` is reserved for an
/// older serving daemon whose field 5 was absent on the wire.
fn bfd_status_to_proto(status: &bfd_runtime::BfdStatus) -> rustbgpd_api::proto::BfdSession {
    rustbgpd_api::proto::BfdSession {
        peer_address: status.peer.to_string(),
        state: bfd_session_state_to_proto(status.state) as i32,
        diagnostic: bfd_diagnostic_to_str(status.diagnostic).to_string(),
        strict: status.strict,
        remote_administrative_down: Some(status.remote_admin_down),
        multihop: status.multihop,
        peer_interface: status.peer_interface.clone(),
    }
}

/// The `rustbgpd(8)` man page, hand-maintained roff. The daemon's arg
/// parser is hand-rolled (no clap), so this mirrors the `--help` text
/// above — keep the two in sync when adding a flag.
#[expect(clippy::too_many_lines, reason = "one roff document, one literal")]
fn man_page() -> String {
    format!(
        r#".TH RUSTBGPD 8 "" "rustbgpd {version}" "System Administration"
.SH NAME
rustbgpd \- API\-first BGP daemon with gRPC control plane
.SH SYNOPSIS
.B rustbgpd
[\fIOPTIONS\fR] [\fICONFIG_PATH\fR]
.br
.B rustbgpd --migrate-config
\fIACTION\fR --offline [--dry-run] \fICONFIG_PATH\fR
.SH DESCRIPTION
.B rustbgpd
is a BGP daemon managed through its gRPC API. It loads a TOML
configuration file at startup, speaks BGP on the required
\fBlisten_port\fR (conventionally 179), and exposes a gRPC control
plane plus Prometheus metrics. Day\-to\-day inspection and runtime
changes go through the
.BR rbgp (1)
CLI.
.PP
The daemon runs in the foreground, writes no pidfile and logs to
stdout; run it under a supervisor such as systemd. The first persisted
runtime change (a gRPC mutation or config transaction) rewrites
\fICONFIG_PATH\fR in canonical form, without comments, so the daemon
user needs write access to the file and its directory.
.SH ARGUMENTS
.TP
\fICONFIG_PATH\fR
Path to the TOML config file. Defaults to
\fI/etc/rustbgpd/config.toml\fR.
.SH OPTIONS
.TP
\fB\-\-migrate\-config\fR \fIACTION\fR
Run an offline, in-place Linux config migration. Actions are
\fBpin-legacy\fR and \fBprepare-secure\fR.
Requires \fB--offline\fR and an explicit config path. \fB--dry-run\fR
performs the complete proof without replacement.
The operator must stop or quiesce the daemon first; \fB--offline\fR is an
assertion, not daemon discovery.
.TP
\fB\-\-check\fR
Validate the config and exit without starting the daemon. A valid
config that was warned about still exits 0; see
.B EXIT STATUS
and
.BR \-\-strict .
.TP
\fB\-\-strict\fR
Only with
.BR \-\-check :
exit 1 if the check reported any warning, instead of 0. Intended for
CI and deployment gates that must not accept a valid\-but\-risky
config. Passing it without
.B \-\-check
is an error.
.TP
\fB\-\-diff\fR \fIPATH\fR
Compare the config against \fIPATH\fR and show what SIGHUP would
change.
.TP
\fB\-\-check\-mrt\fR \fIFILE\fR
Run the received BGP messages recorded in \fIFILE\fR (MRT BGP4MP,
optionally gzip\-compressed) through the import path of the neighbor
entries in the config, and report per neighbor what is accepted and what
is rejected, with reasons. Starts no session and opens no socket.
.TP
\fB\-\-json\fR
Output as JSON (only with \fB\-\-diff\fR or \fB\-\-check\-mrt\fR).
.TP
\fB\-\-runtime\-state\-dir\fR \fIDIR\fR
Assert the config's \fBruntime_state_dir\fR. The daemon (and
\fB\-\-check\fR) refuses to start when \fIDIR\fR differs from it, so a
supervisor's stop hook and the daemon cannot use different directories.
.TP
\fB\-\-release\-core\-isolation\fR
One-shot, with \fB\-\-runtime\-state\-dir\fR only: raise the CE-facing
links that an exited daemon's EVPN core-isolation hold left
administratively down, using the ownership receipt in \fIDIR\fR and
without reading the config. Refuses while a running daemon holds the
receipt lock. Exits 0 only when no owned link is left down; 1 when the
directory, lock or receipt is unusable or an ambiguous entry remains
down. Run it from the supervisor's stop hook (systemd
\fBExecStopPost=\fR).
.TP
\fB\-\-init\-config\fR \fIPROFILE\fR
Print a starter config to stdout and exit. Profiles: {profiles}.
.TP
\fB\-\-stdout\fR
Accepted with \fB\-\-init\-config\fR and ignored; output always goes
to stdout.
.TP
\fB\-\-dump\-config\-schema\fR
Print the config JSON Schema to stdout and exit.
.TP
\fB\-\-man\fR
Print this man page (roff) to stdout and exit.
.TP
\fB\-\-version\fR, \fB\-V\fR
Print version and exit.
.TP
\fB\-\-help\fR, \fB\-h\fR
Print the help message.
.SH EXIT STATUS
.TP
.B 0
Success. For
.BR \-\-check ,
the config is valid; without
.B \-\-strict
this includes a valid config that warnings were reported for.
.TP
.B 1
The config was rejected, or
.B \-\-check \-\-strict
reported at least one warning. For
.BR \-\-diff ,
1 means the diff carries actionable changes; a config that cannot be
loaded exits 2 there. A running daemon also exits
1 when a component failure ends it (legacy BGP listen mode could bind
neither family; explicit
.B listen_addresses
mode could not bind every configured endpoint; a configured gRPC listener
failed to start or a configured metrics/readiness listener failed to bind; or
the RIB manager, peer manager,
RPKI subsystem, BGP listener task, BGP accept-forwarding task, or injection
lease expiry task exited unexpectedly),
so that a supervisor configured
with
.B Restart=on\-failure
restarts it. An operator\-initiated shutdown exits 0.
.TP
.B 2
Invalid invocation: an unusable flag combination or a missing
argument. For
.BR \-\-diff ,
also a candidate or current config that could not be loaded, or a
diff that could not be serialized. For
.BR \-\-check\-mrt ,
also a recording that is damaged, unreadable or without an UPDATE from a
configured neighbor.
.TP
.B 70
Settlement fail\-stop: a running daemon could not prove that a runtime
config change settled and stopped itself. Restart it to recover; see
docs/how\-to/settlement\-watchdog.md. For
.B \-\-init\-config
or
.BR \-\-migrate\-config :
an internal error.
.SH SIGNALS
.TP
\fBSIGHUP\fR
Reload the configuration file and hot\-apply the changes. A SIGHUP
that arrives during startup is held until the reload handler is
installed, then runs one reload.
.TP
\fBSIGTERM\fR
Shut down gracefully once the runtime starts (registered before any listener
binds).
.SH FILES
.TP
\fI/etc/rustbgpd/config.toml\fR
Default configuration file.
.SH SEE ALSO
.BR rbgp (1)
"#,
        version = env!("CARGO_PKG_VERSION"),
        profiles = crate::config::profiles::PROFILE_NAMES.join(", ")
    )
}

/// Block SIGHUP from the start of daemon boot until `run` installs its
/// handler: the default action terminates the process, so a HUP from config
/// management during config load or logging init would kill the daemon. A
/// HUP sent meanwhile stays pending and runs one reload once `run` unblocks
/// it. Threads started in the window, the tokio runtime's included, inherit
/// the block and keep it; the main thread drives `run` through `block_on`
/// for the daemon's whole life and receives every SIGHUP after the unblock.
fn hold_sighup_until_handler() {
    set_sighup_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK);
}

fn set_sighup_mask(how: nix::sys::signal::SigmaskHow) {
    let mut set = nix::sys::signal::SigSet::empty();
    set.add(nix::sys::signal::Signal::SIGHUP);
    if let Err(error) = nix::sys::signal::pthread_sigmask(how, Some(&set), None) {
        eprintln!("error: cannot change the SIGHUP signal mask: {error}");
        exit_after_logs(1);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the daemon entrypoint keeps startup validation and shutdown ownership together"
)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    let display_mode = args[1..]
        .iter()
        .find(|arg| matches!(arg.as_str(), "--version" | "-V" | "--man" | "--help" | "-h"));
    if let Some(mode) = display_mode {
        if args.len() != 2 {
            invalid_invocation(format_args!("{mode} must be used alone"));
        }
        return match mode.as_str() {
            "--version" | "-V" => stdout_exit(write_stdout(|writer| {
                writeln!(writer, "rustbgpd {}", env!("CARGO_PKG_VERSION"))
            })),
            "--man" => stdout_exit(write_stdout(|writer| write!(writer, "{}", man_page()))),
            "--help" | "-h" => stdout_exit(write_stdout(|writer| {
                writeln!(
                    writer,
                    "rustbgpd {} — API-first BGP daemon\n\n\
             Usage: rustbgpd [OPTIONS] [CONFIG_PATH]\n\n\
             Arguments:\n  \
               CONFIG_PATH  Path to TOML config file [default: /etc/rustbgpd/config.toml]\n\n\
             Options:\n  \
               --migrate-config ACTION  Offline in-place migration: pin-legacy or\n                        \
                                        prepare-secure; requires\n                        \
                                        --offline and an explicit CONFIG_PATH\n  \
               --offline             Confirm migration runs without a daemon\n  \
               --dry-run             Prove migration without replacing CONFIG_PATH\n  \
               --check               Validate config and exit without starting the daemon\n  \
               --strict              With --check, exit 1 if anything was warned about (for CI\n                        \
                                     and deployment gates). Rejected without --check\n  \
               --diff PATH           Compare config against PATH and show what SIGHUP would change\n  \
               --check-mrt FILE      Report which routes in a recording of received BGP messages\n                        \
                                     (MRT BGP4MP) the config accepts, and why it rejects the\n                        \
                                     others; starts no session\n  \
               --json                Output as JSON (only with --diff or --check-mrt)\n  \
               --runtime-state-dir DIR\n                        \
                                     Assert the config's runtime_state_dir; the daemon refuses\n                        \
                                     to start when they differ\n  \
               --release-core-isolation\n                        \
                                     With --runtime-state-dir only: raise the links an exited\n                        \
                                     daemon's EVPN core-isolation hold left down, then exit\n  \
               --init-config PROFILE Print a starter config to stdout and exit.\n                        \
                                     Profiles: {}\n  \
               --stdout              Accepted with --init-config and ignored (output always\n                        \
                                     goes to stdout)\n  \
               --dump-config-schema  Print the config JSON Schema to stdout and exit\n  \
               --man                 Print the man page (roff) to stdout and exit\n  \
               --version             Print version and exit\n  \
               --help                Print this help message\n\n\
             Runtime:\n  \
               Runs in the foreground with no pidfile and logs to stdout; run it under\n  \
               a supervisor such as systemd. The first persisted runtime change (a gRPC\n  \
               mutation or config transaction) rewrites CONFIG_PATH in canonical form,\n  \
               without comments, so the daemon user needs write access to the file\n  \
               and its directory.\n\n\
             Exit status:\n  \
               0  Success. For --check: the config is valid; without --strict this\n     \
                  includes a valid config that was warned about\n  \
               1  The config was rejected, or --check --strict found warnings.\n     \
                  For --diff: the diff carries actionable changes.\n     \
                  A running daemon exits 1 on a component failure that ends it\n     \
                  (legacy BGP mode bound neither family; an explicit listen_addresses\n     \
                  endpoint failed to bind; a configured gRPC listener failed to\n     \
                  start or a configured metrics/readiness listener failed to bind;\n     \
                  or unexpected RIB manager, peer manager,\n     \
                  RPKI subsystem, BGP listener task, BGP accept-forwarding task, or\n     \
                  injection lease expiry task exit)\n  \
               2  Invalid invocation (unknown flag combination, missing argument).\n     \
                  For --diff: also a config that could not be loaded.\n     \
                  For --check-mrt: also a file that is damaged, unreadable or\n     \
                  without an UPDATE from a configured neighbor\n  \
                  --release-core-isolation exits 0 only when no owned link is left\n     \
                  down, and 1 otherwise\n  \
               70 Settlement fail-stop: a running daemon could not prove that a\n     \
                  runtime config change settled and stopped itself. Restart it to\n     \
                  recover; see docs/how-to/settlement-watchdog.md. For\n     \
                  --init-config or --migrate-config: an internal error",
                    env!("CARGO_PKG_VERSION"),
                    crate::config::profiles::PROFILE_NAMES.join(", ")
                )
            })),
            _ => unreachable!("display mode was matched above"),
        };
    }

    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--migrate-config" | "--offline" | "--dry-run"))
    {
        return config_migration::run(&args);
    }

    // Parse flags and config path from remaining args.
    let mut check_only = false;
    let mut strict = false;
    let mut diff_path: Option<String> = None;
    let mut mrt_path: Option<String> = None;
    let mut expect_mrt_path = false;
    let mut json_output = false;
    let mut init_profile: Option<String> = None;
    let mut to_stdout = false;
    let mut dump_schema = false;
    let mut config_path: Option<String> = None;
    let mut expect_diff_path = false;
    let mut expect_init_profile = false;
    let mut runtime_state_dir_flag: Option<String> = None;
    let mut expect_runtime_state_dir = false;
    let mut release_core_isolation = false;
    for arg in &args[1..] {
        if expect_runtime_state_dir {
            if arg.starts_with('-') {
                invalid_invocation("--runtime-state-dir requires a directory argument");
            }
            runtime_state_dir_flag = Some(arg.clone());
            expect_runtime_state_dir = false;
        } else if arg == "--runtime-state-dir" {
            if runtime_state_dir_flag.is_some() {
                invalid_invocation("--runtime-state-dir may only be specified once");
            }
            expect_runtime_state_dir = true;
        } else if arg == "--release-core-isolation" {
            release_core_isolation = true;
        } else if expect_diff_path {
            if arg.starts_with('-') {
                invalid_invocation("--diff requires a path argument");
            }
            diff_path = Some(arg.clone());
            expect_diff_path = false;
        } else if expect_mrt_path {
            if arg.starts_with('-') {
                invalid_invocation("--check-mrt requires a file argument");
            }
            mrt_path = Some(arg.clone());
            expect_mrt_path = false;
        } else if expect_init_profile {
            if arg.starts_with('-') {
                invalid_invocation(format_args!(
                    "--init-config requires a profile name (one of: {})",
                    crate::config::profiles::PROFILE_NAMES.join(", ")
                ));
            }
            init_profile = Some(arg.clone());
            expect_init_profile = false;
        } else if arg == "--check" {
            check_only = true;
        } else if arg == "--strict" {
            strict = true;
        } else if arg == "--diff" {
            if diff_path.is_some() {
                invalid_invocation("--diff may only be specified once");
            }
            expect_diff_path = true;
        } else if arg == "--check-mrt" {
            if mrt_path.is_some() {
                invalid_invocation("--check-mrt may only be specified once");
            }
            expect_mrt_path = true;
        } else if arg == "--json" {
            json_output = true;
        } else if arg == "--init-config" {
            if init_profile.is_some() {
                invalid_invocation("--init-config may only be specified once");
            }
            expect_init_profile = true;
        } else if arg == "--stdout" {
            to_stdout = true;
        } else if arg == "--dump-config-schema" {
            dump_schema = true;
        } else if !arg.starts_with('-') {
            if config_path.is_some() {
                invalid_invocation("multiple CONFIG_PATH arguments");
            }
            config_path = Some(arg.clone());
        } else {
            eprintln!("error: unknown option: {arg}");
            eprintln!(
                "usage: rustbgpd [--runtime-state-dir DIR] [--check [--strict]] [--diff PATH] [--check-mrt FILE] [--json] [--init-config PROFILE] [--dump-config-schema] [CONFIG_PATH]\n       rustbgpd --release-core-isolation --runtime-state-dir DIR\n       rustbgpd (--help | -h)\n       rustbgpd (--version | -V)\n       rustbgpd --man"
            );
            process::exit(2);
        }
    }
    if expect_diff_path {
        eprintln!("error: --diff requires a path argument");
        process::exit(2);
    }
    if expect_mrt_path {
        invalid_invocation("--check-mrt requires a file argument");
    }
    if expect_runtime_state_dir {
        invalid_invocation("--runtime-state-dir requires a directory argument");
    }
    // ADR-0140: a one-shot release that never reads the config, so a
    // broken config cannot stop it from raising the links.
    if release_core_isolation {
        let Some(directory) = runtime_state_dir_flag else {
            invalid_invocation("--release-core-isolation requires --runtime-state-dir DIR");
        };
        if args.len() != 4 {
            invalid_invocation("--release-core-isolation takes only --runtime-state-dir DIR");
        }
        return ExitCode::from(evpn_core_isolation::release_core_isolation(Path::new(
            &directory,
        )));
    }
    if runtime_state_dir_flag.is_some()
        && (diff_path.is_some() || init_profile.is_some() || dump_schema)
    {
        invalid_invocation("--runtime-state-dir applies only to a daemon start or --check");
    }
    if expect_init_profile {
        eprintln!(
            "error: --init-config requires a profile name (one of: {})",
            crate::config::profiles::PROFILE_NAMES.join(", ")
        );
        process::exit(2);
    }
    if json_output && diff_path.is_none() && mrt_path.is_none() {
        eprintln!("error: --json can only be used with --diff or --check-mrt");
        process::exit(2);
    }
    if mrt_path.is_some()
        && (check_only
            || strict
            || diff_path.is_some()
            || init_profile.is_some()
            || to_stdout
            || dump_schema
            || runtime_state_dir_flag.is_some())
    {
        invalid_invocation("--check-mrt takes only --json and CONFIG_PATH");
    }
    // `--strict` only modifies `--check`. Accepting it silently on a
    // daemon run would let a CI gate that meant `--check --strict` boot a
    // daemon instead and still report success.
    if strict && !check_only {
        eprintln!("error: --strict can only be used with --check");
        process::exit(2);
    }
    if check_only && diff_path.is_some() {
        invalid_invocation("--check cannot be combined with --diff");
    }
    // `--stdout` is only the `--init-config` output target. Without it,
    // a bare `--stdout` would otherwise fall through to normal daemon
    // startup (silently, on a box with /etc/rustbgpd/config.toml).
    if to_stdout && init_profile.is_none() {
        eprintln!("error: --stdout can only be used with --init-config");
        process::exit(2);
    }
    // `--init-config` is a standalone mode, not a modifier on a daemon
    // run — reject combining it with the other one-shot modes rather
    // than silently letting init win and ignoring them.
    if init_profile.is_some() && (check_only || diff_path.is_some()) {
        eprintln!("error: --init-config cannot be combined with --check or --diff");
        process::exit(2);
    }
    if init_profile.is_some() && config_path.is_some() {
        invalid_invocation("--init-config cannot be combined with CONFIG_PATH");
    }
    // `--dump-config-schema` is a standalone mode, like `--init-config`:
    // reject combining it rather than silently letting one mode win.
    if dump_schema {
        if config_path.is_some() {
            invalid_invocation("--dump-config-schema cannot be combined with CONFIG_PATH");
        }
        if check_only || diff_path.is_some() || init_profile.is_some() || to_stdout {
            eprintln!("error: --dump-config-schema cannot be combined with other modes");
            process::exit(2);
        }
        return stdout_exit(write_stdout(|writer| {
            write!(writer, "{}", config::config_json_schema())
        }));
    }

    // `--init-config PROFILE` prints a curated starter config and exits —
    // handled before loading any runtime config, since config generation
    // must work before a config file (or daemon) exists. `--stdout` is
    // accepted alongside it for compatibility and ignored: stdout is the
    // only output target.
    if let Some(profile) = init_profile {
        let Some(toml) = crate::config::profiles::profile_toml(&profile) else {
            eprintln!(
                "error: unknown profile {profile:?}; available: {}",
                crate::config::profiles::PROFILE_NAMES.join(", ")
            );
            process::exit(2);
        };
        // Self-check: the built-in template must validate. A failure here
        // is a bug in the profile, not operator error — fail loud so it's
        // never emitted as broken bootstrap.
        if let Err(diagnostic) =
            Config::load_toml_with_diagnostics(toml, &format!("--init-config {profile}"))
        {
            eprintln!(
                "internal error: built-in profile {profile:?} failed validation:\n{diagnostic}"
            );
            process::exit(70);
        }
        return stdout_exit(write_stdout(|writer| write!(writer, "{toml}")));
    }

    let config_path = config_path.unwrap_or_else(|| "/etc/rustbgpd/config.toml".to_string());

    // The v3 locator is config-adjacent and must be resolved before a real
    // daemon boot opens, sizes, or parses the candidate.  One-shot validation
    // and diff modes remain read-only and therefore do not inspect or consume
    // pending commit-confirm state.
    let daemon_start = !check_only && diff_path.is_none() && mrt_path.is_none();
    let launch_identity = if daemon_start {
        hold_sighup_until_handler();
        let identity = confirm_journal::v3::LaunchIdentity::resolve(Path::new(&config_path))
            .unwrap_or_else(|error| {
                eprintln!(
                    "error: invalid launch config identity for commit-confirm authority: {error}"
                );
                process::exit(1);
            });
        Some(identity)
    } else {
        None
    };
    let mut boot_revert_notice = None;
    let accepted = if let Some(identity) = &launch_identity {
        match identity.boot_revert_check() {
            Ok(Some(revert)) => {
                boot_revert_notice = Some(confirm_journal::BootRevertNotice {
                    confirm_id: revert.notice.confirm_id,
                    backup_path: PathBuf::new(),
                    backup_suffix: revert.notice.backup_suffix,
                    rollback_failed: revert.notice.rollback_failed,
                    redact_paths: true,
                    journal_cleanup_failed: revert.notice.residue_cleanup_failed,
                });
                revert.accepted
            }
            Ok(None) => match AcceptedConfigSnapshot::load(Path::new(&config_path), None) {
                Ok(snapshot) => Arc::new(snapshot),
                Err(diagnostic) => {
                    print_config_load_error(&diagnostic, &config_path);
                    process::exit(1);
                }
            },
            Err(message) => {
                eprintln!(
                    "error: {message}; locator: {}",
                    identity.locator_path().display()
                );
                process::exit(1);
            }
        }
    } else {
        match AcceptedConfigSnapshot::load(Path::new(&config_path), None) {
            Ok(snapshot) => Arc::new(snapshot),
            Err(diagnostic) => {
                print_config_load_error(&diagnostic, &config_path);
                // `--diff` documents 2 for a config that cannot be loaded on
                // either side, the same code its candidate load uses below;
                // 1 there means the diff carries actionable changes. Boot and
                // `--check` keep 1.
                process::exit(if diff_path.is_some() { 2 } else { 1 });
            }
        }
    };
    let config = accepted.config();
    // The stop-hook helper opens the directory without following a final
    // symlink, so a symlink here would fail only at stop; refuse it now.
    if let Some(flag) = runtime_state_dir_flag.as_deref()
        && std::fs::symlink_metadata(flag).is_ok_and(|m| m.file_type().is_symlink())
    {
        eprintln!(
            "error: --runtime-state-dir {flag} is a symlink; pass the real directory, which \
             the core-isolation release helper opens without following symlinks"
        );
        process::exit(1);
    }
    if let Some(flag) = runtime_state_dir_flag.as_deref()
        && !same_directory(Path::new(flag), &config.runtime_state_dir())
    {
        eprintln!(
            "error: --runtime-state-dir {flag} differs from the config's runtime_state_dir {}; \
             the core-isolation stop hook and the daemon must use the same directory",
            config.runtime_state_dir().display()
        );
        process::exit(1);
    }

    if let Some(file) = &mrt_path {
        let result = mrt_check::run(&config, Path::new(file));
        let report = result.unwrap_or_else(|error| {
            eprintln!("error: {file}: {error}");
            process::exit(2);
        });
        let output = if json_output {
            report.json()
        } else {
            report.text()
        };
        let written = write_stdout(|writer| write!(writer, "{output}"));
        if written.is_ok() && !report.evaluated_any() {
            eprintln!("error: {file}: no configured neighbor was evaluated");
            return ExitCode::from(2);
        }
        return stdout_exit(written);
    }

    // ADR-0142: interface-only neighbors receive Router Advertisements on a
    // raw ICMPv6 socket. Without CAP_NET_RAW, `--check` and startup fail
    // here instead of running without discovery.
    if diff_path.is_none()
        && !config.neighbors.interface_only().is_empty()
        && let Err(error) = ra_discovery::probe_raw_socket()
    {
        eprintln!("error: {error}");
        process::exit(1);
    }

    if check_only {
        // `--check` matches what the daemon would enforce under
        // `[policy] require_passing_tests`, without needing the knob. With
        // the knob set, the load above already ran the tests.
        if !config.policy.require_passing_tests
            && let Err(error) = config.policy.verify_rpol_tests()
        {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
        // Retain the exact staged generation used for credential preflight so
        // expiry warnings describe those bytes without reading the files again.
        let grpc_listeners = match resolve_grpc_listeners(&config) {
            Ok(listeners) => listeners,
            Err(error) => {
                eprintln!("error: invalid gRPC listener configuration: {error}");
                return ExitCode::FAILURE;
            }
        };
        #[cfg(target_os = "linux")]
        for listener in &grpc_listeners {
            if let ListenerEndpoint::Uds { path, .. } = &listener.endpoint {
                match rustbgpd_api::server::check_uds_parent(path) {
                    Ok(None) => {}
                    Ok(Some(note)) => eprintln!(
                        "note: gRPC UDS {}: {note}; recheck on the daemon host as the daemon user",
                        path.display()
                    ),
                    Err(error) => {
                        eprintln!("error: gRPC UDS {}: {error}", path.display());
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
        // The summary line is the only thing some operators read. When
        // anything was flagged it must not be able to pass for a clean
        // result, so `OK` is spent only on a check with nothing to report
        // and otherwise gives way to the count. Without `--strict` the exit
        // code stays 0 either way — these are warnings, not failures.
        let warnings = check_warnings(&config, &grpc_listeners);
        let output = write_stdout(|writer| {
            if config.validation_state_is_unused() {
                writeln!(writer, "note: {VALIDATION_STATE_UNUSED}")?;
            }
            if warnings == 0 {
                writeln!(writer, "config OK: {config_path}")
            } else {
                writeln!(
                    writer,
                    "config VALID, {warnings} WARNING{} — NOT a clean check: {config_path}",
                    if warnings == 1 { "" } else { "S" }
                )
            }
        });
        if output.is_err() || warnings == 0 {
            return stdout_exit(output);
        }
        if strict {
            // Exit 1, the same code a `--check` that could not load the
            // config uses: from a gate's point of view both mean "this
            // config did not pass". 2 stays reserved for how the command
            // was invoked.
            eprintln!(
                "error: --strict: {warnings} warning{} — not a clean check",
                if warnings == 1 { "" } else { "s" }
            );
            process::exit(1);
        }
        return ExitCode::SUCCESS;
    }

    if let Some(ref diff_target) = diff_path {
        let new_config = match Config::load_with_diagnostics(diff_target) {
            Ok(c) => c,
            Err(diagnostic) => {
                eprintln!("{diagnostic}");
                process::exit(2);
            }
        };
        let diff = config::diff_config_with(
            &config,
            &new_config,
            crate::reload::tcp_ao_live_rotation_candidate,
        );
        let output = if json_output {
            let output = config::config_diff_json_value(&diff);
            match serde_json::to_string_pretty(&output) {
                Ok(json) => write_stdout(|writer| writeln!(writer, "{json}")),
                Err(e) => {
                    eprintln!("error: failed to serialize diff: {e}");
                    process::exit(2);
                }
            }
        } else {
            write_stdout(|writer| write_config_diff(writer, &diff))
        };
        if let Err(error) = output {
            return stdout_exit(Err(error));
        }
        return ExitCode::from(u8::from(diff.has_actionable_changes()));
    }

    // V1/v2 locator-free authority is receive-retired in v0.65. Refuse it
    // untouched: only an N-1 daemon can decide whether it should revert.
    if boot_revert_notice.is_none()
        && let Err(message) = confirm_journal::refuse_retired_journal(
            &confirm_journal::journal_path(&config.runtime_state_dir()),
        )
    {
        eprintln!("error: {message}");
        process::exit(1);
    }

    let log_levels = config.per_peer_log_levels();
    let json_logs = config.global.telemetry.log_format == config::LogFormatConfig::Json;
    if let Err(e) = init_logging(&log_levels, json_logs) {
        eprintln!("error: failed to initialize logging: {e}");
        process::exit(1);
    }
    let _flush_logs = FlushLogsOnDrop;

    #[cfg(target_os = "linux")]
    match raise_nofile_soft_limit() {
        Ok((soft, hard)) if soft < hard => {
            info!(
                from = soft,
                to = hard,
                "raised soft nofile limit to the hard limit"
            );
        }
        Ok((soft, hard)) => info!(soft, hard, "soft nofile limit already at the hard limit"),
        Err(e) => warn!(error = %e, "failed to raise the soft nofile limit"),
    }

    let runtime_state_path = config.runtime_state_dir();
    // Pin the shared authority before any marker, receipt, or bundle access.
    // Every daemon-owned state file lives here, so an unusable directory, an
    // unsafe owner or mode, or a final symlink refuses boot.
    let runtime_state_directory = match PinnedRuntimeStateDirectory::prepare(&runtime_state_path) {
        Ok(directory) => Arc::new(directory),
        Err(error) => {
            error!(
                path = %runtime_state_path.display(),
                %error,
                "refusing to start: runtime_state_dir must be a directory owned by the daemon user and not group- or world-writable"
            );
            // The log may go to stdout or a collector; a refusal to start
            // must also say why where a supervisor shows it.
            flush_logs(LOG_FLUSH_LIMIT);
            eprintln!(
                "error: refusing to start: runtime_state_dir {}: {error}",
                runtime_state_path.display()
            );
            exit_after_logs(1);
        }
    };
    // Panic reports use the same retained authority as all other runtime state.
    install_panic_hook(Arc::clone(&runtime_state_directory));

    #[cfg(feature = "dhat-heap")]
    let profiler = Some(
        dhat::Profiler::builder()
            .file_name("dhat-heap.json")
            .build(),
    );
    #[cfg(not(feature = "dhat-heap"))]
    let profiler: Option<()> = None;

    // Pin the route receive-stamp epoch before any session can capture an
    // instant, so no stamp saturates to the epoch.
    rustbgpd_rib::route::ReceivedAt::init_epoch();
    // Debug-build test seam: a SIGHUP sent here lands in the startup window
    // that `hold_sighup_until_handler` covers.
    #[cfg(debug_assertions)]
    if std::env::var_os("RUSTBGPD_TEST_SIGHUP_BEFORE_RUN").is_some() {
        nix::sys::signal::kill(nix::unistd::getpid(), nix::sys::signal::Signal::SIGHUP)
            .expect("send the test SIGHUP");
    }
    let worker_threads = resolve_worker_threads(config.global.worker_threads);
    info!(worker_threads, "initializing tokio runtime");
    // Workers inherit the blocked SIGHUP for life; an on_thread_start
    // unblock would race `run`'s handler registration (workers launch in
    // build()), so it waits until the daemon spawns a child that needs SIGHUP.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
        .unwrap_or_else(|e| fatal_startup_error("failed to create tokio runtime", e));
    let component_failed = rt.block_on(run(
        accepted,
        boot_revert_notice,
        launch_identity.expect("daemon boot resolved launch config identity"),
        runtime_state_directory,
        profiler,
    ));
    leave_daemon_runtime(rt);
    if component_failed {
        // The coordinated teardown already ran (NOTIFICATIONs, GR marker,
        // checkpoints); the non-zero code tells supervisors (e.g. systemd
        // Restart=on-failure) this was a component failure, not a clean stop.
        exit_after_logs(1);
    }
    ExitCode::SUCCESS
}

/// Leave the runtime as it is: the process exits right after this. A shutdown
/// closes the timers at once, but a task in `block_in_place` runs on; the RIB
/// actor, which nothing waits for, then panics when it polls its timers.
fn leave_daemon_runtime(runtime: tokio::runtime::Runtime) {
    std::mem::forget(runtime);
}

/// How one coordinated-shutdown wait ended.
#[derive(Debug, PartialEq, Eq)]
enum ShutdownWait<T> {
    Completed(T),
    DeadlineExpired,
    SecondSignal,
}

impl<T> ShutdownWait<T> {
    /// Why shutdown stopped waiting, or `None` when the stage completed.
    const fn abandoned(&self) -> Option<&'static str> {
        match self {
            Self::Completed(_) => None,
            Self::DeadlineExpired => Some("deadline_expired"),
            Self::SecondSignal => Some("second_signal"),
        }
    }
}

/// Await one shutdown stage until it completes, its deadline expires, or a
/// further termination signal cancels `stop_waiting`. A stage that is already
/// complete wins over a cancelled token, so skipped waits still cost nothing.
async fn shutdown_wait<T>(
    deadline: Option<Duration>,
    stop_waiting: &tokio_util::sync::CancellationToken,
    stage: impl Future<Output = T>,
) -> ShutdownWait<T> {
    let bounded = async {
        match deadline {
            Some(deadline) => tokio::time::timeout(deadline, stage).await.ok(),
            None => Some(stage.await),
        }
    };
    tokio::select! {
        biased;
        outcome = bounded => outcome.map_or(ShutdownWait::DeadlineExpired, ShutdownWait::Completed),
        () = stop_waiting.cancelled() => ShutdownWait::SecondSignal,
    }
}

/// Wait for the close turn itself: a query can pass a held `BeginClose`.
/// `Completed(false)` means the primary lane or the reply was dropped.
async fn begin_rib_outbound_close(
    rib_tx: &mpsc::Sender<RibUpdate>,
    deadline: Duration,
    stop_waiting: &tokio_util::sync::CancellationToken,
) -> ShutdownWait<bool> {
    shutdown_wait(Some(deadline), stop_waiting, async {
        let (reply, done) = oneshot::channel();
        rib_tx.send(RibUpdate::BeginClose { reply }).await.is_ok() && done.await.is_ok()
    })
    .await
}

/// Cancel the returned token on the next SIGINT or SIGTERM. Armed once
/// coordinated shutdown has begun, however it began, so that signal means
/// "stop waiting": every wait without its own deadline is skipped, while
/// bounded cleanup still runs to its own limits.
///
/// An owned runtime-config settlement is the one wait that can be long, and
/// it is never skipped: the signal instead fences the registered owner as
/// `operator_forced`, which takes the watchdog's own fail-stop path (exit 70
/// after the grace, recovery evidence left on disk for the next boot). Every
/// signal-versus-owner race has one terminal outcome. The fence and the
/// owner's settlement are one compare-and-swap on the operation state, so an
/// owner that settled first is left settled and the drain continues
/// normally, and a fence that won leaves the owner parked until exit 70. An
/// operation that registers after this load is not fenced: shutdown has
/// begun, so the registration-site gate check settles it without running its
/// body and the drain's short bounded wait covers it. An owner registered at
/// signal time is fenced whatever its phase; one still in preflight has no
/// durable effect to recover. An owner the budget or an executor loss had
/// already fenced is reported as such rather than as a skipped wait: its
/// fail-stop was in flight before the signal arrived.
fn stop_waiting_on_signal(
    mut sigint: tokio::signal::unix::Signal,
    mut sigterm: tokio::signal::unix::Signal,
    runtime_config_settlement: RuntimeConfigSettlementWatchdog,
) -> tokio_util::sync::CancellationToken {
    let stop_waiting = tokio_util::sync::CancellationToken::new();
    let cancel = stop_waiting.clone();
    tokio::spawn(async move {
        let signal = tokio::select! {
            _ = sigint.recv() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        };
        if runtime_config_settlement.force_fail_stop() {
            error!(
                signal,
                fence_reason = "operator_forced",
                exit_status = AMBIGUOUS_CONFIG_EXIT_STATUS,
                "termination signal received during coordinated shutdown; the owned runtime-config settlement is fenced and the daemon will fail-stop"
            );
        } else if let Some(fence_reason) = runtime_config_settlement.owner_fence_reason() {
            warn!(
                signal,
                fence_reason,
                exit_status = AMBIGUOUS_CONFIG_EXIT_STATUS,
                "termination signal received during coordinated shutdown; the owned runtime-config settlement is already fenced and the daemon will fail-stop"
            );
        } else {
            warn!(
                signal,
                "termination signal received during coordinated shutdown; skipping waits that have no deadline"
            );
        }
        cancel.cancel();
    });
    stop_waiting
}

/// How long a panicking thread waits for the queued log lines. Most panics are
/// contained in one task and the daemon runs on, so this stays far below the
/// shortest BGP hold time.
const PANIC_LOG_FLUSH_LIMIT: Duration = Duration::from_millis(100);

/// Number of panic reports retained in `<runtime_state_dir>/crash/`;
/// older reports are pruned on every write.
const PANIC_REPORTS_KEPT: usize = 10;

/// Shape of one `crash/panic-<ts>.toml` report (human-panic pattern:
/// message, location, thread, version, timestamp only — never env vars
/// or argv, which could carry secrets).
#[derive(Serialize)]
struct PanicReport<'a> {
    message: &'a str,
    location: &'a str,
    thread: &'a str,
    version: &'a str,
    timestamp_unix_seconds: u64,
}

/// Install a global panic hook that writes a panic report under
/// `crash_dir` and queues the message for stderr, worded as by the default
/// hook, which would wait for a stalled reader. `rbgp doctor` sweeps these
/// reports into support bundles.
fn install_panic_hook(directory: Arc<PinnedRuntimeStateDirectory>) {
    let last_location = Mutex::new(String::new());
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_string());
        let location = info.location().map(ToString::to_string).unwrap_or_default();
        let thread = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string();
        // Best-effort: a failing report write must never mask the panic.
        let _ = report_panic_once_per_location(&last_location, &location, || {
            let crash =
                open_state_child_directory(&directory.file, std::ffi::OsStr::new("crash"), true)?;
            let metadata = crash.metadata()?;
            if metadata.mode() & 0o022 != 0 {
                return Err(std::io::Error::other("unsafe crash directory mode"));
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            write_panic_report_in(
                &crash,
                &directory.display_path.join("crash"),
                now,
                &message,
                &location,
                &thread,
            )
        });
        // `RUST_BACKTRACE` alone decides, as in the default hook.
        // `Backtrace::capture` would let `RUST_LIB_BACKTRACE` override it.
        let backtrace = || std::backtrace::Backtrace::force_capture();
        let backtrace = match std::env::var_os("RUST_BACKTRACE") {
            Some(style) if style == "full" => format!("stack backtrace:\n{:#}", backtrace()),
            Some(style) if style != "0" => format!("stack backtrace:\n{}", backtrace()),
            _ => "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
                .to_string(),
        };
        write_stderr(format!("\nthread '{thread}' {info}\n{backtrace}"));
        // Wait only briefly: the messages matter if this panic ends the
        // process, and this may be a thread that routes.
        flush_logs(PANIC_LOG_FLUSH_LIMIT);
    }));
}

/// Run `write` unless `location` is where the last panic report this process
/// wrote was raised. A recovered panic that repeats at one source location (an
/// RTR client restarting on every retry) then writes one report instead of
/// pruning every older report out of the directory. An unknown location never
/// counts as a repeat.
///
/// `last` is updated only after `write` succeeds, so a failed write (a full
/// disk) leaves the next panic at that location free to write its report. The
/// lock is held across the write, which keeps concurrent panics ordered. A
/// panic inside `write` cannot deadlock on it: a panic raised while the panic
/// hook runs aborts the process instead of entering the hook again.
fn report_panic_once_per_location(
    last: &Mutex<String>,
    location: &str,
    write: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut last = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !location.is_empty() && *last == location {
        return Ok(());
    }
    write()?;
    location.clone_into(&mut last);
    Ok(())
}

/// Write one panic report and prune the crash directory to the most
/// recent [`PANIC_REPORTS_KEPT`] reports.
#[cfg(test)]
fn write_panic_report(
    crash_dir: &Path,
    message: &str,
    location: &str,
    thread: &str,
) -> std::io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    write_panic_report_at(crash_dir, now, message, location, thread)
}

/// [`write_panic_report`] with the clock read by the caller.
#[cfg(test)]
fn write_panic_report_at(
    crash_dir: &Path,
    now: Duration,
    message: &str,
    location: &str,
    thread: &str,
) -> std::io::Result<()> {
    std::fs::create_dir_all(crash_dir)?;
    write_panic_report_in(
        &File::open(crash_dir)?,
        crash_dir,
        now,
        message,
        location,
        thread,
    )
}

fn write_panic_report_in(
    directory: &File,
    crash_dir: &Path,
    now: Duration,
    message: &str,
    location: &str,
    thread: &str,
) -> std::io::Result<()> {
    /// Distinguishes reports written by this process in one millisecond.
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let report = PanicReport {
        message,
        location,
        thread,
        version: env!("CARGO_PKG_VERSION"),
        timestamp_unix_seconds: now.as_secs(),
    };
    let body = toml::to_string(&report).map_err(std::io::Error::other)?;
    // The pid and a per-process sequence distinguish reports with the
    // same wall-clock millisecond.
    let name = format!(
        "panic-{:010}-{:03}-{}-{}.toml",
        now.as_secs(),
        now.subsec_millis(),
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    );
    let path = crash_dir.join(&name);
    // Staged under `<name>.toml.tmp` and renamed into place, so a process
    // that dies mid-write leaves no empty or truncated report; the prune
    // below and `rbgp doctor` only read `*.toml`.
    confirm_journal::write_state_at(directory, &path, body.as_bytes(), true)
        .map_err(std::io::Error::other)?;
    prune_panic_reports(directory, &name);
    Ok(())
}

/// Reserve one slot for the report just written. After a backward clock
/// step it can sort before every previous report.
fn prune_panic_reports(directory: &File, published: &str) {
    let Ok(mut entries) = nix::dir::Dir::openat(
        directory,
        ".",
        nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    ) else {
        return;
    };
    let mut names: Vec<String> = entries
        .iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str().ok()?;
            (name != published
                && name.starts_with("panic-")
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("toml")))
            .then(|| name.to_owned())
        })
        .collect();
    names.sort();
    for oldest in names
        .iter()
        .take(names.len().saturating_sub(PANIC_REPORTS_KEPT - 1))
    {
        let _ = nix::unistd::unlinkat(
            directory,
            oldest.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
    }
}

/// Raise the soft `RLIMIT_NOFILE` to the hard limit and return the prior
/// `(soft, hard)` pair.
///
/// A foreground run from a login shell or a default `docker run` inherits a
/// soft limit of 1024 while every peer costs descriptors. The hard limit set
/// by the supervisor (`LimitNOFILE=`, `--ulimit`) stays the ceiling.
#[cfg(target_os = "linux")]
fn raise_nofile_soft_limit() -> nix::Result<(u64, u64)> {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    if soft < hard {
        setrlimit(Resource::RLIMIT_NOFILE, hard, hard)?;
    }
    Ok((soft, hard))
}

/// Default tokio worker-thread cap when neither env nor config specifies one.
const DEFAULT_WORKER_THREAD_CAP: usize = 8;

/// Resolve the tokio worker-thread count: `RUSTBGPD_WORKER_THREADS` (if a
/// positive integer) overrides the `[global] worker_threads` config field,
/// which in turn overrides the default of `min(available parallelism, 8)`.
/// A zero or unparseable value is ignored in favor of the next source. The
/// cap right-sizes the async runtime for an I/O-bound daemon — reducing
/// virtual-address reservation and scheduler footprint (it is RSS-neutral)
/// rather than spawning one worker per core on high-core-count hosts.
fn resolve_worker_threads(configured: Option<usize>) -> usize {
    let env = match std::env::var("RUSTBGPD_WORKER_THREADS") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            warn!("ignoring non-unicode RUSTBGPD_WORKER_THREADS");
            None
        }
    };
    resolve_worker_threads_from(env, configured)
}

/// Pure core of [`resolve_worker_threads`] with the environment value injected,
/// so the precedence (env > config > capped default) is unit-testable without
/// touching process-global env state.
fn resolve_worker_threads_from(env: Option<String>, configured: Option<usize>) -> usize {
    if let Some(raw) = env {
        match raw.trim().parse::<usize>() {
            Ok(n) if n > 0 => return n,
            // An explicit `0` means "unset" — fall through silently.
            Ok(_) => {}
            Err(_) => warn!(
                value = %raw,
                "ignoring invalid RUSTBGPD_WORKER_THREADS (expected a positive integer)"
            ),
        }
    }
    if let Some(n) = configured.filter(|n| *n > 0) {
        return n;
    }
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(DEFAULT_WORKER_THREAD_CAP)
}

/// Production capacity of the transport→RIB update channel. ADR-0078
/// made overflow a pacing knob (session tasks block, never drop), so
/// this bounds in-flight inbound work, not correctness.
const RIB_CHANNEL_CAPACITY: usize = 4096;

/// Test-only override for [`RIB_CHANNEL_CAPACITY`] (ADR-0078 fault
/// injection). Filling the production 4096-slot channel against a real
/// peer would need thousands of in-flight UPDATE batches; the M63
/// interop smoke shrinks the channel so a modest stalled flood
/// saturates it deterministically and the block-never-drop path is
/// observable. Never set this in production. Read once at startup;
/// unset, zero, or unparseable values keep the production capacity.
const TEST_RIB_CHANNEL_CAPACITY_ENV: &str = "RUSTBGPD_TEST_RIB_CHANNEL_CAPACITY";

/// Test-only fault injection; never set this in production. The only accepted
/// values are `listener_panic`, `forwarder_return`, and `forwarder_panic`; all
/// others are ignored with a sanitized warning.
const TEST_BGP_INGRESS_EXIT_ENV: &str = "RUSTBGPD_TEST_BGP_INGRESS_EXIT";

/// Test-only one-based configured-peer ordinal that forces the real
/// `PeerManager` validation path to reject that peer. Invalid values are ignored
/// without echoing the raw environment value.
const TEST_INITIAL_PEER_REJECTION_AT_ENV: &str = "RUSTBGPD_TEST_INITIAL_PEER_REJECTION_AT";

/// Test-only Unix socket handshake: byte 1 reports gRPC bind, one received
/// byte releases configured-peer registration, and byte 2 reports completion.
const TEST_INITIAL_ROSTER_HOLD_ENV: &str = "RUSTBGPD_TEST_INITIAL_ROSTER_HOLD";

/// Test-only fault injection; never set this in production. The only accepted
/// value is `1`; all others are ignored with a sanitized warning.
const TEST_PEER_MANAGER_PANIC_ENV: &str = "RUSTBGPD_TEST_PEER_MANAGER_PANIC";

/// Test-only fault injection; never set this in production. The only accepted
/// value is `1`, which panics the ADR-0141 lease expiry task as it starts; all
/// others are ignored with a sanitized warning.
const TEST_LEASE_EXPIRY_PANIC_ENV: &str = "RUSTBGPD_TEST_LEASE_EXPIRY_PANIC";

/// Test-only fault injection; never set this in production. The value is the
/// absolute path of a Unix socket: byte 1 reports that the fault is armed,
/// and one received byte shuts down the bound metrics/readiness listening
/// socket so its accept loop takes the unusable-socket exit. Any other value
/// is ignored with a sanitized warning.
const TEST_METRICS_LISTENER_UNUSABLE_ENV: &str = "RUSTBGPD_TEST_METRICS_LISTENER_UNUSABLE";

/// Test-only fault injection; never set this in production. The only accepted
/// values are `rtr_client_panic`, which panics the second connection attempt
/// of the first cache's RTR client; `vrp_manager_panic`, which panics the
/// manager's task outside what it recovers from; `vrp_manager_update_panic`,
/// which panics the manager while it handles the second End of Data it
/// accepts; `vrp_manager_precommit_panic`, which loses the third data update
/// before it is applied; and `vrp_forwarder_panic`, which panics the VRP
/// forwarder on the second table it forwards. All others are ignored without echoing them.
const TEST_RPKI_TASK_EXIT_ENV: &str = "RUSTBGPD_TEST_RPKI_TASK_EXIT";

/// One aggregate budget to abort and account for every RPKI task after the
/// first unexpected exit. This is observability work before the ordinary
/// fail-stop teardown, not a grace period for live tasks.
const RPKI_FAILURE_RESOLUTION_DEADLINE: Duration = Duration::from_secs(1);
/// Bound on an authenticated RTR TCP handshake. A cache holding a different
/// TCP MD5 / TCP-AO key drops the signed SYN, so the mismatch surfaces as a
/// logged connection failure instead of a kernel-length SYN retry.
const RTR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn resolve_test_peer_manager_panic() -> bool {
    match std::env::var(TEST_PEER_MANAGER_PANIC_ENV) {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            warn!("ignoring invalid {TEST_PEER_MANAGER_PANIC_ENV}; expected 1");
            false
        }
    }
}

fn resolve_test_lease_expiry_panic() -> bool {
    match std::env::var(TEST_LEASE_EXPIRY_PANIC_ENV) {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            warn!("ignoring invalid {TEST_LEASE_EXPIRY_PANIC_ENV}; expected 1");
            false
        }
    }
}

fn resolve_test_metrics_listener_unusable() -> Option<std::path::PathBuf> {
    match std::env::var(TEST_METRICS_LISTENER_UNUSABLE_ENV) {
        Err(std::env::VarError::NotPresent) => None,
        Ok(value) if std::path::Path::new(&value).is_absolute() => Some(value.into()),
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            warn!(
                "ignoring invalid {TEST_METRICS_LISTENER_UNUSABLE_ENV}; expected an absolute socket path"
            );
            None
        }
    }
}

fn resolve_test_rpki_task_exit() -> Option<TestRpkiTaskExit> {
    match std::env::var(TEST_RPKI_TASK_EXIT_ENV) {
        Err(std::env::VarError::NotPresent) => None,
        Ok(value) if value == "rtr_client_panic" => Some(TestRpkiTaskExit::RtrClient),
        Ok(value) if value == "vrp_manager_panic" => Some(TestRpkiTaskExit::VrpManager),
        Ok(value) if value == "vrp_manager_update_panic" => {
            Some(TestRpkiTaskExit::VrpManagerUpdate)
        }
        Ok(value) if value == "vrp_manager_precommit_panic" => {
            Some(TestRpkiTaskExit::VrpManagerPrecommit)
        }
        Ok(value) if value == "vrp_forwarder_panic" => Some(TestRpkiTaskExit::VrpForwarder),
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            warn!(
                "ignoring invalid {TEST_RPKI_TASK_EXIT_ENV}; expected rtr_client_panic, \
                 vrp_manager_panic, vrp_manager_update_panic, vrp_manager_precommit_panic \
                 or vrp_forwarder_panic"
            );
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestRpkiTaskExit {
    RtrClient,
    VrpManager,
    VrpManagerUpdate,
    VrpManagerPrecommit,
    VrpForwarder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RpkiTaskKind {
    Unknown,
    VrpManager,
    VrpForwarder,
    RtrClient,
}

impl RpkiTaskKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::VrpManager => "VrpManager",
            Self::VrpForwarder => "VrpForwarder",
            Self::RtrClient => "RtrClient",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpkiTaskExitOutcome {
    Returned,
    Panicked,
    Cancelled,
}

impl RpkiTaskExitOutcome {
    const fn label(self) -> &'static str {
        match self {
            Self::Returned => "returned",
            Self::Panicked => "panic",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RpkiTaskExitObservation {
    task: RpkiTaskKind,
    outcome: RpkiTaskExitOutcome,
}

#[derive(Clone, Debug)]
struct RpkiFailureReport {
    first_observed: Option<RpkiTaskExitObservation>,
    panics: Vec<RpkiTaskKind>,
    resolution_complete: bool,
    remaining_classes: Vec<RpkiTaskKind>,
    remaining_count: usize,
}

impl RpkiFailureReport {
    fn new(first_observed: Option<RpkiTaskExitObservation>) -> Self {
        let panics = first_observed
            .filter(|observation| observation.outcome == RpkiTaskExitOutcome::Panicked)
            .map_or_else(Vec::new, |observation| vec![observation.task]);
        Self {
            first_observed,
            panics,
            resolution_complete: false,
            remaining_classes: Vec::new(),
            remaining_count: 0,
        }
    }

    fn primary(&self) -> (&'static str, &'static str) {
        match self.panics.as_slice() {
            [] => self.first_observed.map_or(("Unknown", "unknown"), |first| {
                (first.task.label(), first.outcome.label())
            }),
            [task] => (task.label(), "panic"),
            _ => ("Multiple", "multiple_panics"),
        }
    }

    fn record_remaining(&mut self, registry: &BTreeMap<Id, RpkiTaskKind>) {
        self.remaining_count = registry.len();
        self.remaining_classes = registry.values().copied().collect();
        self.remaining_classes.sort();
        self.remaining_classes.dedup();
    }
}

struct RpkiFailureNotice {
    deadline: tokio::time::Instant,
    fallback: RpkiFailureReport,
}

fn observe_rpki_task_exit(
    result: Result<(Id, ()), JoinError>,
    registry: &mut BTreeMap<Id, RpkiTaskKind>,
) -> RpkiTaskExitObservation {
    let (id, outcome) = match result {
        Ok((id, ())) => (id, RpkiTaskExitOutcome::Returned),
        Err(error) => {
            let outcome = if error.is_panic() {
                RpkiTaskExitOutcome::Panicked
            } else {
                RpkiTaskExitOutcome::Cancelled
            };
            (error.id(), outcome)
        }
    };
    RpkiTaskExitObservation {
        task: registry.remove(&id).unwrap_or(RpkiTaskKind::Unknown),
        outcome,
    }
}

/// Seed and drive the per-cache readiness, connectivity and End-of-Data age
/// metrics from the VRP manager. They are distinct signals: after an ordinary
/// disconnect a cache stays ready, and its age keeps advancing, until the
/// effective expire; a flush or expiry drops readiness and the age series.
/// Also counts the panics the manager recovers from and marks each cache it
/// then waits on for a full table. `inject_update_panic` is the test fault:
/// the second accepted End of Data panics in its observer.
fn observe_rpki_cache_metrics(
    manager: rustbgpd_rpki::VrpManager,
    metrics: &BgpMetrics,
    caches: &Arc<BTreeMap<std::net::SocketAddr, CacheEndpoint>>,
    inject_update_panic: bool,
) -> rustbgpd_rpki::VrpManager {
    for cache in caches.values() {
        let label = cache.address.as_str();
        metrics.set_rpki_cache_end_of_data_ready(label, false);
        metrics.set_rpki_cache_connected(label, false);
        metrics.seed_rpki_rtr_client_restarts(label);
        metrics.seed_rpki_rtr_record_limit_refusals(label);
        metrics.set_rpki_cache_resync_pending(label, false);
    }
    let readiness = metrics.clone();
    let resync_labels = Arc::clone(caches);
    let ready_labels = Arc::clone(caches);
    let connected_labels = Arc::clone(caches);
    let record_labels = Arc::clone(caches);
    let eod_labels = Arc::clone(caches);
    let connectivity = metrics.clone();
    let end_of_data = metrics.clone();
    let records = metrics.clone();
    let faults = metrics.clone();
    let resync = metrics.clone();
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    manager
        .with_fault_observer(move || {
            faults.record_rpki_task_restart(rustbgpd_telemetry::metrics::RPKI_TASK_VRP_MANAGER);
        })
        .with_resync_observer(move |server, pending| {
            resync.set_rpki_cache_resync_pending(&resync_labels[&server].address, pending);
        })
        .with_readiness_observer(move |server, ready| {
            readiness.set_rpki_cache_end_of_data_ready(&ready_labels[&server].address, ready);
        })
        .with_connectivity_observer(move |server, connected| {
            connectivity.set_rpki_cache_connected(&connected_labels[&server].address, connected);
        })
        .with_record_observer(move |server, row, low| {
            records.set_rpki_cache_records(
                &record_labels[&server].address,
                row.map(|r| [r.vrp_v4_count, r.vrp_v6_count, r.aspa_count]),
                low,
            );
        })
        .with_end_of_data_observer(move |server, accepted_at| {
            end_of_data
                .set_rpki_cache_end_of_data_accepted_at(&eod_labels[&server].address, accepted_at);
            if inject_update_panic && accepted_at.is_some() {
                let seen = accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert!(seen != 1, "injected VRP manager update panic");
            }
        })
}

fn register_rpki_task_kind(registry: &mut BTreeMap<Id, RpkiTaskKind>, id: Id, task: RpkiTaskKind) {
    assert!(
        registry.insert(id, task).is_none(),
        "Tokio reused a live RPKI task ID"
    );
}

async fn supervise_rpki_tasks(
    mut tasks: JoinSet<()>,
    mut registry: BTreeMap<Id, RpkiTaskKind>,
    first_exit_tx: oneshot::Sender<RpkiFailureNotice>,
    resolution_budget: Duration,
) -> RpkiFailureReport {
    let first = tasks
        .join_next_with_id()
        .await
        .map(|result| observe_rpki_task_exit(result, &mut registry));
    let deadline = tokio::time::Instant::now() + resolution_budget;
    let mut report = RpkiFailureReport::new(first);
    report.record_remaining(&registry);
    let _ = first_exit_tx.send(RpkiFailureNotice {
        deadline,
        fallback: report.clone(),
    });
    let mut mapping_complete =
        first.is_some_and(|observation| observation.task != RpkiTaskKind::Unknown);
    tasks.abort_all();
    loop {
        match tokio::time::timeout_at(deadline, tasks.join_next_with_id()).await {
            Ok(Some(result)) => {
                let observation = observe_rpki_task_exit(result, &mut registry);
                mapping_complete &= observation.task != RpkiTaskKind::Unknown;
                if observation.outcome == RpkiTaskExitOutcome::Panicked {
                    report.panics.push(observation.task);
                }
            }
            Ok(None) => break,
            Err(_) => {
                mapping_complete = false;
                break;
            }
        }
    }

    report.panics.sort();
    report.record_remaining(&registry);
    report.resolution_complete = mapping_complete && registry.is_empty();
    drop(tasks);
    report
}

fn log_rpki_failure(report: &RpkiFailureReport) {
    let (task, outcome) = report.primary();
    let task_list = |tasks: &[RpkiTaskKind]| {
        tasks
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(RpkiTaskKind::label)
            .collect::<Vec<_>>()
            .join(",")
    };
    let first_observed = report.first_observed.map_or_else(String::new, |first| {
        format!("{}:{}", first.task.label(), first.outcome.label())
    });
    error!(
        task,
        outcome,
        resolution_complete = report.resolution_complete,
        panic_count = report.panics.len(),
        panic_classes = %task_list(&report.panics),
        first_observed = %first_observed,
        remaining_classes = %task_list(&report.remaining_classes),
        remaining_count = report.remaining_count,
        "RPKI subsystem task exited unexpectedly"
    );
}

async fn await_rpki_failure_report(
    mut handle: JoinHandle<RpkiFailureReport>,
    notice: Option<RpkiFailureNotice>,
) -> RpkiFailureReport {
    let Some(notice) = notice else {
        // A closed notice channel proves the supervisor is ending; do not
        // manufacture a fresh attribution deadline.
        handle.abort();
        return handle
            .await
            .unwrap_or_else(|_| RpkiFailureReport::new(None));
    };
    match tokio::time::timeout_at(notice.deadline, &mut handle).await {
        Ok(Ok(report)) => report,
        Ok(Err(_)) => notice.fallback,
        Err(_) => {
            // The supervisor may have completed as this timeout fired.
            handle.abort();
            handle.await.unwrap_or(notice.fallback)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestBgpIngressExit {
    ListenerPanic,
    ForwarderReturn,
    ForwarderPanic,
}

#[derive(Debug)]
enum BgpForwarderOutcome {
    AcceptChannelClosed,
    Returned,
}

fn parse_test_bgp_ingress_exit(raw: Option<&str>) -> Result<Option<TestBgpIngressExit>, ()> {
    match raw {
        None => Ok(None),
        Some("listener_panic") => Ok(Some(TestBgpIngressExit::ListenerPanic)),
        Some("forwarder_return") => Ok(Some(TestBgpIngressExit::ForwarderReturn)),
        Some("forwarder_panic") => Ok(Some(TestBgpIngressExit::ForwarderPanic)),
        Some(_) => Err(()),
    }
}

fn resolve_test_bgp_ingress_exit() -> Option<TestBgpIngressExit> {
    let raw = match std::env::var(TEST_BGP_INGRESS_EXIT_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            warn!(
                "ignoring invalid {TEST_BGP_INGRESS_EXIT_ENV}; expected listener_panic, forwarder_return, or forwarder_panic"
            );
            return None;
        }
    };
    parse_test_bgp_ingress_exit(raw.as_deref()).unwrap_or_else(|()| {
        warn!("ignoring invalid {TEST_BGP_INGRESS_EXIT_ENV}; expected listener_panic, forwarder_return, or forwarder_panic");
        None
    })
}

fn parse_test_initial_peer_rejection_at(raw: Option<&str>) -> Result<Option<usize>, ()> {
    match raw {
        None => Ok(None),
        Some(raw) => raw
            .parse::<std::num::NonZeroUsize>()
            .map(|ordinal| Some(ordinal.get()))
            .map_err(|_| ()),
    }
}

fn resolve_test_initial_peer_rejection_at() -> Option<usize> {
    let raw = match std::env::var(TEST_INITIAL_PEER_REJECTION_AT_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            warn!(
                "ignoring invalid {TEST_INITIAL_PEER_REJECTION_AT_ENV}; expected a positive one-based ordinal"
            );
            return None;
        }
    };
    parse_test_initial_peer_rejection_at(raw.as_deref()).unwrap_or_else(|()| {
        warn!("ignoring invalid {TEST_INITIAL_PEER_REJECTION_AT_ENV}; expected a positive one-based ordinal");
        None
    })
}

/// Resolve the RIB channel capacity: [`TEST_RIB_CHANNEL_CAPACITY_ENV`]
/// (if a positive integer) overrides the production default. A capacity of
/// 1 is not supported: the peer manager's deferred RIB cleanup can hold the
/// only slot through a bounded session command or read, which then runs out
/// its timeout. Use 2 or more.
fn resolve_rib_channel_capacity() -> usize {
    let env = match std::env::var(TEST_RIB_CHANNEL_CAPACITY_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            warn!("ignoring non-unicode {TEST_RIB_CHANNEL_CAPACITY_ENV}");
            None
        }
    };
    let capacity = resolve_rib_channel_capacity_from(env.as_deref());
    if capacity == 1 {
        warn!(
            "{TEST_RIB_CHANNEL_CAPACITY_ENV}=1 is not supported: deferred RIB cleanup can hold \
             the only slot through a bounded session command or read; use 2 or more"
        );
    }
    if capacity != RIB_CHANNEL_CAPACITY {
        warn!(
            capacity,
            "{TEST_RIB_CHANNEL_CAPACITY_ENV} active: RIB channel capacity overridden \
             (ADR-0078 fault injection — test use only, never set in production)"
        );
    }
    capacity
}

/// Pure core of [`resolve_rib_channel_capacity`] with the environment
/// value injected, so the parse rule (positive usize → override,
/// anything else → production default) is unit-testable without
/// touching process-global env state.
fn resolve_rib_channel_capacity_from(env: Option<&str>) -> usize {
    if let Some(raw) = env {
        match raw.trim().parse::<usize>() {
            Ok(n) if n > 0 => return n,
            Ok(_) => {}
            Err(_) => warn!(
                value = %raw,
                "ignoring invalid {TEST_RIB_CHANNEL_CAPACITY_ENV} (expected a positive integer)"
            ),
        }
    }
    RIB_CHANNEL_CAPACITY
}

fn sighup_reload_metric_outcome(
    outcome: &Result<Result<SighupAuthority, SighupReloadError>, tokio::task::JoinError>,
) -> SighupReloadMetricOutcome {
    match outcome {
        Ok(Ok(authority)) => match authority.completion {
            reload::SighupCompletion::Complete => SighupReloadMetricOutcome::Complete,
            reload::SighupCompletion::KnownPartial { .. } => {
                SighupReloadMetricOutcome::KnownPartial
            }
        },
        Ok(Err(_)) => SighupReloadMetricOutcome::RejectedNoEffect,
        Err(_) => SighupReloadMetricOutcome::TaskFailed,
    }
}

fn record_sighup_coalesced(metrics: &BgpMetrics) {
    metrics.record_sighup_signal_coalesced();
}

/// `CLOCK_MONOTONIC` in microseconds, the clock `rbgp reload` reads before it
/// signals the daemon: a reload whose start is at or after that instant read
/// the config file after the signal was sent.
fn sighup_monotonic_micros() -> u64 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).map_or(0, |now| {
        u64::try_from(now.tv_sec())
            .unwrap_or(0)
            .saturating_mul(1_000_000)
            .saturating_add(u64::try_from(now.tv_nsec() / 1_000).unwrap_or(0))
    })
}

/// Debug-build test seams: `RUSTBGPD_TEST_SIGHUP_READ_HOLD` parks every SIGHUP
/// reload after its config-file read, and `RUSTBGPD_TEST_SIGHUP_SETTLED_HOLD`
/// parks the signal loop right after it handles a reload's settlement, each
/// until the test peer at that Unix socket path sends one byte.
#[cfg(debug_assertions)]
async fn sighup_test_hold(variable: &str) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let Some(path) = std::env::var_os(variable) else {
        return;
    };
    let mut stream = tokio::net::UnixStream::connect(path)
        .await
        .expect("connect SIGHUP read test hold");
    stream
        .write_all(&[1])
        .await
        .expect("report SIGHUP config read");
    stream
        .read_exact(&mut [0])
        .await
        .expect("await SIGHUP read release");
}

#[cfg(not(debug_assertions))]
async fn sighup_test_hold(_variable: &str) {}

#[cfg(test)]
static SIGHUP_CONFIG_READ_HOOK: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
static SIGHUP_CREDENTIAL_READ_HOOK: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
static SIGHUP_CREDENTIAL_DONE_HOOK: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
static SIGHUP_CREDENTIAL_HOOK_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn load_sighup_config_for_reload(
    path: String,
    prior_accepted: Arc<AcceptedConfigSnapshot>,
    live_bindings: rustbgpd_policy::datasets::DatasetBindings,
) -> Result<AcceptedConfigSnapshot, config::LoadFailure> {
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(hook) = SIGHUP_CONFIG_READ_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            hook();
        }
        AcceptedConfigSnapshot::load_for_reload(Path::new(&path), &prior_accepted, &live_bindings)
    })
    .await
    .map_err(|error| format!("config reload reader failed: {error}"))?
}

async fn reload_sighup_credentials(
    credentials: rustbgpd_api::credentials::CredentialStore,
) -> Result<u64, String> {
    let staged_store = credentials.clone();
    let staged = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(hook) = SIGHUP_CREDENTIAL_READ_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            hook();
        }
        let result = staged_store.stage_reload();
        #[cfg(test)]
        if let Some(hook) = SIGHUP_CREDENTIAL_DONE_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            hook();
        }
        result
    })
    .await
    .map_err(|error| format!("credential reload reader failed: {error}"))??;
    // Publish atomically on the runtime after the await so cancelling or
    // dropping the SIGHUP future while `spawn_blocking` reads files never
    // publishes a new credential generation without settlement.
    credentials.publish_reload(staged)
}

fn settle_sighup_credential_reload(
    trace: &SighupReloadTraceHandle,
    completion: &mut reload::SighupCompletion,
    published: bool,
) {
    if published {
        trace
            .lock()
            .expect("SIGHUP trace poisoned")
            .applied("grpc_credentials.reload", "[global.telemetry]");
        return;
    }
    let failure = reload::ReloadStepFailure {
        bucket: "grpc_credentials.reload",
        target: String::new(),
        error: ReloadStepError::Rejected("gRPC credential publication rejected".to_string()),
    };
    match completion {
        reload::SighupCompletion::Complete => {
            *completion = reload::SighupCompletion::KnownPartial {
                failures: vec![failure],
            };
        }
        reload::SighupCompletion::KnownPartial { failures } => failures.push(failure),
    }
}

const LAST_SIGHUP_EFFECT_LIMIT: usize = 32;
type LastSighupReloadState = Arc<Mutex<Option<rustbgpd_api::proto::SighupReloadRecord>>>;

fn sighup_unix_millis(time: SystemTime) -> u64 {
    u64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn publish_last_sighup(
    state: &LastSighupReloadState,
    mut record: rustbgpd_api::proto::SighupReloadRecord,
) {
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Refused before it read the file: what the reload before it found stands.
    if record.failure_bucket == "transaction.preflight"
        && let Some(previous) = state.as_mut()
    {
        record.pending_restart_required_fields =
            std::mem::take(&mut previous.pending_restart_required_fields);
    }
    *state = Some(record);
}

/// Take the edits that a transaction removed from the config file off the list
/// of `record`. Reflection with a derived cluster ID waits for the restart as
/// long as the file has the client.
fn drop_removed_edits(
    record: &mut rustbgpd_api::proto::SighupReloadRecord,
    accepted: Option<&watch::Receiver<Arc<AcceptedConfigSnapshot>>>,
) {
    let derived = accepted.is_some_and(|accepted| {
        let accepted = accepted.borrow().clone();
        let file = accepted.config_ref();
        file.global.cluster_id.is_none() && file.cluster_id().is_some()
    });
    let entry = format!("[global].{}", config::DERIVED_CLUSTER_ID_FIELD);
    record
        .pending_restart_required_fields
        .retain(|field| derived && *field == entry);
}

fn safe_sighup_target(bucket: &str, raw: &str, trace: &SighupReloadTrace) -> String {
    let section = match bucket {
        "reload.preflight" => trace.rejection_target.as_deref().unwrap_or("[config]"),
        "evpn_runtime.apply" => "[[evpn_instances]]",
        "fib_tables.apply" => "[[fib_tables]]",
        "policy.rpol.sync" => "[policy]",
        "grpc_credentials.reload" => "[global.telemetry]",
        "listener_auth.apply"
        | "listener_auth.withdraw"
        | "prefix_limit.prepare"
        | "prefix_limit.activate"
        | "tcp_ao.awaiting_peer" => "[neighbors]",
        _ => "[config]",
    };
    if raw.is_empty() {
        return section.to_string();
    }
    if raw == BMP_SWITCH_PENDING_TARGET {
        return raw.to_string();
    }
    if matches!(
        raw,
        "[config]"
            | "[global]"
            | "[neighbors]"
            | "[[dynamic_neighbors]]"
            | "[[evpn_instances]]"
            | "[[fib_tables]]"
            | "[[networks]]"
            | "[policy]"
            | "[policy] rpol_files"
            | "[policy.datasets]"
            | "[policy.explain]"
            | "[policy.explain], [policy.reject_retention]"
            | "[policy.import_chain]"
            | "[policy.export_chain]"
    ) {
        return raw.to_string();
    }
    // `<peer> (<what it kept>)`, which the daemon writes itself.
    let words: &[u8] = match bucket {
        "neighbors.left_running" => b" ()",
        _ => b"",
    };
    if raw.len() <= 128
        && raw.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"._:-%[],".contains(&byte) || words.contains(&byte)
        })
    {
        raw.to_string()
    } else {
        "[redacted]".to_string()
    }
}

fn sighup_failure(
    error: &SighupReloadError,
    trace: &SighupReloadTrace,
) -> (&'static str, String, String) {
    match error {
        SighupReloadError::CoordinatorClosed => (
            "coordinator_closed",
            "coordinator".to_string(),
            "[config]".to_string(),
        ),
        SighupReloadError::Failed(failure) => {
            let reason = if failure.bucket == "reload.preflight" {
                "unsupported_compound"
            } else if failure.bucket == "transaction.preflight" {
                "transaction_pending"
            } else if failure.bucket == "authority.preflight" {
                "authority_unavailable"
            } else {
                match &failure.error {
                    ReloadStepError::NotAccepted(_) => "step_not_accepted",
                    ReloadStepError::Rejected(_) | ReloadStepError::NotLoaded(_) => "step_rejected",
                    ReloadStepError::AcknowledgementLost => "acknowledgement_lost",
                }
            };
            (
                reason,
                failure.bucket.to_string(),
                safe_sighup_target(failure.bucket, &failure.target, trace),
            )
        }
    }
}

fn sighup_effect_proto(effect: &SighupEffect) -> rustbgpd_api::proto::SighupReloadEffect {
    rustbgpd_api::proto::SighupReloadEffect {
        bucket: effect.bucket.to_string(),
        target: safe_sighup_target(effect.bucket, &effect.target, &SighupReloadTrace::default()),
    }
}

/// The load error of a rejected config file, in the form without source text or
/// values. Other failures keep their closed codes.
fn sighup_load_error(
    outcome: &Result<Result<SighupAuthority, SighupReloadError>, tokio::task::JoinError>,
) -> String {
    let Ok(Err(SighupReloadError::Failed(failure))) = outcome else {
        return String::new();
    };
    let ReloadStepError::NotLoaded(failure) = &failure.error else {
        return String::new();
    };
    let end = failure.located.floor_char_boundary(4096);
    failure.located[..end].replace(|c: char| c.is_control() && c != '\n', " ")
}

fn last_sighup_record(
    started: SystemTime,
    outcome: &Result<Result<SighupAuthority, SighupReloadError>, tokio::task::JoinError>,
    trace: &SighupReloadTrace,
) -> rustbgpd_api::proto::SighupReloadRecord {
    let (reason_code, failure_bucket, failure_target) = match outcome {
        Ok(Ok(SighupAuthority {
            completion: reload::SighupCompletion::KnownPartial { failures },
            ..
        })) => failures.first().map_or_else(
            || ("step_rejected", String::new(), "[config]".to_string()),
            |failure| sighup_failure(&SighupReloadError::Failed(failure.clone()), trace),
        ),
        Ok(Err(error)) => sighup_failure(error, trace),
        Err(_) => (
            "task_failed",
            "reload.task".to_string(),
            "[config]".to_string(),
        ),
        Ok(Ok(_)) => ("", String::new(), String::new()),
    };
    let unapplied: Vec<_> = trace.planned.difference(&trace.applied).collect();
    let applied_total = u64::try_from(trace.applied.len()).unwrap_or(u64::MAX);
    let unapplied_total = u64::try_from(unapplied.len()).unwrap_or(u64::MAX);
    rustbgpd_api::proto::SighupReloadRecord {
        started_unix_millis: sighup_unix_millis(started),
        finished_unix_millis: sighup_unix_millis(SystemTime::now()),
        outcome: sighup_reload_metric_outcome(outcome).as_str().to_string(),
        route: trace.route.unwrap_or("").to_string(),
        reason_code: reason_code.to_string(),
        pending_restart_required_fields: trace
            .pending_restart_required_fields
            .iter()
            .cloned()
            .collect(),
        failure_detail: sighup_load_error(outcome),
        failure_bucket,
        failure_target,
        applied_total,
        applied: trace
            .applied
            .iter()
            .take(LAST_SIGHUP_EFFECT_LIMIT)
            .map(sighup_effect_proto)
            .collect(),
        applied_omitted: applied_total.saturating_sub(LAST_SIGHUP_EFFECT_LIMIT as u64),
        unapplied_total,
        unapplied: unapplied
            .into_iter()
            .take(LAST_SIGHUP_EFFECT_LIMIT)
            .map(sighup_effect_proto)
            .collect(),
        unapplied_omitted: unapplied_total.saturating_sub(LAST_SIGHUP_EFFECT_LIMIT as u64),
        // The run loop stamps the reload's monotonic start when it publishes.
        started_monotonic_micros: 0,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "runtime startup keeps listener, API, and shutdown wiring in one owner"
)]
/// Returns `true` when shutdown was caused by an unexpected component exit
/// (a failure — the process must exit non-zero),
/// `false` for operator-initiated shutdowns (signals, Shutdown RPC).
async fn run<T>(
    accepted: Arc<AcceptedConfigSnapshot>,
    boot_revert_notice: Option<confirm_journal::BootRevertNotice>,
    launch_identity: confirm_journal::v3::LaunchIdentity,
    runtime_state_directory: Arc<PinnedRuntimeStateDirectory>,
    profiler: Option<T>,
) -> bool {
    // Install every Unix signal handler before startup can bind or spawn an
    // externally reachable service. Signals delivered during startup remain
    // pending until the select loop begins instead of taking their default
    // process action in that window.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .unwrap_or_else(|e| fatal_startup_error("failed to register SIGINT handler", e));
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap_or_else(|e| fatal_startup_error("failed to register SIGTERM handler", e));
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .unwrap_or_else(|e| fatal_startup_error("failed to register SIGHUP handler", e));
    set_sighup_mask(nix::sys::signal::SigmaskHow::SIG_UNBLOCK);
    let test_bgp_ingress_exit = resolve_test_bgp_ingress_exit();
    let test_initial_peer_rejection_at = resolve_test_initial_peer_rejection_at();
    let test_peer_manager_panic = resolve_test_peer_manager_panic();
    let test_rpki_task_exit = resolve_test_rpki_task_exit();
    let test_lease_expiry_panic = resolve_test_lease_expiry_panic();

    let mut config = accepted.config();
    // Snapshot the gRPC listener config as it was at process start.
    // The live TCP/UDS listeners bind once and are not rebuilt on
    // SIGHUP; this snapshot is what they're actually serving. Reload
    // compares the new declared config against THIS snapshot (not
    // against the in-memory mutable `config`) so drift between
    // declared listener config and live state stays visible across
    // every reload, not just the first one. The runtime config is
    // patched on reload to keep these two listener fields equal to
    // the live state — no other reload semantics change.
    let live_grpc_tcp = config.global.telemetry.grpc_tcp.clone();
    let live_grpc_uds = config.global.telemetry.grpc_uds.clone();

    let start_time = tokio::time::Instant::now();
    let gr_restart_marker_path = config.gr_restart_marker_path();
    let runtime_state_directory = Some(runtime_state_directory);
    let gr_restart_marker_store = runtime_state_directory
        .as_ref()
        .map(|directory| GrRestartMarkerStore::new(Arc::clone(directory)));
    // This knob and child name are restart-required. Open the bundle relative
    // to the same verified descriptor as the marker.
    let warm_checkpoint_on_shutdown = config.global.warm_cache_checkpoint_on_shutdown;
    let warm_bundle_path = config.warm_bundle_dir();
    let warm_bundle_directory = if warm_checkpoint_on_shutdown {
        match runtime_state_directory
            .as_ref()
            .ok_or_else(|| "runtime-state directory is unavailable".to_string())
            .and_then(|directory| directory.prepare_warm_bundle())
        {
            Ok(directory) => {
                match directory.scavenge_owned_entries() {
                    Ok(report) if report.failed() > 0 => {
                        warn!(
                            path = %warm_bundle_path.display(),
                            removed = report.removed(),
                            failed = report.failed(),
                            first_error = %report
                                .first_failure()
                                .expect("failed cleanup has a first error"),
                            "warm checkpoint startup cleanup left some stale entries"
                        );
                    }
                    Ok(report) if report.removed() > 0 => {
                        info!(
                            path = %warm_bundle_path.display(),
                            removed = report.removed(),
                            "removed stale warm checkpoint entries at startup"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        warn!(
                            path = %warm_bundle_path.display(),
                            %error,
                            "warm checkpoint startup cleanup was skipped; shutdown publication remains available"
                        );
                    }
                }
                info!(
                    path = %warm_bundle_path.display(),
                    "prepared daemon-private warm checkpoint directory"
                );
                Some(Arc::new(directory))
            }
            Err(error) => {
                warn!(
                    path = %warm_bundle_path.display(),
                    %error,
                    "warm checkpoint publication unavailable; coordinated shutdown will retain a generationless GR marker"
                );
                None
            }
        }
    } else {
        None
    };
    let mut inherited_gr_restart_marker = None;
    let local_gr_restart_until = match gr_restart_marker_store
        .as_ref()
        .map_or(Ok(None), GrRestartMarkerStore::read)
    {
        Ok(Some(marker)) => {
            // The marker may be valid for hours with LLGR; the window it
            // opens here is as short as after a short restart.
            let max_restart_time_secs = max_gr_seconds(&config, gr_restart_window_secs);
            if let Some(resolution) = resolve_gr_restart_marker(
                &marker,
                SystemTime::now(),
                sample_gr_restart_clock(),
                max_restart_time_secs,
            ) {
                let deadline = StdInstant::now() + resolution.remaining;
                info!(
                    marker = %gr_restart_marker_path.display(),
                    marker_version = marker.version,
                    restart_time_secs = resolution.remaining.as_secs(),
                    expiry_clock = resolution.authority.as_str(),
                    clock_fallback_reason = resolution.fallback_reason.as_deref().unwrap_or("none"),
                    checkpoint_generation = marker.checkpoint_generation.as_deref().unwrap_or("none"),
                    "detected GR restart marker — static peers will advertise R=1 until the restart window expires"
                );
                inherited_gr_restart_marker = Some(marker);
                Some(deadline)
            } else {
                info!(
                    marker = %gr_restart_marker_path.display(),
                    "ignoring expired or unusable GR restart marker"
                );
                if let Some(store) = gr_restart_marker_store.as_ref()
                    && let Err(e) = store.remove()
                {
                    warn!(
                        marker = %gr_restart_marker_path.display(),
                        error = %e,
                        "failed to remove expired or unusable GR restart marker"
                    );
                }
                None
            }
        }
        Ok(None) => None,
        Err(e) => {
            warn!(
                marker = %gr_restart_marker_path.display(),
                error = %e,
                "ignoring invalid GR restart marker — starting without restarting-speaker mode"
            );
            if let Some(store) = gr_restart_marker_store.as_ref()
                && let Err(remove_err) = store.remove()
            {
                warn!(
                    marker = %gr_restart_marker_path.display(),
                    error = %remove_err,
                    "failed to remove malformed GR restart marker"
                );
            }
            None
        }
    };

    if let (Some(deadline), Some(expected_marker)) =
        (local_gr_restart_until, inherited_gr_restart_marker)
    {
        let marker_store = gr_restart_marker_store
            .as_ref()
            .expect("a read marker always has a pinned store")
            .clone();
        let marker_path = marker_store.display_path();
        let sleep_for = deadline.saturating_duration_since(StdInstant::now());
        tokio::spawn(async move {
            tokio::time::sleep(sleep_for).await;
            match marker_store.remove_if_matches(&expected_marker) {
                Ok(true) => {}
                Ok(false) => info!(
                    marker = %marker_path.display(),
                    "retained replacement GR restart marker after inherited expiry"
                ),
                Err(e) => {
                    warn!(
                        marker = %marker_path.display(),
                        error = %e,
                        "failed to remove expired GR restart marker"
                    );
                }
            }
        });
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        asn = config.global.asn,
        router_id = %config.global.router_id,
        neighbors = config.neighbors.all().count(),
        dynamic_neighbor_ranges = config.dynamic_neighbors.len(),
        "starting rustbgpd"
    );
    // The same set `--check` frames, logged here because this is the first
    // point on the daemon path with a subscriber installed — `Config::load`
    // runs before `init_logging`.
    log_config_advisories(&config, None);
    if let Some(reason) = launch_identity.confirmed_change_refusal() {
        warn!(
            %reason,
            "the config directory is open to other users: direct changes are saved, but \
             'rbgp config apply --confirm-id' will be refused; 'rbgp doctor' has the details"
        );
    }
    if config.validation_state_is_unused() {
        warn!("{VALIDATION_STATE_UNUSED}");
    }
    // The eBGP policy posture, in the log. `--check` frames this before
    // deployment, but a runtime config mutation rewrites the file
    // canonically and takes any banner the operator wrote with it — the log
    // is then the only place the posture is still stated.
    let unpoliced_ebgp = config.unpoliced_ebgp_boundaries();
    let ebgp_requires_policy = config.rfc8212_posture().policy_effective;
    if !unpoliced_ebgp.is_empty() {
        let dynamic_ranges = unpoliced_ebgp
            .iter()
            .filter(|boundary| boundary.is_dynamic_range())
            .count();
        if dynamic_ranges == 0 {
            let unpoliced_ebgp = unpoliced_ebgp.len();
            tracing::warn!(
                neighbors = unpoliced_ebgp,
                ebgp_requires_policy,
                "eBGP policy posture: {unpoliced_ebgp} neighbor(s) resolve no explicit policy — {}",
                if ebgp_requires_policy {
                    "those directions carry no routes (RFC 8212 reserved deny)"
                } else {
                    "those directions are unfiltered (permit all)"
                }
            );
        } else {
            let policy_boundaries = unpoliced_ebgp.len();
            let neighbors = policy_boundaries - dynamic_ranges;
            let consequence = if ebgp_requires_policy {
                "those directions carry no routes (RFC 8212 reserved deny)"
            } else {
                "those directions are unfiltered (permit all)"
            };
            tracing::warn!(
                policy_boundaries,
                neighbors,
                dynamic_ranges,
                ebgp_requires_policy,
                "eBGP policy posture: configured boundaries resolving no explicit policy: {policy_boundaries} — {consequence}"
            );
        }
    }

    let metrics = BgpMetrics::new();
    let grpc_listeners = resolve_grpc_listeners(&config).unwrap_or_else(|e| {
        error!(error = %e, "invalid gRPC listener configuration");
        exit_after_logs(1);
    });
    let grpc_credentials = grpc_listeners
        .first()
        .map(GrpcListenerConfig::credential_store);
    if let Some(credentials) = &grpc_credentials {
        warn_grpc_credential_files(credentials);
    }
    let grpc_tls_expiry_warning = grpc_listeners.iter().find_map(|listener| {
        matches!(listener.endpoint, ListenerEndpoint::Tcp(_)).then_some((
            listener.credential_index,
            listener.tls_expiry_warning_seconds,
        ))
    });
    if let (Some(credentials), Some((index, warning_seconds))) =
        (&grpc_credentials, grpc_tls_expiry_warning)
    {
        credentials
            .register_tls_expiry_metrics(metrics.registry(), index)
            .expect("gRPC TLS expiry metric registered once at startup");
        warn_grpc_tls_expiry(credentials, index, warning_seconds);
    }

    // Startup banner — human-friendly topology summary on stderr.
    print_startup_banner(&config, &grpc_listeners);
    if let Some(notice) = &boot_revert_notice {
        // Boot-time revert of an unconfirmed commit-confirmed transaction
        // (ADR-0076 Decision 6). Loud on purpose: the operator's last change
        // was undone and its candidate saved aside.
        if notice.redact_paths && notice.backup_suffix.is_none() {
            error!(
                confirm_id = %notice.confirm_id,
                rollback_failed = notice.rollback_failed,
                "the daemon stopped while it undid a commit-confirmed transaction — booted from the running config that the undo had already written; edits that waited for a restart are dropped"
            );
        } else if notice.redact_paths {
            error!(
                confirm_id = %notice.confirm_id,
                rollback_failed = notice.rollback_failed,
                unconfirmed_candidate_suffix = notice.backup_suffix,
                "commit-confirmed transaction was never confirmed before the last shutdown — verified and reverted to the pre-transaction config at boot; the unconfirmed candidate was saved beside its recorded target"
            );
        } else {
            error!(
                confirm_id = %notice.confirm_id,
                unconfirmed_candidate = %notice.backup_path.display(),
                rollback_failed = notice.rollback_failed,
                "commit-confirmed transaction was never confirmed before the last shutdown — reverted to the pre-transaction config at boot; the unconfirmed candidate config was saved aside"
            );
        }
        flush_logs(LOG_FLUSH_LIMIT);
        eprintln!(
            "!! commit-confirm boot revert: transaction {:?} was never confirmed before the last shutdown.",
            notice.confirm_id
        );
        if notice.rollback_failed {
            // The journal recorded a live rollback FAILURE for this
            // transaction: before this restart the runtime, the on-disk
            // config, and the journal were three-way inconsistent.
            eprintln!(
                "!! A live rollback of this transaction FAILED before the restart, so the pre-restart on-disk state was uncertain."
            );
        }
        if let Some(suffix) = &notice.backup_suffix
            && notice.redact_paths
        {
            eprintln!(
                "!! Booted from the verified pre-transaction config; the unconfirmed candidate was saved beside its recorded target, with {suffix:?} appended to its name."
            );
        } else if notice.redact_paths {
            eprintln!(
                "!! Booted from the running config that an interrupted undo had already written; edits that waited for a restart are dropped."
            );
        } else {
            eprintln!(
                "!! Booted from the pre-transaction config; the unconfirmed candidate was saved to {}.",
                notice.backup_path.display()
            );
        }
        if notice.journal_cleanup_failed {
            warn!(
                "commit-confirm boot revert reached durable terminal locator removal, but exact pending residue cleanup failed"
            );
        }
        // V3 reports a notice only after durable locator removal; later exact
        // residue cleanup is warning-only.
        metrics.record_config_transaction_lifecycle("boot_revert", "success");
    }
    let router_id: Ipv4Addr = config.global.router_id.parse().unwrap_or_else(|e| {
        error!(
            router_id = %config.global.router_id,
            error = %e,
            "invalid router-id after configuration validation"
        );
        exit_after_logs(1);
    });
    // Resolve the complete static-peer set before the RIB actor or any BGP
    // session starts. RFC 4724 restarting-speaker deferral must freeze this
    // roster up front; discovering peers incrementally after the first EoR
    // can release selection prematurely in a multi-peer topology.
    let mut peer_configs = config.resolved_neighbors_for_startup().unwrap_or_else(|e| {
        error!(error = %e, "invalid policy configuration");
        exit_after_logs(1);
    });
    // The global table first, then VRF by VRF: `neighbors_in` cuts it up.
    peer_configs.sort_by(|a, b| a.transport_config.vrf.cmp(&b.transport_config.vrf));
    // Allocate each static neighbor's RIB identity up front: the RIB's
    // startup waiters below and the peer manager's sessions share it.
    for neighbor in &mut peer_configs {
        let transport = &mut neighbor.transport_config;
        transport.rib_peer = rustbgpd_transport::RibPeerSlot::assigned(PeerId::allocate(
            rustbgpd_rib::PeerEndpoint::new(
                transport.remote_addr.ip(),
                transport.peer_interface.as_deref(),
                transport.vrf.as_deref(),
            ),
        ));
    }

    // Resolve every validated policy/EVPN startup derivation before the first
    // teardown-owned actor starts. A second failure after config validation is
    // a programming error, but remains daemon-fatal instead of dropping state.
    let _ = config.export_chain().unwrap_or_else(|e| {
        error!(error = %e, "invalid global export policy");
        exit_after_logs(1);
    });
    let evpn_instances = std::sync::Arc::new(config.resolve_evpn_instances().unwrap_or_else(|e| {
        fatal_startup_error(
            "EVPN instances failed to re-resolve after configuration validation",
            e,
        );
    }));
    let evpn_ip_vrfs = std::sync::Arc::new(config.resolve_evpn_ip_vrfs().unwrap_or_else(|e| {
        fatal_startup_error(
            "EVPN IP-VRFs failed to re-resolve after configuration validation",
            e,
        );
    }));
    #[cfg(target_os = "linux")]
    let srv6_plan = config.resolve_srv6().unwrap_or_else(|e| {
        fatal_startup_error("SRv6 VPN failed to re-resolve after validation", e);
    });
    let evpn_managed_netdevs =
        std::sync::Arc::new(config.resolve_managed_netdevs().unwrap_or_else(|e| {
            fatal_startup_error(
                "managed EVPN netdevs failed to re-resolve after configuration validation",
                e,
            );
        }));
    // `auto-lacp` segments: a bond that already has its LACP partner
    // originates from the first pass; one that does not stays NotReady
    // (no ESI, no routes) without blocking startup, and the runtime
    // probe spawned below brings it up when LACP converges.
    // The round is bounded, so a wedged netlink path only delays startup
    // by `STARTUP_PROBE_BOUND`; bonds not read in time start not ready.
    let evpn_auto_lacp_esis = config::AutoLacpEsis::default();
    let mut evpn_auto_esi_probe = evpn_auto_esi::AutoEsiProbe::new(metrics.clone());
    let evpn_auto_lacp_interfaces = config.auto_lacp_interfaces();
    if !evpn_auto_lacp_interfaces.is_empty() {
        let results = tokio::time::timeout(
            evpn_auto_esi::STARTUP_PROBE_BOUND,
            evpn_auto_esi::read_bonds(evpn_auto_lacp_interfaces.clone()),
        )
        .await
        .unwrap_or_default();
        evpn_auto_lacp_esis.replace(evpn_auto_esi::ready(&results));
        // Startup originates through the initial actor spawn below.
        evpn_auto_esi_probe.report(
            results,
            &config.auto_lacp_collisions(&evpn_auto_lacp_esis),
            None,
        );
    }
    let ethernet_segments = config
        .resolve_ethernet_segments_with(&evpn_auto_lacp_esis)
        .unwrap_or_else(|e| {
            fatal_startup_error(
                "Ethernet segments failed to re-resolve after configuration validation",
                e,
            );
        });

    // Prove the kernel accepts every RPKI cache server's TCP MD5 / TCP-AO
    // material before any teardown-owned actor starts. The RTR clients
    // spawned later dial with the same options and never fall back to
    // plaintext, so a refused key is a startup error rather than an endless
    // reconnect loop.
    for server in config
        .rpki
        .iter()
        .flat_map(|rpki| rpki.cache_servers.iter())
        .filter(|server| server.md5_password.is_some() || server.tcp_ao.is_some())
    {
        // Validation requires a numeric endpoint for authenticated caches.
        let Ok(addr) = server.address.parse::<std::net::SocketAddr>() else {
            continue;
        };
        let md5_password = server
            .md5_password
            .clone()
            .map(rustbgpd_transport::TransportAuthSecret::from);
        let tcp_ao = server
            .tcp_ao
            .as_ref()
            .map(crate::config::transport_tcp_ao_keyring);
        if let Err(error) = rustbgpd_transport::preflight_authenticated_dial(
            addr,
            md5_password.as_ref(),
            tcp_ao.as_ref(),
            &addr.to_string(),
        ) {
            fatal_startup_error(
                "RPKI cache server transport authentication rejected by the kernel",
                format!("cache {addr}: {error}"),
            );
        }
    }

    // Acquire every later-activated data-plane listener/socket now. Retaining
    // these resources reserves the operator's configured addresses, but no
    // BFD actor, BGP accept loop, or metrics HTTP server runs before its
    // existing activation barrier below.
    let bfd_initial = bfd_runtime::BfdRuntimeConfig::from_config(&config).unwrap_or_else(|error| {
        fatal_startup_error("failed to resolve configured BFD sessions", error);
    });
    // A `[[dynamic_neighbors]]` range with BFD has no session until a
    // connection is accepted; its socket family is opened here, never on
    // that network-triggered path.
    let mut bfd_sockets = bfd_initial.clone();
    bfd_sockets.sessions.extend(
        bfd_runtime::dynamic_range_socket_probes(&config).unwrap_or_else(|error| {
            fatal_startup_error("failed to resolve dynamic-range BFD sessions", error);
        }),
    );
    let bfd_prepared = bfd_runtime::prepare_runtime(&bfd_sockets).unwrap_or_else(|error| {
        fatal_startup_error(
            "failed to acquire sockets for configured BFD sessions",
            error,
        );
    });
    let listener_options = listener_socket_options(&config, neighbors_in(&peer_configs, None));
    let vrf_listeners = rustbgpd_transport::VrfListeners::default();
    for vrf in config.plain_vrfs() {
        let neighbors = neighbors_in(&peer_configs, Some(&vrf.name));
        vrf_listeners.add(vrf_listener_socket_options(vrf, neighbors));
    }
    let (accept_tx, mut accept_rx) = mpsc::channel::<rustbgpd_transport::AcceptedConnection>(64);
    let explicit_endpoints = config.explicit_listen_endpoints();
    let (listen_addr_v4, listen_addr_v6) = config.listen_addrs();
    let requested_endpoints = explicit_endpoints
        .clone()
        .unwrap_or_else(|| vec![listen_addr_v4, listen_addr_v6]);
    let listener_result = if let Some(endpoints) = explicit_endpoints.as_ref() {
        BgpListener::bind_strict_with_options(endpoints.clone(), accept_tx, listener_options).await
    } else {
        BgpListener::bind_dual_with_options(
            listen_addr_v4,
            listen_addr_v6,
            accept_tx,
            listener_options,
        )
        .await
    };
    let listener = match listener_result {
        Ok(listener) => listener.with_vrfs(vrf_listeners.clone()),
        Err(e) => {
            error!(
                requested_endpoints = ?requested_endpoints,
                error = %e,
                "failed to bind BGP listener on either address family (legacy mode) or every explicitly configured endpoint (explicit mode); inbound BGP sessions cannot be accepted — exiting"
            );
            exit_after_logs(1);
        }
    };
    let tcp_ao_listener_handle = Some(listener.tcp_ao_rotation_handle());
    let metrics_listener = if let Some(prometheus_addr) = config.prometheus_addr() {
        Some(
            metrics_server::MetricsListener::bind(prometheus_addr)
                .await
                .unwrap_or_else(|error| {
                    fatal_startup_error(
                        "failed to bind configured metrics/readiness listener",
                        error,
                    )
                }),
        )
    } else {
        None
    };
    let fib_policies = fib_runtime::Policies::resolve(&config.fib_tables, Some(&accepted))
        .unwrap_or_else(|error| fatal_startup_error("invalid FIB policy", error));
    // ── STARTUP TEARDOWN-OWNERSHIP BOUNDARY ───────────────────────
    // Every startup preflight above runs before the first actor that can
    // require bounded shutdown. All remaining fatal startup arms are the
    // configured-peer add transaction.

    // Spawn RIB manager.
    let cluster_id = config.cluster_id();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(resolve_rib_channel_capacity());
    // Every session's bulk route input shares one bound on rows queued for
    // the RIB, so peers answering at once cannot hold an unrelated UPDATE
    // behind all of their routes.
    let fleet_ingest = rustbgpd_rib::ingest_budget::FleetIngest::new();
    let (rib_query_tx, rib_query_rx) = mpsc::channel::<RibUpdate>(256);
    let (rib_summary_tx, rib_summary_rx) = mpsc::channel::<rustbgpd_rib::RibSummaryQuery>(256);
    let (rib_readiness_tx, rib_readiness_rx) = mpsc::channel::<rustbgpd_rib::RibReadinessQuery>(64);

    // Sessions carry their complete current effective export chain, including
    // global inheritance. A startup fallback here would restore an old chain
    // when a peer reconnects after the global chain was removed.
    let (peer_mgr_tx, peer_mgr_rx) = mpsc::channel::<PeerManagerCommand>(64);
    let recovery_peer_mgr_tx = peer_mgr_tx.clone();
    // Unbounded so the RIB actor never waits on (or fails a send into) the
    // capacity-disable task, and bounded by the dampening sources it
    // manages: a source's admission latch sends one notice, and re-arms only
    // when the operator re-enables the peer, which is refused until the
    // disable for that notice has completed. A full bounded lane would
    // instead stop the RIB actor (`notice_failed`).
    let (dampening_capacity_tx, dampening_capacity_rx) = mpsc::unbounded_channel();
    let mut rib_manager = RibManager::new(rib_rx, rib_query_rx, None, cluster_id, metrics.clone())
        .with_local_as(config.global.asn)
        .with_validation_ranking(config.validation_ranking())
        .with_readiness_queries(rib_readiness_rx)
        .with_summary_queries(rib_summary_rx)
        .with_dampening_capacity_notices(dampening_capacity_tx)
        .with_evpn_recovery_reset_handler(Arc::new(move |request, reply| {
            recovery_peer_mgr_tx
                .try_send(PeerManagerCommand::ResetEvpnRecoverySession { request, reply })
                .is_ok()
        }));
    #[cfg(target_os = "linux")]
    let tracker = if config.global.next_hop_tracking.enabled() {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        rib_manager =
            next_hop_tracking::attach(rib_manager, config.next_hop_ranges(), &metrics, rx);
        Some(tx)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let tracker = None;
    // GetPolicyStats reads the RIB's published export roster (ADR-0136)
    // instead of queueing on the RIB.
    let export_roster = rib_manager.export_roster();
    let injection_leases = rib_manager.injection_leases();
    if config.flowspec.validation == config::FlowSpecValidationMode::Rfc9117 {
        rib_manager = rib_manager.with_flowspec_validation(config.global.asn);
    }
    #[cfg(target_os = "linux")]
    if (config.global.honor_blackhole && config.global.install_blackhole_discard)
        || !config.global_fib_tables().is_empty()
    {
        rib_manager = rib_manager.with_eager_dataplane_prefix_index();
    }
    if let Some(deadline) = local_gr_restart_until {
        let interface_configs = config
            .interface_only_resolved_for_comparison()
            .unwrap_or_else(|e| {
                error!(error = %e, "invalid interface-only Graceful Restart configuration");
                exit_after_logs(1);
            });
        let restart = planned_restart(
            neighbors_in(&peer_configs, None),
            &interface_configs,
            start_time,
            deadline,
            &config.global.gr_eor_replay_owners,
        );
        rib_manager = rib_manager
            .with_selection_deferral(restart.deferral)
            .with_eor_grace(restart.eor_grace)
            .with_eor_source_wait(
                restart.eor_sources,
                start_time,
                tokio::time::Instant::from_std(deadline),
            );
    } else {
        // A cold boot holds nothing, but knowing the listed controllers lets
        // a replay-complete signal answer NOT_HOLDING rather than
        // NOT_EXPECTED.
        rib_manager = rib_manager.with_eor_grace(rustbgpd_rib::EorGraceConfig {
            peers: Vec::new(),
            replay_owners: config.global.gr_eor_replay_owners.clone(),
        });
    }
    // Unlike the planned-restart roster, a crash can leave routes from
    // neighbors without GR. OPEN alone does not finish their replay.
    let fib_restart = (!config.global_fib_tables().is_empty()).then(|| {
        let interfaces = config
            .interface_only_resolved_for_comparison()
            .unwrap_or_else(|e| {
                error!(error = %e, "invalid interface-only FIB restart configuration");
                exit_after_logs(1);
            });
        let (dynamic, seconds) = dynamic_fib_restart(&config);
        fib_restart_window(
            &mut rib_manager,
            neighbors_in(&peer_configs, None).iter().chain(&interfaces),
            seconds,
            start_time,
            local_gr_restart_until,
        )
        .with_dynamic(dynamic)
    });
    // ADR-0137: seed before sessions register; an established restart waiter
    // can then hold selection without making a never-up neighbor a blocker.
    match config.conditional_advertisement_set() {
        Ok(set) => rib_manager = rib_manager.with_conditional_advertisements(set),
        Err(e) => {
            error!(error = %e, "failed to resolve conditional advertisements — exiting");
            exit_after_logs(1);
        }
    }
    let mut rib_handle = match start_rib(rib_manager, &rib_tx, &config).await {
        Ok(task) => task,
        Err(error) => {
            error!(%error, "failed to install configured outbound prefix maxima or own prefixes — exiting");
            exit_after_logs(1);
        }
    };
    // ADR-0141 lease expiry. It holds a RIB sender, so teardown cancels and
    // joins it explicitly; an unexpected exit would leave owned injected
    // state permanent, so it is supervised like the RIB.
    let (lease_expiry_cancel, lease_expiry_cancel_rx) = tokio::sync::oneshot::channel();
    let lease_expiry =
        Arc::clone(&injection_leases).run_expiry(rib_tx.clone(), lease_expiry_cancel_rx);
    let mut lease_expiry_handle = tokio::spawn(async move {
        assert!(!test_lease_expiry_panic, "injected lease expiry task panic");
        lease_expiry.await
    });
    let mut lease_expiry_exited = false;

    // Validation snapshot channel: broadcast VRP + ASPA tables to transport
    // sessions for import-time route validation.  Starts empty — sessions fall
    // back to NotFound/Unknown until the first cache update arrives.
    let (validation_watch_tx, validation_watch_rx) =
        tokio::sync::watch::channel(rustbgpd_rpki::ValidationSnapshot::default());

    let (peer_mgr_readiness_tx, peer_mgr_readiness_rx) =
        mpsc::channel::<PeerManagerReadinessQuery>(64);
    let (peer_mgr_operator_tx, peer_mgr_operator_rx) = mpsc::channel::<EnqueuedOperatorQuery>(64);
    let (peer_mgr_internal_tx, peer_mgr_internal_rx) = mpsc::channel(1);

    let mut rpki_cache_queries = None;
    let mut rpki_supervisor: Option<JoinHandle<RpkiFailureReport>> = None;
    let mut rpki_failure_rx: Option<oneshot::Receiver<RpkiFailureNotice>> = None;
    // Spawn RPKI subsystem (VRP manager + per-cache RTR clients)
    if let Some(ref rpki_config) = config.rpki
        && !rpki_config.cache_servers.is_empty()
    {
        // One slot: the forwarder coalesces while the RIB is busy, so a
        // deeper queue would only hold more uncharged whole-table snapshots.
        // A forwarder that cannot take an update blocks the manager, and so
        // the RTR clients, whose undelivered data stays charged.
        let (validation_table_tx, validation_table_rx) = mpsc::channel(1);

        let endpoints = Arc::new(
            rpki_config
                .cache_servers
                .iter()
                .enumerate()
                .map(|(ordinal, server)| rpki_dial::endpoint(&server.address, ordinal))
                .collect::<BTreeMap<_, _>>(),
        );
        let (cache_inventory, cache_update_handle, handle) =
            rustbgpd_rpki::CacheInventoryAttachment::new(endpoints.keys().copied());
        rpki_cache_queries = Some(CacheQueries {
            handle,
            endpoints: Arc::clone(&endpoints),
        });

        // Spawn VRP + ASPA manager
        let label_endpoints = Arc::clone(&endpoints);
        let vrp_mgr = observe_rpki_cache_metrics(
            rustbgpd_rpki::VrpManager::new(cache_inventory, validation_table_tx)
                .with_cache_labeler(move |server| {
                    let endpoint = &label_endpoints[&server];
                    let address = if server.port() == 0 {
                        *endpoint
                            .connected_address
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                    } else {
                        Some(server)
                    };
                    (endpoint.address.clone(), address)
                }),
            &metrics,
            &endpoints,
            test_rpki_task_exit == Some(TestRpkiTaskExit::VrpManagerUpdate),
        );
        let vrp_mgr = if test_rpki_task_exit == Some(TestRpkiTaskExit::VrpManagerPrecommit) {
            vrp_mgr.with_test_precommit_panic_on(3)
        } else {
            vrp_mgr
        };
        let mut rpki_tasks = JoinSet::new();
        let mut rpki_task_registry = BTreeMap::new();
        let handle = rpki_tasks.spawn(async move {
            assert!(
                test_rpki_task_exit != Some(TestRpkiTaskExit::VrpManager),
                "injected VRP manager task panic"
            );
            vrp_mgr.run().await;
        });
        register_rpki_task_kind(
            &mut rpki_task_registry,
            handle.id(),
            RpkiTaskKind::VrpManager,
        );

        // Forward table updates to RIB manager + validation watch
        let inject_forwarder_panic = test_rpki_task_exit == Some(TestRpkiTaskExit::VrpForwarder);
        let forwarder_metrics = metrics.clone();
        let handle = rpki_tasks.spawn(forward_validation_tables(
            validation_table_rx,
            rib_tx.clone(),
            peer_mgr_tx.clone(),
            validation_watch_tx.clone(),
            inject_forwarder_panic.then_some(2),
            move || {
                forwarder_metrics
                    .record_rpki_task_restart(rustbgpd_telemetry::metrics::RPKI_TASK_VRP_FORWARDER);
            },
        ));
        register_rpki_task_kind(
            &mut rpki_task_registry,
            handle.id(),
            RpkiTaskKind::VrpForwarder,
        );

        // One record budget shared by every cache's client.
        let max_cache_records =
            usize::try_from(rpki_config.max_records_per_cache()).unwrap_or(usize::MAX);
        let record_budget = rustbgpd_rpki::RecordBudget::new(
            usize::try_from(rpki_config.max_records_total()).unwrap_or(usize::MAX),
        );

        // Spawn one RTR client per configured cache server
        for (cache_ordinal, server) in rpki_config.cache_servers.iter().enumerate() {
            let addr = rpki_dial::key(&server.address, cache_ordinal);
            let cache_label = endpoints[&addr].address.clone();
            let mut client_config =
                rustbgpd_rpki::RtrClientConfig::new(addr).with_cache_label(cache_label.clone());
            client_config.refresh_interval = server.refresh_interval;
            client_config.retry_interval = server.retry_interval;
            client_config.expire_interval = server.expire_interval;
            client_config.max_expire_interval = server.max_expire_interval;
            let expire_metrics = metrics.clone();
            let restart_metrics = metrics.clone();
            let record_limit_metrics = metrics.clone();
            let restart_label = cache_label.clone();
            let record_limit_label = cache_label.clone();
            let client = rustbgpd_rpki::RtrClient::new(client_config, cache_update_handle.clone())
                .with_record_limits(max_cache_records, Arc::clone(&record_budget))
                .with_expire_observer(move |secs| {
                    expire_metrics.set_rpki_cache_effective_expire_seconds(&cache_label, secs);
                })
                .with_restart_observer(move || {
                    restart_metrics.record_rpki_rtr_client_restart(&restart_label);
                })
                .with_record_limit_observer(move |kind| {
                    let limit = match kind {
                        rustbgpd_rpki::RecordLimitKind::PerCache => {
                            rustbgpd_telemetry::metrics::RPKI_RECORD_LIMIT_PER_CACHE
                        }
                        rustbgpd_rpki::RecordLimitKind::Total => {
                            rustbgpd_telemetry::metrics::RPKI_RECORD_LIMIT_TOTAL
                        }
                    };
                    record_limit_metrics
                        .record_rpki_rtr_record_limit_refusal(&record_limit_label, limit);
                });
            // Authenticated caches dial through the transport crate so TCP MD5
            // or TCP-AO is installed before the SYN leaves; the material was
            // preflighted against the kernel before the ownership boundary.
            let md5_password = server
                .md5_password
                .clone()
                .map(rustbgpd_transport::TransportAuthSecret::from);
            let tcp_ao = server
                .tcp_ao
                .as_ref()
                .map(crate::config::transport_tcp_ao_keyring);
            let authenticated = md5_password.is_some() || tcp_ao.is_some();
            let injected_dials = (test_rpki_task_exit == Some(TestRpkiTaskExit::RtrClient)
                && cache_ordinal == 0)
                .then(|| std::sync::atomic::AtomicUsize::new(0));
            let client = if addr.port() == 0 {
                let endpoints = Arc::clone(&endpoints);
                let slot = Arc::new(tokio::sync::Semaphore::new(1));
                client.with_dialer(move |key| {
                    let endpoints = Arc::clone(&endpoints);
                    let slot = Arc::clone(&slot);
                    async move { rpki_dial::connect(&endpoints[&key], slot).await }
                })
            } else if authenticated || injected_dials.is_some() {
                let auth_label = addr.to_string();
                if authenticated {
                    info!(
                        server = %addr,
                        md5 = md5_password.is_some(),
                        tcp_ao = tcp_ao.is_some(),
                        "RTR transport authentication configured"
                    );
                }
                client.with_dialer(move |remote| {
                    if let Some(dials) = &injected_dials {
                        let dial = dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        assert!(dial != 1, "injected RTR client task panic");
                    }
                    let md5_password = md5_password.clone();
                    let tcp_ao = tcp_ao.clone();
                    let label = auth_label.clone();
                    async move {
                        rustbgpd_transport::connect_authenticated(
                            remote,
                            md5_password.as_ref(),
                            tcp_ao.as_ref(),
                            &label,
                            RTR_HANDSHAKE_TIMEOUT,
                        )
                        .await
                    }
                })
            } else {
                client
            };
            let label = &endpoints[&addr].address;
            info!(cache = %label, server = %label, "spawning RTR client for RPKI cache");
            let handle = rpki_tasks.spawn(client.run());
            register_rpki_task_kind(
                &mut rpki_task_registry,
                handle.id(),
                RpkiTaskKind::RtrClient,
            );
        }
        let (first_exit_tx, first_exit_rx) = oneshot::channel();
        rpki_failure_rx = Some(first_exit_rx);
        rpki_supervisor = Some(tokio::spawn(supervise_rpki_tasks(
            rpki_tasks,
            rpki_task_registry,
            first_exit_tx,
            RPKI_FAILURE_RESOLUTION_DEADLINE,
        )));
    }

    // Spawn MRT manager (periodic TABLE_DUMP_V2 snapshots)
    let mrt_trigger_tx: Option<mpsc::Sender<oneshot::Sender<Result<std::path::PathBuf, String>>>> =
        if let Some(ref mrt_config) = config.mrt {
            let writer_config = rustbgpd_mrt::MrtWriterConfig {
                output_dir: std::path::PathBuf::from(&mrt_config.output_dir),
                dump_interval: mrt_config.dump_interval,
                compress: mrt_config.compress,
                file_prefix: mrt_config.file_prefix.clone(),
                // Validation rejects 0, so unset is the only `None`.
                max_files: mrt_config.max_files.and_then(std::num::NonZeroU32::new),
                ancestor_check: Some(verify_mrt_output_dir_ancestors),
            };
            let (trigger_tx, trigger_rx) = mpsc::channel(16);
            let mgr = rustbgpd_mrt::MrtManager::new(
                writer_config,
                rib_query_tx.clone(),
                trigger_rx,
                router_id,
                metrics.clone(),
            );
            info!(
                output_dir = %mrt_config.output_dir,
                interval = mrt_config.dump_interval,
                "spawning MRT dump manager"
            );
            tokio::spawn(mgr.run());
            Some(trigger_tx)
        } else {
            None
        };

    let runtime_config_settlement = RuntimeConfigSettlementWatchdog::new();
    runtime_config_settlement.register_metrics(metrics.registry());
    let loss_store = gr_restart_marker_store
        .as_ref()
        .expect("pinned runtime state");
    let losses_until = start_time.into_std() + loss_retention(&config);
    // Together, so that a hanging disk costs its time limit once.
    let vrf_stores = config.plain_vrfs().map(|vrf| loss_store.for_vrf(&vrf.name));
    let mut vrf_losses = futures::future::join_all(
        std::iter::once(loss_store.clone())
            .chain(vrf_stores)
            .map(|store| async move { load_forwarding_loss(&store, losses_until).await }),
    )
    .await;
    let losses = vrf_losses.remove(0);
    let local_forwarding_state = Arc::new(
        forwarding_state::ForwardingState::new(&config)
            .with_restart_loss(losses)
            .with_settlement(runtime_config_settlement.clone()),
    );

    // FIB and the transaction planner share the accepted external inputs
    // (ADR-0130). The sender is handed to the config bridge below; without a
    // config file there is no accepted authority and every candidate stays
    // unverified (presence-fenced).
    let mut accepted_watch = config
        .file_path
        .is_some()
        .then(|| watch::channel(Arc::clone(&accepted)));

    #[cfg(target_os = "linux")]
    vrf_runtime::withdraw_removed(
        &config,
        runtime_state_directory.as_ref(),
        (&rib_tx, &rib_query_tx),
        |vrf| {
            let until = start_time.into_std() + loss_retention(&config);
            (loss_store.for_vrf(vrf)).restart_loss_within(GR_MARKER_IO_DEADLINE, until)
        },
    )
    .await;
    let (vrf_runtimes, mut vrf_ended) = vrf_runtime::VrfRuntimes::new(
        metrics.clone(),
        (config.rpki.is_some()).then(|| validation_watch_rx.clone()),
    );
    let mut vrf_writers = Vec::new();
    for (vrf, loss) in config.plain_vrfs().zip(vrf_losses) {
        let opened = open_vrf(
            &vrf_runtimes,
            &config,
            vrf,
            neighbors_in(&peer_configs, Some(&vrf.name)),
            (start_time, local_gr_restart_until),
            &loss_store.directory,
            loss,
        );
        vrf_writers.extend(opened.map(|(_, startup)| (vrf.name.clone(), startup)));
    }

    // Router Advertisement discovery can start a session as soon as the peer manager runs.
    let fib_startup = fib_runtime::prepare(
        fib_runtime::FibRuntimeConfig {
            tables: config.global_fib_tables(),
            policies: fib_policies,
            accepted: accepted_watch.as_ref().map(|(_, rx)| rx.clone()),
            owned_state_path: Some(config.runtime_state_dir().join("fib-owned.json")),
            owned_state_directory: runtime_state_directory.clone(),
            multipath_relax: config.global.multipath_relax,
            link_bandwidth_weighted: config.global.link_bandwidth_weighted,
        },
        Some(local_forwarding_state.clone()),
        fib_restart,
    );

    #[cfg(target_os = "linux")]
    let srv6_recover = !srv6_plan.vrfs.is_empty()
        || srv6_edge::check_startup_receipts(
            &local_forwarding_state,
            runtime_state_directory
                .as_deref()
                .expect("pinned runtime state"),
        );

    // Spawn PeerManager (keep JoinHandle for coordinated shutdown)
    // ADR-0067 step 4 — BFD/BGP coupling channels. Created here so PeerManager
    // (the desired-set owner) can take the sender + state-change receiver; the
    // BFD actor takes the matching receiver + sender when it spawns below.
    let (bfd_desired_tx, bfd_desired_rx) = tokio::sync::watch::channel(bfd_initial.clone());
    let (bfd_state_change_tx, bfd_state_change_rx) = bfd_runtime::state_change_channel();
    let (bfd_reload_tx, bfd_reload_rx) = tokio::sync::mpsc::channel(1);

    // The interface-only neighbors the peer manager runs, published as its
    // ports follow reloads; the host IPv6 monitor inspects their interfaces.
    let (running_interface_only_tx, running_interface_only_rx) =
        watch::channel(Arc::new(config.neighbors.interface_only().to_vec()));
    let _host_ipv6_monitor = accepted_watch
        .as_ref()
        .map(|(_, rx)| host_ipv6_runtime::spawn(rx.clone(), running_interface_only_rx.clone()));

    let bmp_collector_status = rustbgpd_bmp::BmpCollectorStatusHandle::new(metrics.clone());
    let peer_mgr = PeerManager::new_with_config(
        peer_mgr_rx,
        peer_mgr_internal_rx,
        config.global.asn,
        router_id,
        cluster_id,
        local_gr_restart_until,
        metrics.clone(),
        rib_tx.clone(),
        None,
        Some(validation_watch_rx.clone()),
        config.clone(),
    )
    .with_live_bmp(rib_query_tx.clone())
    .with_bmp_collector_status(bmp_collector_status.clone())
    .with_local_forwarding_state(local_forwarding_state.clone())
    .with_fleet_ingest(fleet_ingest)
    .with_readiness_queries(peer_mgr_readiness_rx)
    .with_operator_queries(peer_mgr_operator_rx)
    .with_rib_peers(peer_configs.iter().map(|neighbor| {
        let transport = &neighbor.transport_config;
        (
            rustbgpd_api::peer_types::PeerKey::new(
                transport.remote_addr.ip(),
                transport.peer_interface.clone(),
                transport.vrf.clone(),
            ),
            transport.rib_peer.clone(),
        )
    }))
    .with_planned_restart_peers(&peer_configs)
    .with_vrf_tables(vrf_runtimes.tables())
    .with_vrf_opener(vrf_runtimes.clone(), {
        let (vrfs, listeners) = (vrf_runtimes.clone(), vrf_listeners.clone());
        let losses = loss_store.clone();
        Box::new(move |config, vrf| {
            if let Some(known) = vrfs.resume(vrf, &config.vrf_fib_tables(vrf)) {
                return known;
            }
            let now = tokio::time::Instant::now();
            // The listener gets the keys of the VRF's neighbors with them.
            listeners.add(vrf_listener_socket_options(vrf, &[]));
            let loss = (losses.for_vrf(&vrf.name)).restart_loss_within(
                GR_MARKER_IO_DEADLINE,
                now.into_std() + loss_retention(config),
            );
            let directory = &losses.directory;
            let (table, startup) = open_vrf(&vrfs, config, vrf, &[], (now, None), directory, loss)
                .ok_or("the daemon is stopping")?;
            #[cfg(target_os = "linux")]
            {
                vrfs.write_kernel_routes(&vrf.name, startup);
                vrfs.listen_in(&vrf.name);
            }
            #[cfg(not(target_os = "linux"))]
            drop(startup);
            Ok(table)
        })
    });
    #[cfg(target_os = "linux")]
    let (srv6_tx, srv6_rx) = watch::channel(Arc::new(srv6_plan));
    #[cfg(target_os = "linux")]
    let peer_mgr = peer_mgr.with_srv6_plan(srv6_tx);
    let peer_mgr = if let Some((_, accepted_identity_rx)) = &accepted_watch {
        peer_mgr.with_accepted_identity(accepted_identity_rx.clone())
    } else {
        peer_mgr
    };
    // GetPolicyStats reads the peer manager's published import roster
    // (ADR-0136) instead of queueing on its operator lane.
    let import_roster = peer_mgr.import_roster();
    // Keep the coupling alive with no startup members so SIGHUP can enable BFD.
    let configured = bfd_initial
        .sessions
        .iter()
        .map(|params| (params.peer, params.clone()))
        .collect();
    let peer_mgr = peer_mgr
        .with_bfd_coupling(bfd_desired_tx, bfd_state_change_rx, configured)
        .with_bfd_reload(bfd_reload_tx);
    // Fast external failover: confirmed interface-down events. Without the
    // monitor, sessions keep relying on the hold timer and BFD.
    let links = link_failover::spawn(metrics.clone()).await;
    let link_monitor = links.is_some();
    let peer_mgr = match &links {
        Some(events) => peer_mgr.with_link_failover(events.clone()),
        None => peer_mgr,
    };
    // ADR-0142: interface-only neighbors learn their peer from Router
    // Advertisements and follow carrier through the link monitor; without
    // either, refuse to start rather than run them blind.
    let peer_mgr = peer_mgr
        .with_running_interface_only(running_interface_only_tx)
        .with_listener_gtsm(tcp_ao_listener_handle.clone());
    let peer_mgr = if config.neighbors.interface_only().is_empty() {
        peer_mgr
    } else {
        if !link_monitor {
            error!("interface-only neighbors need the netlink link monitor, which did not start");
            exit_after_logs(1);
        }
        match ra_discovery::RaDiscovery::spawn(
            unnumbered_discovery_config(&config),
            metrics.clone(),
        ) {
            Ok((discovery, events)) => {
                peer_mgr.with_unnumbered(peer_manager::Unnumbered::new(discovery, events))
            }
            Err(error) => {
                error!(%error, "interface-only neighbor discovery could not start");
                exit_after_logs(1);
            }
        }
    };
    let bfd_links = peer_mgr.link_state_feed(false);
    // Retained: supervised by the shutdown `select!` below and joined by the
    // coordinated teardown after it.
    let mut peer_mgr_handle = tokio::spawn(async move {
        assert!(!test_peer_manager_panic, "injected peer manager task panic");
        Box::pin(peer_mgr.run()).await;
    });

    // Serialize persisted runtime mutations and SIGHUP with boot history.
    // The persister releases its initial permit after recording on the
    // blocking pool, so gRPC can bind while storage is slow.
    let runtime_config_lock = RuntimeConfigCoordinator::new();

    // Spawn config persister (converts gRPC config events → disk writes).
    //
    // Two inputs feed the persister:
    //   * `event_tx` — gRPC layer pushes per-mutation `ConfigEvent`s;
    //     the bridge applies each onto its locally held snapshot and
    //     then forwards a full `ReplaceConfig` to the persister.
    //   * `bridge_replace_tx` — the SIGHUP path pushes the desired
    //     reloaded TOML snapshot. The bridge swaps it into its
    //     locally held snapshot and refreshes the persister base
    //     without writing it back to disk. Runtime may stay pinned for
    //     restart-required fields; disk must preserve the operator's
    //     edit-then-restart intent.
    //
    // The replace path MUST go through the bridge (not directly to
    // the persister) so the bridge's snapshot stays consistent with
    // what's on disk. Otherwise the next gRPC mutation would apply
    // to a stale pre-reload snapshot and overwrite the persisted
    // file with `stale_pre_reload + one_mutation`.
    let (config_event_tx, bridge_replace_tx, accepted_rx) = if let Some(ref path) = config.file_path
    {
        let (event_tx, event_rx) = mpsc::channel::<rustbgpd_api::peer_types::ConfigEvent>(64);
        let (mutation_tx, mutation_rx) = mpsc::channel::<ConfigMutation>(64);
        let (bridge_replace_tx, bridge_replace_rx) = mpsc::channel(1);
        let (accepted_tx, accepted_rx) = accepted_watch
            .take()
            .expect("accepted watch is created whenever a config file path exists");
        let persister = ConfigPersister::new_pinned(
            mutation_rx,
            path.clone(),
            Arc::clone(&accepted),
            runtime_state_directory.clone(),
        );
        let boot_permit = runtime_config_lock
            .try_acquire()
            .expect("new coordinator has no other owners");
        tokio::spawn(persister.run(boot_permit));
        tokio::spawn(run_config_bridge_accepted(
            event_rx,
            bridge_replace_rx,
            mutation_tx,
            accepted_tx,
        ));
        (Some(event_tx), Some(bridge_replace_tx), Some(accepted_rx))
    } else {
        (None, None, None)
    };

    // Shutdown channels:
    // - grpc_shutdown: signals all tonic listeners to stop
    // - rpc_shutdown: given to ControlService so Shutdown RPC can trigger exit
    let (grpc_shutdown_tx, grpc_shutdown_rx) = oneshot::channel::<()>();
    let (rpc_shutdown_tx, mut rpc_shutdown_rx) = watch::channel(false);

    for listener in &grpc_listeners {
        match &listener.endpoint {
            ListenerEndpoint::Tcp(addr) => {
                let tls = listener.tls_enabled();
                let bearer = listener.auth_enabled();
                let mtls = listener.mtls_enabled();
                info!(
                    %addr,
                    auth_enabled = bearer || mtls,
                    tls_enabled = tls,
                    mtls_enabled = mtls,
                    "configured gRPC TCP listener"
                );
                if let Some(warning) =
                    non_loopback_grpc_tcp_warning(addr.ip().is_loopback(), tls, bearer, mtls)
                {
                    warn!(%addr, "{warning}");
                }
            }
            ListenerEndpoint::Uds { path, mode } => {
                info!(
                    path = %path.display(),
                    mode = format_args!("{mode:o}"),
                    auth_enabled = listener.auth_enabled(),
                    "configured gRPC UDS listener"
                );
            }
        }
    }

    let (evpn_duplicate_mac_quarantine_tx, evpn_duplicate_mac_quarantine_rx) =
        tokio::sync::watch::channel(std::sync::Arc::new(std::collections::BTreeSet::<
            rustbgpd_evpn::DuplicateMacKey,
        >::new()));

    // EVPN Linux dataplane reconciler (Gate 7b). Returns None when
    // [[evpn_instances]] is empty — RR-only deployments don't open a
    // netlink socket and don't spawn the actor. The handle is moved
    // into the coordinated shutdown block at the bottom of main where
    // we await its bounded drain.
    let evpn_dataplane_shutdown = tokio_util::sync::CancellationToken::new();
    let supervisor_config = {
        let mut cfg = evpn_dataplane::SupervisorConfig::default();
        cfg.actor_config.apply_bum_enforcement = config.apply_bum_enforcement;
        cfg
    };
    let mut evpn_dataplane_handle = evpn_dataplane::spawn_with_quarantine(
        supervisor_config,
        &evpn_instances,
        &evpn_ip_vrfs,
        &evpn_managed_netdevs,
        rib_tx.clone(),
        metrics.clone(),
        evpn_dataplane_shutdown.clone(),
        evpn_duplicate_mac_quarantine_rx,
    )
    .await;
    let evpn_dataplane_runtime_control = evpn_dataplane_handle
        .as_ref()
        .map(evpn_dataplane::EvpnDataplaneHandle::runtime_control);

    // EVPN local-MAC originator (Gate 7b+1). Spawned alongside the
    // dataplane supervisor under the same `[[evpn_instances]]` gate.
    // Consumes the upward `LocalMacObservation` channel surfaced by
    // the dataplane (Phase D); kernel-learned MACs become BGP EVPN
    // Type 2 originations per RFC 7432 §15.1. RR-only deployments
    // skip this entirely — `evpn_dataplane::spawn_with_quarantine` returned `None`
    // and `local_mac_rx` is therefore `None`.
    let evpn_originator_shutdown = tokio_util::sync::CancellationToken::new();
    let evpn_originated_local_mac_counts = evpn_originator::OriginatedLocalMacCounts::default();
    let vni_to_esi = evpn_runtime_converger::evpn_vni_to_esi_map(&ethernet_segments);
    // ADR-0063 EVPN runtime coordinator. The public API validates full
    // candidates through this handle and commits only after daemon
    // actor convergence accepts the planned mutation. SIGHUP remains
    // restart-required for EVPN edits.
    let evpn_runtime_coordinator =
        Arc::new(Mutex::new(rustbgpd_evpn::EvpnRuntimeCoordinator::new(
            evpn_instances.clone(),
            evpn_ip_vrfs.clone(),
            ethernet_segments.clone(),
        )));
    let evpn_originator_handle = if let Some(handle) = evpn_dataplane_handle.as_mut() {
        evpn_originator::spawn_with_quarantine(
            evpn_originator::OriginatorConfig::default(),
            &evpn_instances,
            rib_tx.clone(),
            handle.local_mac_rx.take(),
            handle.local_host_reader.take(),
            metrics.clone(),
            evpn_originated_local_mac_counts.clone(),
            evpn_originator_shutdown.clone(),
            vni_to_esi.clone(),
            evpn_duplicate_mac_quarantine_tx.clone(),
        )
    } else {
        None
    };
    let evpn_originator_runtime_control = evpn_originator_handle
        .as_ref()
        .map(evpn_originator::EvpnOriginatorHandle::runtime_control);

    // EVPN Type 3 IMET origination (Gate 7b+1 phase F). One Type 3
    // per L2VNI announcing this VTEP's BGP-level VNI membership; not
    // conditioned on kernel readiness. Originated at startup, with
    // controller-owned keys retained for shutdown-time withdraw.
    // RR-only paths (empty `evpn_instances`) skip origination entirely
    // — IMET requires a VTEP IP, which an RR doesn't have.
    let evpn_imet_controller =
        Arc::new(tokio::sync::Mutex::new(evpn_imet::EvpnImetController::new()));
    if !evpn_instances.is_empty() {
        evpn_imet_controller
            .lock()
            .await
            .originate_all(evpn_instances.iter().cloned().collect::<Vec<_>>(), &rib_tx)
            .await;
    }

    // EVPN SVI-MAC origination (RFC 9135 §6.1) — gated on any
    // instance setting `advertise_svi_mac = true`. Reads the dataplane
    // handle's SVI report stream and originates a Type 2
    // for each Ready bridge's own MAC. `evpn_svi::spawn` returns
    // `None` when no instance opts in, so RR-only and SVI-MAC-off
    // deployments incur zero cost.
    let evpn_svi_shutdown = tokio_util::sync::CancellationToken::new();
    let evpn_svi_handle = if let Some(reports) = evpn_dataplane_handle
        .as_mut()
        .and_then(|handle| handle.svi_reports.take())
    {
        evpn_svi::spawn(
            &evpn_instances,
            rib_tx.clone(),
            reports,
            metrics.clone(),
            evpn_originated_local_mac_counts.clone(),
            evpn_svi_shutdown.clone(),
        )
    } else {
        None
    };
    let evpn_svi_runtime_control = evpn_svi_handle
        .as_ref()
        .map(evpn_svi::EvpnSviHandle::runtime_control);

    // ADR-0085: resolved [[ethernet_segments]] interface bindings.
    // Initial value from the startup config; the reload apply
    // republishes on every committed config advance. The link-drain
    // coordinator (spawned further below) sees committed bindings only.
    // The segment actor (bound-ness is the "locally attached" half of the
    // decision 5 bias-eligibility condition) has its own channel, which
    // also carries the bindings of segments that an apply is adding.
    let initial_es_link_bindings = config
        .resolve_es_link_bindings(&evpn_auto_lacp_esis)
        .unwrap_or_else(|error| {
            // Unreachable: the config passed full validation at load.
            warn!(%error, "failed to resolve Ethernet Segment interface bindings at startup");
            std::collections::BTreeMap::new()
        });
    let (es_link_bindings_tx, es_link_bindings_rx) =
        watch::channel::<evpn_es_link_drain::EsLinkBindings>(Arc::new(initial_es_link_bindings));
    let es_link_bindings_tx = Arc::new(es_link_bindings_tx);
    let (evpn_segment_link_bindings_tx, evpn_segment_link_bindings_rx) =
        watch::channel(es_link_bindings_rx.borrow().clone());

    // EVPN Ethernet Segment orchestrator (Gate 8 multihoming
    // foundation — observable DF election, no enforcement). Its
    // channels and runtime control exist in every daemon; the task
    // starts with the first committed Ethernet Segment, here or from
    // a live apply / SIGHUP, so single-homed deployments and route
    // reflectors run no segment task.
    let evpn_segment_shutdown = tokio_util::sync::CancellationToken::new();
    // ADR-0085 decision 5: the segment actor publishes the same-ESI
    // bias-eligibility snapshot toward the dataplane supervisor
    // (alongside the BUM-enforcement flow) and consumes the binding
    // watch for the bound-ESI projection.
    // `ethernet_segments` was resolved upstream so the originator
    // could build its `vni_to_esi` lookup before we got here.
    let (evpn_segment_runtime_control, evpn_segment_start) = evpn_segment::prepare_with_local_bias(
        &evpn_instances,
        ethernet_segments,
        rib_tx.clone(),
        evpn_dataplane_handle
            .as_ref()
            .map(evpn_dataplane::EvpnDataplaneHandle::bum_enforcement_sender),
        evpn_dataplane_handle
            .as_ref()
            .map(evpn_dataplane::EvpnDataplaneHandle::same_esi_bias_sender),
        Some(evpn_segment_link_bindings_rx),
        metrics.clone(),
        evpn_segment_shutdown.clone(),
    );
    let evpn_segment_runtime_control =
        evpn_segment_runtime_control.with_deferred_start(evpn_segment_start);
    // Shutdown has not closed the slot this early, so the start is admitted.
    let _ = evpn_segment_runtime_control.start_if_configured();
    let evpn_segment_df_status_rx = evpn_segment_runtime_control.df_status();

    // Latest snapshot of `DataplaneReport.ip_vrf_status` rows for the
    // gRPC `ListIpVrfs` / `GetIpVrf` surface (Gate 9 slice 5). Backed
    // by a `tokio::sync::watch` so gRPC handlers can read the latest
    // value lock-free (`.borrow().clone()`) without blocking a tokio
    // worker; the subscriber task replaces the value on every
    // dataplane report. RR-only deployments
    // (`evpn_dataplane_handle.is_none()`) leave the initial empty Vec
    // in place — `probe_ip_vrfs` would short-circuit to empty even if
    // the actor ran, so the gRPC surface stays consistent without any
    // wiring.
    let (evpn_ip_vrf_status_tx, evpn_ip_vrf_status_rx) =
        tokio::sync::watch::channel(Vec::<rustbgpd_evpn::IpVrfDataplaneStatus>::new());

    // Latest snapshot of `DataplaneReport.instance_status` rows and the
    // instance definitions they were produced for, for the gRPC / CLI
    // `ListEvpnInstances` L2 readiness surface. Empty means either cold
    // start before the first reconcile report or an RR-only /
    // dataplane-disabled deployment.
    let (evpn_instance_status_tx, evpn_instance_status_rx) =
        tokio::sync::watch::channel(rustbgpd_evpn::InstanceStatusSnapshot::default());
    let (evpn_unscoped_failure_tx, evpn_unscoped_failure_rx) =
        tokio::sync::watch::channel(rustbgpd_evpn::CurrentApplyFailureSummary::default());

    // Latest ADR-0091 managed-netdev status rows for
    // `EvpnService.ListManagedNetdevs`.
    let (evpn_managed_netdev_status_tx, evpn_managed_netdev_status_rx) =
        tokio::sync::watch::channel(Vec::<rustbgpd_evpn::ManagedNetdevStatus>::new());

    // Latest snapshot of `DataplaneReport.ip_vrf_routes.observations`
    // for the Gate 9 slice 6b L3 originator subscriber and for
    // Prometheus gauge updates. Stays empty on RR-only deployments and
    // when `[[evpn_ip_vrfs]]` is unset — `dump_ip_vrf_routes`
    // short-circuits in both cases.
    let (definitions_tx, definitions_rx) =
        tokio::sync::watch::channel(std::sync::Arc::<rustbgpd_evpn::IpVrfTable>::default());
    let (evpn_ip_vrf_routes_tx, evpn_ip_vrf_routes_rx) =
        tokio::sync::watch::channel(std::sync::Arc::new(std::collections::HashMap::<
            rustbgpd_evpn::IpVrfId,
            Vec<rustbgpd_evpn::LocalIpRouteObservation>,
        >::new()));

    // Latest per-VRF installed-route counts (Gate 9 slice 6c). The
    // reconcile actor's L3 install pipeline emits these on every
    // report; the daemon mirrors them onto a watch channel that the
    // gRPC `IpVrfState.installed_routes_count` field reads
    // lock-free.
    let (evpn_ip_vrf_installed_routes_tx, evpn_ip_vrf_installed_routes_rx) =
        tokio::sync::watch::channel(std::sync::Arc::new(std::collections::HashMap::<
            rustbgpd_evpn::IpVrfId,
            u32,
        >::new()));
    // Remote Type 5 drops at kernel install, from the same reports.
    let (evpn_ip_vrf_install_drops_tx, evpn_ip_vrf_install_drops_rx) =
        tokio::sync::watch::channel(evpn_dataplane::RemoteIpPrefixDropCounts::new());
    // Latest owned FDB nexthop-group state (ADR-0059). The reconciler
    // publishes the actor-owned group/refcount snapshot on every
    // report; gRPC reads this watch channel lock-free for
    // `EvpnService.ListEvpnNexthops`.
    let (evpn_fdb_nexthops_tx, evpn_fdb_nexthops_rx) =
        tokio::sync::watch::channel(rustbgpd_evpn::FdbNexthopDataplaneStatus::default());
    let evpn_bum_enforcement_rx = evpn_dataplane_handle.as_ref().map_or_else(
        || {
            let (_, rx) = tokio::sync::watch::channel(std::sync::Arc::new(
                rustbgpd_evpn::BumEnforcementTable::new(),
            ));
            rx
        },
        |handle| handle.bum_enforcement_sender().subscribe(),
    );
    let evpn_same_esi_bias_rx = evpn_dataplane_handle.as_ref().map_or_else(
        || {
            let (_, rx) = tokio::sync::watch::channel(std::sync::Arc::new(
                rustbgpd_evpn::SameEsiBiasTable::new(),
            ));
            rx
        },
        |handle| handle.same_esi_bias_sender().subscribe(),
    );
    let evpn_remote_ip_prefix_drop_counts_rx = evpn_dataplane_handle.as_ref().map_or_else(
        || {
            let (_, rx) = tokio::sync::watch::channel(std::sync::Arc::new(
                evpn_dataplane::RemoteIpPrefixDropCounts::new(),
            ));
            rx
        },
        evpn_dataplane::EvpnDataplaneHandle::remote_prefix_drop_counts_receiver,
    );
    let evpn_l2_remote_route_drop_counts_rx = evpn_dataplane_handle.as_ref().map_or_else(
        || {
            let (_, rx) = tokio::sync::watch::channel(std::sync::Arc::new(
                evpn_dataplane::L2RemoteRouteDropCounts::new(),
            ));
            rx
        },
        evpn_dataplane::EvpnDataplaneHandle::l2_remote_route_drop_counts_receiver,
    );
    if let Some(mut reports) = evpn_dataplane_handle
        .as_mut()
        .and_then(|handle| handle.status_reports.take())
    {
        let metrics_for_routes = metrics.clone();
        tokio::spawn(async move {
            let mut managed_netdev_metric_labels = BTreeSet::new();
            let mut previous_apply_failure_labels = BTreeSet::new();
            let mut evpn_ip_vrf_metric_labels = IpVrfMetricLabels::default();
            let l3_reports = evpn_l3_originator::ReportPublisher {
                status: evpn_ip_vrf_status_tx,
                observations: evpn_ip_vrf_routes_tx,
                definitions: definitions_tx,
            };
            loop {
                match reports.recv().await {
                    Ok(report) => {
                        update_current_apply_failure_metrics(
                            &metrics_for_routes,
                            &mut previous_apply_failure_labels,
                            &report,
                        );
                        update_evpn_ip_vrf_route_metrics(
                            &metrics_for_routes,
                            &mut evpn_ip_vrf_metric_labels,
                            &report,
                        );
                        // `send_replace` is the no-await write —
                        // updates the value in place and wakes any
                        // pending watchers. Safe to call from inside
                        // a tokio task without blocking the worker.
                        evpn_instance_status_tx.send_replace(
                            rustbgpd_evpn::InstanceStatusSnapshot {
                                statuses: report.instance_status,
                                definitions: report.instance_definitions,
                            },
                        );
                        evpn_unscoped_failure_tx.send_replace(report.unscoped_apply_failures);
                        evpn_fdb_nexthops_tx.send_replace(report.fdb_nexthops);
                        l3_reports.publish(
                            &report.ip_vrf_definitions,
                            report.ip_vrf_status,
                            report.ip_vrf_routes.map(|dump| dump.observations),
                        );
                        update_managed_netdev_metrics(
                            &metrics_for_routes,
                            &mut managed_netdev_metric_labels,
                            &report.managed_netdevs,
                        );
                        evpn_managed_netdev_status_tx.send_replace(report.managed_netdevs);
                        evpn_ip_vrf_installed_routes_tx
                            .send_replace(std::sync::Arc::new(report.ip_vrf_installed_routes));
                        evpn_ip_vrf_install_drops_tx
                            .send_replace(report.ip_vrf_install_drop_counts);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // The reconcile actor emits at most one report
                        // per pass (5 s default); if this subscriber
                        // fell behind that bound, the broadcast buffer
                        // already replaced the missed entries with
                        // newer ones. Keep going — the next received
                        // report supersedes whatever we missed.
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    }

    // EVPN Type 5 originator (Gate 9 slice 6b). Subscribes to the
    // route-observation watch channel populated above and the slice-5
    // IP-VRF status watch. Returns `None` when no `[[evpn_ip_vrfs]]`
    // are configured, so L2-only and RR-only deployments incur zero
    // cost. The shared `OriginatedIpVrfRouteCounts` is read-only on
    // the gRPC side (below) so handlers can surface
    // `originated_routes_count` without coordinating with the actor.
    let evpn_l3_originator_shutdown = tokio_util::sync::CancellationToken::new();
    let evpn_originated_ip_vrf_route_counts =
        evpn_l3_originator::OriginatedIpVrfRouteCounts::default();
    let evpn_l3_originator_handle = evpn_l3_originator::spawn_with_reports(
        evpn_l3_originator::SpawnConfig {
            ip_vrfs: evpn_ip_vrfs.clone(),
            rib_tx: rib_tx.clone(),
            route_observations_rx: evpn_ip_vrf_routes_rx.clone(),
            ip_vrf_status_rx: evpn_ip_vrf_status_rx.clone(),
            metrics: metrics.clone(),
            originated_counts: evpn_originated_ip_vrf_route_counts.clone(),
            shutdown: evpn_l3_originator_shutdown.clone(),
        },
        definitions_rx,
    );
    let evpn_l3_originator_runtime_control = evpn_l3_originator_handle
        .as_ref()
        .map(evpn_l3_originator::EvpnL3OriginatorHandle::runtime_control);
    let evpn_runtime_apply_lock = Arc::new(tokio::sync::Mutex::new(()));
    // ADR-0084 runtime ES drain: shared in-memory drained set, reason-
    // keyed since ADR-0085 (operator | link). The converger consults it
    // on every originator-model publish and GCs it on segment-set
    // replace; the gRPC SetEthernetSegmentDrain hook below and the
    // ADR-0085 link coordinator both mutate it under the same apply
    // lock. Built with the metrics handle so every committed mutation
    // syncs the evpn_es_drained{esi, reason} gauge. The GC reads the
    // auto-lacp table so a bond that is not ready keeps its operator drain.
    let evpn_es_drain_state = evpn_es_drain::EvpnEsDrainState::with_metrics(metrics.clone())
        .with_auto_lacp_esis(evpn_auto_lacp_esis.clone());
    let evpn_runtime_converger = Arc::new(evpn_runtime_converger::EvpnRuntimeActorConverger::new(
        rib_tx.clone(),
        evpn_imet_controller.clone(),
        evpn_dataplane_runtime_control,
        evpn_originator_runtime_control.clone(),
        evpn_svi_runtime_control,
        evpn_l3_originator_runtime_control,
        Some(evpn_segment_runtime_control.clone()),
        evpn_es_drain_state.clone(),
    ));
    // Runtime readiness probe for `auto-lacp` segments, started the
    // first time the committed config names one (here or live).
    // Stopped with the link-drain coordinator, before EVPN teardown.
    let evpn_auto_esi_shutdown = tokio_util::sync::CancellationToken::new();
    // ADR-0140 core-isolation hold: its config is republished with the
    // ADR-0085 bindings on every committed config advance.
    let (core_isolation_tx, core_isolation_rx) = watch::channel(Arc::new(
        config.core_isolation_snapshot(&evpn_auto_lacp_esis),
    ));
    let evpn_runtime_reload_apply = evpn_runtime_converger::EvpnRuntimeReloadApply::new(
        evpn_runtime_coordinator.clone(),
        evpn_runtime_apply_lock.clone(),
        evpn_runtime_converger.clone(),
        config.clone(),
    )
    .with_accepted_source(accepted_rx.clone())
    .with_metrics(metrics.clone())
    .with_es_link_bindings_publisher(es_link_bindings_tx.clone())
    .with_segment_link_bindings_publisher(evpn_segment_link_bindings_tx)
    .with_core_isolation_publisher(Arc::new(core_isolation_tx))
    .with_forwarding_state(local_forwarding_state.clone())
    .with_auto_lacp_esis(evpn_auto_lacp_esis)
    .with_auto_esi_probe(evpn_auto_esi::AutoEsiProbeStarter::new(
        evpn_auto_esi_probe,
        evpn_auto_esi_shutdown.clone(),
    ));
    evpn_runtime_reload_apply.start_auto_esi_probe_if_needed(&config);
    let core_isolation_handle = evpn_core_isolation::spawn(
        core_isolation_rx,
        evpn_core_isolation::CoreIsolationDeps {
            rib_tx: rib_tx.clone(),
            metrics: metrics.clone(),
            directory: runtime_state_directory
                .as_ref()
                .and_then(|directory| directory.file.try_clone().ok()),
            start: start_time,
        },
    );

    // RFC 7999 BLACKHOLE kernel-discard reconciler (ADR-0060 FIB
    // slice). Completely opt-in: `install_blackhole_discard = true`
    // is effective only alongside `honor_blackhole = true`, and the
    // actor itself still enforces host-prefix-only by default.
    let (blackhole_status_tx, blackhole_status_rx) =
        tokio::sync::watch::channel(Vec::<blackhole::BlackholeStatus>::new());
    let blackhole_shutdown = tokio_util::sync::CancellationToken::new();
    let blackhole_handle = blackhole::spawn(
        blackhole::BlackholeConfig {
            enabled: config.global.honor_blackhole && config.global.install_blackhole_discard,
            allow_broad_prefixes: config.global.allow_blackhole_broad_prefixes,
            max_active: config.global.blackhole_discard_max_active,
            install_rate_per_minute: config.global.blackhole_discard_install_rate_per_minute,
            install_burst: config.global.blackhole_discard_install_burst,
        },
        rib_tx.clone(),
        rib_query_tx.clone(),
        metrics.clone(),
        blackhole_status_tx,
        blackhole_shutdown.clone(),
        runtime_state_directory.clone(),
    );

    // ADR-0061 general unicast FIB reconciler. Opt-in: an empty
    // `[[fib_tables]]` list returns `None` on normal startups (leaving
    // route-server / route-reflector deployments control-plane-only) and only
    // starts a short-lived recovery-only worker if `fib-owned.json` still
    // carries an unfinished runtime table transition to drain.
    let (fib_status_tx, fib_status_rx) =
        tokio::sync::watch::channel(Arc::new(rustbgpd_api::fib_status::FibStatusRows::default()));
    // LAN-1014: tokio broadcast allocates its full slot array at
    // construction. With no `[[fib_tables]]`, live SIGHUP reload and FIB-table
    // CRUD still answer restart-required (any startup recovery worker only
    // drains pending transition rows and exits), so shrink the rings to 1-slot
    // placeholders; the senders stay alive either way so WatchEvents dataplane
    // subscribers keep an open (silent) stream.
    let fib_ring_capacity = if config.global_fib_tables().is_empty() {
        1
    } else {
        4096
    };
    let (fib_event_tx, fib_event_rx) =
        tokio::sync::broadcast::channel::<fib_runtime::FibRuntimeEvent>(fib_ring_capacity);
    let fib_bgp_event_tx = rustbgpd_api::server::BridgeEvents::new(fib_ring_capacity);
    let _fib_event_bridge_handle =
        spawn_fib_dataplane_event_bridge(fib_event_rx, fib_bgp_event_tx.clone(), metrics.clone());
    let fib_runtime_shutdown = tokio_util::sync::CancellationToken::new();
    let fib_runtime_handle = fib_runtime::spawn(
        fib_startup,
        rib_tx.clone(),
        rib_query_tx.clone(),
        metrics.clone(),
        fib_status_tx,
        fib_event_tx,
        fib_runtime_shutdown.clone(),
    );
    #[cfg(target_os = "linux")]
    for (vrf, startup) in vrf_writers {
        vrf_runtimes.write_kernel_routes(&vrf, startup);
    }
    // Command sender for runtime `[[fib_tables]]` hot-swap (SIGHUP reload now;
    // gRPC CRUD later). `Some` iff the FIB reconciler actually spawned for a
    // non-empty startup table set (a recovery-only worker for a crashed N->0
    // transition preserves the existing "empty startup config requires restart"
    // rule).
    let fib_cmd_tx = (!config.global_fib_tables().is_empty())
        .then(|| {
            fib_runtime_handle
                .as_ref()
                .map(fib_runtime::FibRuntimeHandle::command_sender)
        })
        .flatten();

    // Spawn the BFD actor (single-hop and multihop async, ADR-0067). Runs the sessions in the
    // PeerManager-owned desired set, publishes their state, and emits state
    // changes that PeerManager couples to BGP (non-strict RFC 5882 teardown).
    // It waits without sockets until a member is configured.
    let (bfd_status_tx, bfd_status_rx) =
        tokio::sync::watch::channel(Vec::<bfd_runtime::BfdStatus>::new());
    // Actor state-change events (ADR-0067 step 3b): the actor broadcasts
    // BfdRuntimeEvent; a bridge converts each to a proto BgpEvent that
    // EventService surfaces over WatchEvents. The proto `bfd_bgp_event_tx`
    // (held in ServeConfig) is the long-lived sink, so the WatchEvents BFD
    // stream stays open even when no sessions are configured.
    //
    // A reload can add the first profile and session together.
    let bfd_ring_capacity = 1024;
    let (bfd_event_tx, bfd_event_rx) =
        tokio::sync::broadcast::channel::<bfd_runtime::BfdRuntimeEvent>(bfd_ring_capacity);
    let bfd_bgp_event_tx = rustbgpd_api::server::BridgeEvents::new(bfd_ring_capacity);
    let _bfd_event_bridge =
        spawn_bfd_event_bridge(bfd_event_rx, bfd_bgp_event_tx.clone(), metrics.clone());
    // The desired-set receiver + state-change sender are the actor's ends of the
    // coupling channels created above (PeerManager owns the other ends).
    let bfd_runtime_shutdown = tokio_util::sync::CancellationToken::new();
    let bfd_runtime_handle = bfd_runtime::spawn_prepared_with_reload(
        bfd_prepared,
        bfd_desired_rx,
        metrics.clone(),
        bfd_status_tx,
        bfd_event_tx,
        bfd_state_change_tx,
        bfd_runtime_shutdown.clone(),
        bfd_reload_rx,
        bfd_links,
    );

    // Spawn gRPC API server (keep JoinHandle for supervision)
    let grpc_rib_tx = rib_tx.clone();
    let grpc_rib_query_tx = rib_query_tx.clone();
    let grpc_peer_mgr_tx = peer_mgr_tx.clone();
    let evpn_duplicate_mac_clear = evpn_originator_handle.as_ref().map(|handle| {
        let control = handle.control();
        Arc::new(move |vni, mac| {
            let control = control.clone();
            Box::pin(async move {
                match control
                    .clear_duplicate_mac_quarantine(rustbgpd_evpn::DuplicateMacKey::new(vni, mac))
                    .await
                {
                    Ok(evpn_originator::ClearDuplicateMacQuarantineResult::Cleared) => {
                        Ok(rustbgpd_api::evpn_service::DuplicateMacClearOutcome { cleared: true })
                    }
                    Ok(evpn_originator::ClearDuplicateMacQuarantineResult::NotActive) => {
                        Ok(rustbgpd_api::evpn_service::DuplicateMacClearOutcome { cleared: false })
                    }
                    Ok(evpn_originator::ClearDuplicateMacQuarantineResult::UnknownVni) => Err(
                        rustbgpd_api::evpn_service::DuplicateMacClearError::NotFound(format!(
                            "no EVPN instance configured for VNI {vni}"
                        )),
                    ),
                    Err(evpn_originator::EvpnOriginatorControlError::Closed) => Err(
                        rustbgpd_api::evpn_service::DuplicateMacClearError::Unavailable(
                            "EVPN originator control channel is closed".to_string(),
                        ),
                    ),
                    Err(evpn_originator::EvpnOriginatorControlError::ReplyDropped) => Err(
                        rustbgpd_api::evpn_service::DuplicateMacClearError::Unavailable(
                            "EVPN originator control response channel dropped".to_string(),
                        ),
                    ),
                }
            }) as rustbgpd_api::evpn_service::DuplicateMacClearFuture
        }) as rustbgpd_api::evpn_service::DuplicateMacClearFn
    });
    // ADR-0084 SetEthernetSegmentDrain hook. The hook validates against
    // the committed coordinator model (an unconfigured ESI is NotFound)
    // and pushes the mutation to BOTH actors through the shared
    // `apply_ethernet_segment_drain` primitive, serialized by the EVPN
    // runtime apply lock. The segment control exists before its task
    // starts, so the hook is wired once for live and startup segments.
    let evpn_es_drain = {
        let apply_lock = evpn_runtime_apply_lock.clone();
        let coordinator = evpn_runtime_coordinator.clone();
        let drain_state = evpn_es_drain_state.clone();
        let segment_control = Some(evpn_segment_runtime_control.clone());
        let originator_control = evpn_originator_runtime_control.clone();
        Arc::new(
            move |esi: rustbgpd_wire::EthernetSegmentIdentifier, drained: bool| {
                let apply_lock = apply_lock.clone();
                let coordinator = coordinator.clone();
                let drain_state = drain_state.clone();
                let segment_control = segment_control.clone();
                let originator_control = originator_control.clone();
                Box::pin(async move {
                    match evpn_es_drain::apply_ethernet_segment_drain(
                        esi,
                        // The RPC owns exactly the Operator reason
                        // (ADR-0085 decision 2); the Link reason
                        // belongs to the interface-binding
                        // coordinator.
                        evpn_es_drain::EsDrainReason::Operator,
                        drained,
                        &apply_lock,
                        &coordinator,
                        &drain_state,
                        segment_control.as_ref(),
                        originator_control.as_ref(),
                    )
                    .await
                    {
                        Ok(outcome) => {
                            Ok(rustbgpd_api::evpn_service::EthernetSegmentDrainOutcome {
                                drained: outcome.drained,
                                changed: outcome.changed,
                                member_vni_count: outcome.member_vni_count,
                                reasons: outcome
                                    .reasons
                                    .iter()
                                    .map(|reason| reason.as_str().to_string())
                                    .collect(),
                            })
                        }
                        Err(evpn_es_drain::EsDrainError::UnknownEsi(message)) => Err(
                            rustbgpd_api::evpn_service::EthernetSegmentDrainError::NotFound(
                                message,
                            ),
                        ),
                        Err(evpn_es_drain::EsDrainError::Unavailable(message)) => Err(
                            rustbgpd_api::evpn_service::EthernetSegmentDrainError::Unavailable(
                                message,
                            ),
                        ),
                    }
                }) as rustbgpd_api::evpn_service::EthernetSegmentDrainFuture
            },
        ) as rustbgpd_api::evpn_service::EthernetSegmentDrainFn
    };
    // ADR-0085 link-driven drain coordinator. Always spawned: bindings
    // may be empty at startup and arrive later via SIGHUP /
    // ApplyEvpnRuntime — the coordinator parks on the empty watch,
    // lazily spawns the kernel carrier monitor when the first binding
    // appears and drops it when the last one goes. All its drain
    // mutations go through the shared ADR-0084 primitive under the same
    // EVPN runtime apply lock.
    let evpn_es_link_drain_shutdown = tokio_util::sync::CancellationToken::new();
    let _evpn_es_link_drain_task = evpn_es_link_drain::spawn(
        es_link_bindings_rx,
        evpn_es_link_drain::CarrierFeed::Kernel,
        evpn_es_link_drain::EsLinkDrainDeps {
            apply_lock: evpn_runtime_apply_lock.clone(),
            coordinator: evpn_runtime_coordinator.clone(),
            drain_state: evpn_es_drain_state.clone(),
            segment: Some(evpn_segment_runtime_control.clone()),
            originator: evpn_originator_runtime_control.clone(),
            metrics: metrics.clone(),
        },
        evpn_es_link_drain_shutdown.clone(),
    );
    // The gate and watchdog are process singletons shared by every watched
    // runtime-config owner and the readiness/admission surfaces.
    let daemon_gate = DaemonGate::new();
    if !config.fib_tables.is_empty()
        && let Some(reason) = fib_runtime::startup_error(
            fib_cmd_tx.is_some() || config.global_fib_tables().is_empty(),
            &metrics,
        )
    {
        error!(%reason, "no route in [[fib_tables]] can be installed");
        daemon_gate.set_fib_tables_error(Some(reason.clone()));
        if let Some(accepted) = accepted_rx.clone() {
            tokio::spawn(fib_runtime::watch_tables_error(
                daemon_gate.clone(),
                reason,
                accepted,
            ));
        }
    }
    daemon_gate.arm_initial_roster();
    if let Some(store) = gr_restart_marker_store.clone() {
        daemon_gate.set_restart_marker_check(spawn_restart_marker_checks(store));
    }
    let (dampening_control_stop, dampening_control_stop_rx) = watch::channel(false);
    let mut dampening_control_handle = tokio::spawn(dampening_control::run(
        dampening_capacity_rx,
        peer_mgr_tx.clone(),
        runtime_config_lock.clone(),
        runtime_config_settlement.clone(),
        daemon_gate.clone(),
        dampening_control_stop_rx,
    ));
    let config_transaction_controller =
        config_transaction_control::ConfigTransactionController::new_accepted(
            fib_table_control::FibTableControlDeps {
                local_forwarding_state: Some(local_forwarding_state.clone()),
                fib_cmd_tx: fib_cmd_tx.clone(),
                peer_mgr_tx: peer_mgr_tx.clone(),
                rib_tx: Some(rib_tx.clone()),
                config_tx: config_event_tx.clone(),
                lock: runtime_config_lock.clone(),
                config_mutation_gate: None,
                startup_tables: config.global_fib_tables(),
                confirm_journal_path: Some(confirm_journal::journal_path(
                    &config.runtime_state_dir(),
                )),
                // Rollback resolution reads the history the config persister
                // records. The daemon always loads its config from a file, so
                // the history directory is always wired here; the field stays
                // optional for the FIB-CRUD deps below and for embedders that
                // run the control surface without persistence.
                config_history_dir: Some(config_history::history_dir(&config.runtime_state_dir())),
                accepted_rx: accepted_rx.clone(),
            },
            metrics.clone(),
            accepted_rx
                .as_ref()
                .expect("daemon config transactions require accepted-config authority")
                .clone(),
        )
        .with_runtime_config_settlement(runtime_config_settlement.clone(), daemon_gate.clone())
        .with_preloaded_planner(peer_mgr_internal_tx.clone())
        .with_evpn_actors(config::EvpnActors::of(&config))
        .with_state_directory(Arc::clone(
            runtime_state_directory
                .as_ref()
                .expect("runtime state pinned"),
        ))
        .with_confirm_v3_launch(
            launch_identity.with_pending_directory(Arc::clone(
                runtime_state_directory
                    .as_ref()
                    .expect("runtime state pinned"),
            )),
        );
    // Process-wide availability gate (LAN-286): BGP-listener bind failure
    // turns readiness red; coordinated shutdown turns readiness red AND
    // stops admitting persisted config mutations and inbound BGP sessions.
    let config_mutation_gate: ConfigMutationGateFn = {
        let inner = config_transaction_controller.mutation_gate_fn();
        let gate = daemon_gate.clone();
        Arc::new(move |operation| {
            let inner = inner.clone();
            let gate = gate.clone();
            Box::pin(async move {
                if gate.is_shutting_down() {
                    return Err(ConfigTransactionApplyError::Unavailable(format!(
                        "{operation} rejected: daemon is shutting down"
                    )));
                }
                inner(operation).await
            })
        })
    };
    let last_sighup_reload: LastSighupReloadState = Arc::new(Mutex::new(None));
    let last_sighup_reload_read = Arc::clone(&last_sighup_reload);
    let waiting_edits_removed = Arc::clone(&config_transaction_controller.waiting_edits_removed);
    let accepted_for_last_reload = accepted_rx.clone();
    #[cfg(target_os = "linux")]
    let mut srv6_owner = Some(srv6_edge::spawn(
        srv6_rx,
        srv6_recover,
        &local_forwarding_state,
        &rib_tx,
        runtime_state_directory
            .as_ref()
            .expect("pinned runtime state"),
    ));
    let mut serve_config = ServeConfig {
        #[cfg(target_os = "linux")]
        vrf_status: {
            let status = srv6_owner.as_ref().map(|owner| owner.status.clone());
            let plain = vrf_runtimes.state_reader();
            Arc::new(move || {
                let mut rows = status
                    .as_ref()
                    .map_or_else(Vec::new, srv6_edge::read_status);
                rows.extend(plain());
                rows
            })
        },
        #[cfg(not(target_os = "linux"))]
        vrf_status: Arc::new(Vec::new),
        asn: config.global.asn,
        router_id: config.global.router_id.clone(),
        listen_port: u32::from(config.global.listen_port),
        bound_listeners: listener.local_addrs(),
        metrics: metrics.clone(),
        start_time,
        peer_mgr_readiness_tx: peer_mgr_readiness_tx.clone(),
        peer_mgr_operator_tx: peer_mgr_operator_tx.clone(),
        import_roster,
        export_roster,
        injection_leases: Arc::clone(&injection_leases),
        rib_readiness_tx: rib_readiness_tx.clone(),
        rib_summary_tx,
        vrf_ribs: vrf_runtimes.served(),
        validation_snapshot: {
            let rx = validation_watch_rx.clone();
            // Clone the table Arcs while the watch borrow is scoped to this
            // synchronous statement. The API never holds that borrow while
            // walking the table or building a response.
            Arc::new(move || rx.borrow().clone())
        },
        rpki_cache_queries,
        bmp_collector_snapshot: {
            let status = bmp_collector_status;
            Arc::new(move || {
                status
                    .snapshot()
                    .into_iter()
                    .map(|row| rustbgpd_api::bmp_service::BmpCollectorStatus {
                        address: row.address,
                        connected: row.connected,
                        last_error: row.last_error,
                    })
                    .collect()
            })
        },
        mrt_trigger_tx,
        evpn_originated_local_mac_count: {
            let counts = evpn_originated_local_mac_counts.clone();
            Arc::new(move |vni| {
                rustbgpd_evpn::EvpnInstanceId::new(vni).map_or(0, |id| counts.count(id))
            })
        },
        evpn_instance_status_snapshot: {
            let rx = evpn_instance_status_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_unscoped_apply_failure_snapshot: {
            let rx = evpn_unscoped_failure_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_managed_netdev_status_snapshot: {
            let rx = evpn_managed_netdev_status_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_ip_vrf_status_snapshot: {
            // `borrow()` on a watch receiver is lock-free (internal
            // seqlock); cloning the Vec releases the borrow before
            // the gRPC handler returns.
            let rx = evpn_ip_vrf_status_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_originated_ip_vrf_route_count: {
            let counts = evpn_originated_ip_vrf_route_counts.clone();
            Arc::new(move |vni| rustbgpd_evpn::IpVrfId::new(vni).map_or(0, |id| counts.count(id)))
        },
        evpn_installed_ip_vrf_route_count: {
            let rx = evpn_ip_vrf_installed_routes_rx.clone();
            Arc::new(move |vni| {
                rustbgpd_evpn::IpVrfId::new(vni).map_or(0, |id| {
                    u64::from(rx.borrow().get(&id).copied().unwrap_or(0))
                })
            })
        },
        evpn_remote_ip_prefix_drop_counts: {
            let projection = evpn_remote_ip_prefix_drop_counts_rx.clone();
            let install = evpn_ip_vrf_install_drops_rx.clone();
            Arc::new(move || remote_ip_prefix_drops(&projection.borrow(), &install.borrow()))
        },
        evpn_l2_remote_route_drop_counts: {
            let rx = evpn_l2_remote_route_drop_counts_rx.clone();
            Arc::new(move || {
                rx.borrow()
                    .iter()
                    .map(|((vni, reason), count)| {
                        rustbgpd_api::evpn_service::L2RemoteRouteDropCount {
                            vni: *vni,
                            reason: (*reason).to_string(),
                            count: *count,
                        }
                    })
                    .collect()
            })
        },
        evpn_fdb_nexthop_snapshot: {
            let rx = evpn_fdb_nexthops_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_bum_enforcement_snapshot: {
            let rx = evpn_bum_enforcement_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_same_esi_bias_snapshot: {
            let rx = evpn_same_esi_bias_rx.clone();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_es_drain_reasons: {
            let drain_state = evpn_es_drain_state.clone();
            Arc::new(move |esi| {
                drain_state
                    .reasons_for(esi)
                    .iter()
                    .map(|reason| reason.as_str().to_string())
                    .collect()
            })
        },
        evpn_es_df_status: Arc::new(move |esi| {
            let status = *evpn_segment_df_status_rx.borrow().get(&esi)?;
            Some(rustbgpd_api::evpn_service::EthernetSegmentDfStatus {
                advertised_df_preference: status.advertised.0,
                advertised_df_dont_preempt: status.advertised.1,
                recovery_remaining: status.recovery_deadline.map(|deadline| {
                    deadline.saturating_duration_since(tokio::time::Instant::now())
                }),
            })
        }),
        evpn_runtime_model: {
            let coordinator = evpn_runtime_coordinator.clone();
            Arc::new(move || match coordinator.lock() {
                Ok(guard) => guard.model().clone(),
                Err(poisoned) => poisoned.into_inner().model().clone(),
            })
        },
        evpn_runtime_apply: {
            let reload_apply = evpn_runtime_reload_apply.clone();
            Some(Arc::new(move |request, caller_tier| {
                let reload_apply = reload_apply.clone();
                Box::pin(async move { reload_apply.apply_request(&request, caller_tier).await })
                    as rustbgpd_api::evpn_service::EvpnRuntimeApplyFuture
            })
                as rustbgpd_api::evpn_service::EvpnRuntimeApplyFn)
        },
        evpn_duplicate_mac_clear,
        evpn_duplicate_mac_quarantine_snapshot: {
            let rx = evpn_duplicate_mac_quarantine_tx.subscribe();
            Arc::new(move || rx.borrow().clone())
        },
        evpn_es_drain: Some(evpn_es_drain),
        blackhole_discard_snapshot: {
            let rx = blackhole_status_rx.clone();
            Arc::new(move || rx.borrow().iter().map(blackhole_status_to_proto).collect())
        },
        // Replaced before binding listeners, after fallible preparation enters
        // the same startup result channel as listener failures.
        fib_route_snapshot: rustbgpd_api::rib_service::FibRouteSnapshotReader::default(),
        next_hop_tracking_enabled: config.global.next_hop_tracking.enabled(),
        next_hops: tracker.or_else(|| fib_runtime_handle.as_ref().map(|h| h.next_hops.clone())),
        fib_table_control: Some(fib_table_control::make_owned_fib_table_control_fn(
            fib_table_control::FibTableControlDeps {
                local_forwarding_state: Some(local_forwarding_state.clone()),
                fib_cmd_tx: fib_cmd_tx.clone(),
                peer_mgr_tx: peer_mgr_tx.clone(),
                rib_tx: Some(rib_tx.clone()),
                config_tx: config_event_tx.clone(),
                lock: runtime_config_lock.clone(),
                config_mutation_gate: Some(config_mutation_gate.clone()),
                startup_tables: config.global_fib_tables(),
                // FIB CRUD never journals; only the transaction controller
                // above owns commit-confirm durability (and the applied-config
                // history reads).
                confirm_journal_path: None,
                config_history_dir: None,
                accepted_rx: accepted_rx.clone(),
            },
            runtime_config_settlement.clone(),
            daemon_gate.clone(),
        )),
        gnmi_set: Some(config_transaction_controller.gnmi_set_fn()),
        config_transaction_apply: Some(config_transaction_controller.apply_fn()),
        config_transaction_confirm: Some(config_transaction_controller.confirm_fn()),
        config_transaction_abort: Some(config_transaction_controller.abort_fn()),
        config_transaction_status: Some(config_transaction_controller.status_fn()),
        last_sighup_reload: Some(Arc::new(move || {
            let stored = last_sighup_reload_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut record = stored.clone();
            // Under the lock: a starting reload edits the record and resets
            // the flag in one step.
            if let Some(record) = &mut record
                && waiting_edits_removed.load(Ordering::Acquire)
            {
                drop_removed_edits(record, accepted_for_last_reload.as_ref());
            }
            drop(stored);
            rustbgpd_api::proto::GetLastSighupReloadResponse {
                record,
                convergence: None,
            }
        })),
        config_history_list: Some(config_transaction_controller.history_fn()),
        config_rollback: Some(config_transaction_controller.rollback_fn()),
        config_rollback_preview: Some(config_transaction_controller.rollback_preview_fn()),
        stream_plan_runtime_state_directory: stream_plan_runtime_state_authority(
            runtime_state_directory.as_deref(),
        ),
        stream_plan: rustbgpd_api::server::StreamPlanSlot::default(),
        watch_slots: rustbgpd_api::server::WatchEventSlots::default(),
        config_mutation_gate: Some(config_mutation_gate.clone()),
        runtime_config_lock: runtime_config_lock.clone(),
        runtime_config_settlement: runtime_config_settlement.clone(),
        daemon_gate: daemon_gate.clone(),
        dataplane_route_events: Some(fib_bgp_event_tx),
        bfd_session_snapshot: {
            let rx = bfd_status_rx.clone();
            Arc::new(move || rx.borrow().iter().map(bfd_status_to_proto).collect())
        },
        bfd_events: Some(bfd_bgp_event_tx),
    };
    let (grpc_startup_tx, grpc_startup_rx) = oneshot::channel();
    let grpc_metrics = metrics.clone();
    let grpc_gate = daemon_gate.clone();
    let mut grpc_handle = tokio::spawn(async move {
        match make_fib_route_snapshot(fib_status_rx).await {
            Ok(snapshot) => serve_config.fib_route_snapshot = snapshot,
            Err(error) => {
                let _ = grpc_startup_tx.send(Err(format!(
                    "failed to prepare FIB status publication: {error}"
                )));
                return;
            }
        }
        // Restarted in place when a run ends on its own: a management-plane
        // failure must not end BGP. Every run gets clones of the same
        // inputs, the Shutdown RPC sender among them, and binds the
        // configured listeners again.
        rustbgpd_api::restart::supervise_grpc_server(
            |run| {
                rustbgpd_api::server::serve(
                    grpc_listeners.clone(),
                    grpc_rib_tx.clone(),
                    grpc_rib_query_tx.clone(),
                    grpc_peer_mgr_tx.clone(),
                    serve_config.clone(),
                    run.stop,
                    rpc_shutdown_tx.clone(),
                    config_event_tx.clone(),
                    run.started,
                )
            },
            grpc_startup_tx,
            grpc_metrics,
            grpc_gate,
            grpc_shutdown_rx,
        )
        .await;
    });

    let mut component_failed = false;
    let mut initial_peer_boot_failed = match grpc_startup_rx.await {
        Ok(Ok(())) => false,
        Ok(Err(error)) => {
            error!(error = %error, "failed to start configured gRPC services");
            component_failed = true;
            true
        }
        Err(error) => {
            error!(error = %error, "gRPC server exited before reporting listener startup");
            component_failed = true;
            true
        }
    };
    let grpc_service_boot_failed = initial_peer_boot_failed;
    let mut initial_roster_hold = None;
    if !initial_peer_boot_failed && let Ok(path) = std::env::var(TEST_INITIAL_ROSTER_HOLD_ENV) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .expect("connect initial-roster test hold");
        stream.write_all(&[1]).await.expect("report gRPC bind");
        stream
            .read_exact(&mut [0])
            .await
            .expect("await roster release");
        initial_roster_hold = Some(stream);
    }

    // Add initial peers from config via PeerManager
    // Failures after the ownership boundary enter the common bounded teardown.
    let mut peer_ordinal = 0;
    let mut startup_peers = Vec::new();
    for neighbor in peer_configs {
        if initial_peer_boot_failed {
            break;
        }
        peer_ordinal += 1;
        let transport_config = neighbor.transport_config;
        let label = neighbor.label;
        let import_policy = neighbor.import_policy;
        let export_policy = neighbor.export_policy;
        let peer_group = neighbor.peer_group;
        info!(
            peer = %transport_config.remote_addr.ip(),
            label = %label,
            remote_asn = transport_config.peer.remote_asn,
            "adding peer from config"
        );
        let mut peer_config = PeerManagerNeighborConfig {
            address: transport_config.remote_addr.ip(),
            interface: transport_config.peer_interface.clone(),
            vrf: transport_config.vrf.clone(),
            scope_id: transport_config.peer_scope_id,
            remote_asn: transport_config.peer.remote_asn,
            remote_asn_external: transport_config.peer.remote_asn_external,
            description: label.clone(),
            peer_group,
            local_address: neighbor.local_address,
            local_asn: neighbor.local_asn,
            local_asn_mode: neighbor.local_asn_mode,
            session_options: transport_config.session_options,
            admin_down: neighbor.admin_down,
            restore_admin_enabled: None,
            restore_graceful_shutdown: false,
            restore_max_prefix_countdown: None,
            restore_deleted_incidents: None,
            hold_time: Some(transport_config.peer.hold_time),
            min_hold_time: transport_config.peer.min_hold_time,
            send_hold_time: Some(transport_config.peer.send_hold_time),
            max_prefixes: transport_config.max_prefixes,
            max_prefixes_ipv4: transport_config.max_prefixes_ipv4,
            max_prefixes_ipv6: transport_config.max_prefixes_ipv6,
            max_prefixes_received_ipv4: transport_config.max_prefixes_received_ipv4,
            max_prefixes_received_ipv6: transport_config.max_prefixes_received_ipv6,
            max_prefixes_family: transport_config.max_prefixes_family,
            max_prefix_action: transport_config.max_prefix_action,
            max_prefix_warning_percent: transport_config.max_prefix_warning_percent,
            max_prefix_restart_seconds: neighbor.max_prefix_restart_seconds,
            md5_password: transport_config.md5_password.clone(),
            tcp_ao: transport_config.tcp_ao.clone(),
            tcp_mss: transport_config.tcp_mss,
            ttl_security_hops: transport_config.ttl_security_hops,
            families: transport_config.peer.families.clone(),
            required_families: transport_config.peer.required_families.clone(),
            graceful_restart: transport_config.peer.graceful_restart,
            gr_restart_time: transport_config.peer.gr_restart_time,
            gr_peer_restart_time_max: transport_config.gr_peer_restart_time_max,
            gr_stale_routes_time: transport_config.gr_stale_routes_time,
            llgr_stale_time: transport_config.llgr_stale_time,
            gr_restart_eligible: false,
            local_ipv6_nexthop: transport_config.local_ipv6_nexthop,
            route_reflector_client: transport_config.route_reflector_client,
            orr_vantage: transport_config.orr_vantage,
            route_server_client: transport_config.route_server_client,
            send_non_transitive_extended_communities: transport_config
                .send_non_transitive_extended_communities,
            per_client_best: transport_config.per_client_best,
            next_hop_ownership_strict_peer: transport_config.next_hop_ownership_strict_peer,
            slow_peer_threshold_pct: transport_config.slow_peer_threshold_pct,
            slow_peer_duration: transport_config.slow_peer_duration,
            slow_peer_isolation: transport_config.slow_peer_isolation,
            fast_external_failover: transport_config.fast_external_failover,
            interpret_rfc1997: transport_config.interpret_rfc1997,
            accept_origin_validation_state: transport_config.accept_origin_validation_state,
            retain_pre_policy: transport_config.retain_pre_policy,
            rs_control_communities: transport_config.rs_control_communities,
            remove_private_as: transport_config.remove_private_as,
            discard_path_attributes: transport_config.discard_path_attributes.clone(),
            add_path_receive: transport_config.peer.add_path_receive,
            add_path_send: transport_config.peer.add_path_send,
            add_path_send_max: transport_config.peer.add_path_send_max,
            paths_limit_receive_max: transport_config.peer.paths_limit_receive_max,
            local_role: transport_config.peer.local_role,
            strict_role: transport_config.peer.strict_role,
            prefix_orf_receive: transport_config.peer.prefix_orf_receive,
            disable_ipv4_unicast: transport_config.peer.disable_ipv4_unicast,
            link_local_next_hop: transport_config.peer.link_local_next_hop,
            import_policy,
            export_policy,
        };
        if test_initial_peer_rejection_at == Some(peer_ordinal) {
            peer_config.interface = Some("rustbgpd-test-invalid-interface".to_string());
        }
        startup_peers.push((label, peer_config));
    }
    // One peer-manager operation for the whole configured set, so the
    // import roster is published once rather than once per peer. With no
    // configured peers nothing is sent, as before.
    if !initial_peer_boot_failed && !startup_peers.is_empty() {
        let (labels, configs): (Vec<_>, Vec<_>) = startup_peers.into_iter().unzip();
        // Channel failures concern the whole set: name it by size and first
        // label rather than joining every label.
        let batch = format!(
            "{} configured peers starting with {}",
            labels.len(),
            labels[0]
        );
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let peer_error = if let Err(error) = peer_mgr_tx
            .send(PeerManagerCommand::AddConfiguredPeers {
                configs,
                reply: reply_tx,
            })
            .await
        {
            Some((
                "failed to send configured peer to peer manager during startup",
                format!("{batch}: {error}"),
            ))
        } else {
            match reply_rx.await {
                Ok(Ok(())) => None,
                Ok(Err((index, error))) => Some((
                    "failed to add configured peer during startup",
                    format!("{}: {error}", labels[index]),
                )),
                Err(error) => Some((
                    "peer manager dropped configured-peer reply during startup",
                    format!("{batch}: {error}"),
                )),
            }
        };
        if let Some((message, error)) = peer_error {
            error!(error = %error, "{message}");
            initial_peer_boot_failed = true;
            component_failed = true;
        }
    }

    if initial_peer_boot_failed {
        if grpc_service_boot_failed {
            info!("initiating shortened coordinated shutdown after gRPC service startup failure");
        } else {
            info!(
                "initiating shortened coordinated shutdown after configured-peer startup failure"
            );
        }
    }

    if !initial_peer_boot_failed {
        daemon_gate.complete_initial_roster();
        if let Some(mut stream) = initial_roster_hold {
            use tokio::io::AsyncWriteExt as _;
            stream
                .write_all(&[2])
                .await
                .expect("report roster completion");
        }
    }

    // Activate BGP ingress only after the complete configured-peer roster is
    // installed. The listener socket is already bound above so startup still
    // reserves the address and fails fast, but no connection can reach a
    // partially initialized peer manager.
    let listener_peer_mgr_tx = peer_mgr_tx.clone();
    let listener_gate = daemon_gate.clone();
    // The listeners of the VRFs have a channel of their own, so that the end of
    // the global listener still closes its channel.
    let (vrf_accept_tx, mut vrf_accept_rx) = mpsc::channel(64);
    let mut bgp_forwarder_handle = tokio::spawn(async move {
        if initial_peer_boot_failed {
            std::future::pending::<()>().await;
        }
        loop {
            let conn = tokio::select! {
                conn = accept_rx.recv() => match conn {
                    Some(conn) => conn,
                    None => break,
                },
                Some(conn) = vrf_accept_rx.recv() => conn,
            };
            // Coordinated shutdown has begun: drop (close) the socket
            // instead of admitting a session into teardown.
            if listener_gate.is_shutting_down() {
                info!(
                    peer = %conn.peer_addr.ip(),
                    "rejecting inbound BGP connection: daemon is shutting down"
                );
                continue;
            }
            if test_bgp_ingress_exit == Some(TestBgpIngressExit::ForwarderReturn) {
                return BgpForwarderOutcome::Returned;
            }
            let result = listener_peer_mgr_tx
                .send(PeerManagerCommand::AcceptInbound {
                    stream: conn.stream,
                    peer_addr: conn.peer_addr,
                    tcp_ao_info: conn.tcp_ao_info,
                    tcp_ao_generation: conn.tcp_ao_generation,
                    vrf: conn.vrf,
                })
                .await;
            if let Err(e) = result {
                warn!(error = %e, "failed to forward inbound connection to peer manager");
            } else {
                assert_ne!(
                    test_bgp_ingress_exit,
                    Some(TestBgpIngressExit::ForwarderPanic),
                    "injected BGP accept-forwarding task panic after inbound dispatch"
                );
            }
        }
        BgpForwarderOutcome::AcceptChannelClosed
    });
    #[cfg(target_os = "linux")]
    if !initial_peer_boot_failed {
        vrf_runtimes.listen(vrf_runtime::Listening {
            listeners: vrf_listeners,
            addresses: (listen_addr_v4, listen_addr_v6),
            accepted: vrf_accept_tx,
            sessions: peer_mgr_internal_tx.downgrade(),
            links,
        });
    }
    #[cfg(not(target_os = "linux"))]
    drop(vrf_accept_tx);
    let mut bgp_listener_handle = tokio::spawn(async move {
        if initial_peer_boot_failed {
            std::future::pending::<()>().await;
        }
        assert_ne!(
            test_bgp_ingress_exit,
            Some(TestBgpIngressExit::ListenerPanic),
            "injected BGP listener task panic after successful bind"
        );
        listener.run().await;
    });

    // Spawn telemetry HTTP server (if configured). `/metrics` serves
    // Prometheus text; `/livez` and `/readyz` provide minimal probe bodies.
    // Spawn after startup wiring and initial peer registration so readiness
    // cannot go green while initialization is still in progress.
    let core_probe = rustbgpd_api::health_probe::CoreReadinessProbe::new(
        peer_mgr_tx.clone(),
        rib_query_tx.clone(),
    )
    .with_peer_manager_readiness(peer_mgr_readiness_tx.clone())
    .with_rib_readiness(rib_readiness_tx.clone())
    .with_vrf_ribs(vrf_runtimes.served());
    // Restarted in place by its supervisor when it ends on its own: a
    // management-plane failure must not end BGP. With no configured listener
    // the supervision task only waits for the stop.
    let metrics_listener = metrics_listener.filter(|_| !initial_peer_boot_failed);
    let metrics_clone = metrics.clone();
    let readiness_probe = core_probe.clone().with_gate(daemon_gate.clone());
    let dataplane_probe = config.global.telemetry.dataplane_readiness.then(|| {
        let mut workers = Vec::with_capacity(3);
        if !config.global_fib_tables().is_empty() {
            workers.push(metrics_server::DataplaneWorkerProbe {
                name: "fib",
                progress: fib_runtime_handle
                    .as_ref()
                    .map(|handle| handle.progress.clone()),
                freshness: fib_runtime::READINESS_FRESHNESS,
            });
        }
        if !evpn_instances.is_empty()
            || !evpn_ip_vrfs.is_empty()
            || !evpn_managed_netdevs.is_empty()
        {
            workers.push(metrics_server::DataplaneWorkerProbe {
                name: "evpn intent",
                progress: evpn_dataplane_handle
                    .as_ref()
                    .map(|handle| handle.supervisor_progress.clone()),
                freshness: supervisor_config.poll_interval.saturating_mul(2),
            });
            workers.push(metrics_server::DataplaneWorkerProbe {
                name: "evpn kernel",
                progress: evpn_dataplane_handle
                    .as_ref()
                    .map(|handle| handle.reconciler_progress.clone()),
                freshness: supervisor_config
                    .actor_config
                    .periodic_dump
                    .saturating_mul(2),
            });
        }
        workers
    });
    // Served from its own thread and runtime so saturated daemon workers
    // cannot delay `/livez` or `/metrics`; `/readyz` still asks the actors on
    // this runtime. Stopped after the coordinated teardown below.
    if let Some(metrics_listener) = &metrics_listener
        && let Some(path) = resolve_test_metrics_listener_unusable()
        && let Ok(fault) = metrics_listener.try_clone()
    {
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let armed = async {
                let mut stream = tokio::net::UnixStream::connect(path).await?;
                stream.write_all(&[1]).await?;
                stream.read_exact(&mut [0]).await
            };
            match armed.await {
                Ok(_) => fault.shut_down_for_test(),
                Err(error) => warn!(%error, "metrics-listener test fault not armed"),
            }
        });
    }
    let (metrics_stop, metrics_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let metrics_gate = daemon_gate.clone();
    let mut metrics_handle = tokio::spawn(async move {
        match metrics_listener {
            Some(metrics_listener) => {
                metrics_server::supervise_metrics_server(
                    metrics_listener,
                    metrics_clone,
                    readiness_probe,
                    dataplane_probe,
                    metrics_gate,
                    metrics_stop_rx,
                )
                .await;
            }
            None => {
                let _ = metrics_stop_rx.await;
            }
        }
    });
    let mut metrics_supervisor_exited = false;
    let runtime_probe = runtime_probe::RuntimeProbe::spawn(&metrics);

    // systemd `READY=1` shares the readiness boundary above: every configured
    // gRPC listener is bound, the peer roster is installed, and BGP ingress is
    // active. The watchdog ping is a liveness sample of the same two actors,
    // not readiness: it never consults the availability gate, so it keeps
    // running through coordinated shutdown until the actors themselves go
    // away, and a RIB that answers "stalled" from inside a long unit of work
    // is still pinged. It samples from its own thread, not this runtime: a
    // reply sent from inside a synchronous RIB unit of work would otherwise
    // strand the sampler in that worker's LIFO slot until the unit ended.
    let sd_notify = sd_notify::SdNotify::from_env();
    if !initial_peer_boot_failed {
        sd_notify.ready();
        info!("rustbgpd ready: gRPC listeners bound, peer roster installed, BGP ingress active");
        sd_notify.spawn_watchdog(metrics.clone(), move |deadline| {
            let probe = core_probe.clone();
            async move { sd_notify::core_actors_live(&probe, deadline).await }
        });
    }

    // gNMI dial-out (LAN-471): device-initiated telemetry push. The manager
    // reuses the dial-in Subscribe machinery via its own GnmiService handle
    // (same peer-manager snapshot and session-event source as the served gNMI
    // surface) and reconciles targets again after every successful SIGHUP
    // reload in the outcome arm below. A collector being down never affects
    // the daemon: each target retries independently with capped backoff.
    let gnmi_dialout_manager = Arc::new(tokio::sync::Mutex::new(
        rustbgpd_api::gnmi_dialout::DialoutManager::new(
            rustbgpd_api::gnmi_dialout::GnmiService::new_with_operator_queries(
                config.global.asn,
                config.global.router_id.clone(),
                // Dial-out only renders Subscribe snapshots; it never serves Set.
                rustbgpd_api::authz::AuthTier::SensitiveRead,
                peer_mgr_tx.clone(),
                Some(peer_mgr_operator_tx.clone()),
            ),
            metrics.clone(),
        ),
    ));
    match config::gnmi_dialout_targets(&config) {
        Ok(targets) if !initial_peer_boot_failed => {
            gnmi_dialout_manager.lock().await.apply(&targets);
        }
        Ok(_) => {}
        // Unreachable in practice: Config::load validated the section.
        Err(reason) => error!(error = %reason, "invalid [gnmi_dialout] section; dial-out disabled"),
    }

    // Wait for shutdown signal, Shutdown RPC, SIGHUP, or an unexpected
    // supervised-component exit (RIB, RPKI, BGP ingress, peer manager).
    //
    // SIGHUP runs `reload_config` on a dedicated tokio task so the
    // signal-arm dispatch returns immediately. Without this, the SIGHUP
    // arm's inline `.await` would block the same `select!` from
    // observing SIGINT/SIGTERM for the duration of the reload (up to
    // ~7 round-trip commands × 500 ms `PEER_POLICY_UPDATE_TIMEOUT` plus
    // reconcile round-trip). Operators hitting Ctrl-C mid-reload should
    // see the daemon respond.
    //
    // Concurrency invariant: at most one reload in flight. Concurrent
    // reloads would race on `peer_mgr_tx` ordering (interleaved
    // SetPolicy / ReconcilePeers commands) and double-fire the
    // post-reload sync. A SIGHUP that arrives while a reload is still
    // running sets one pending bit (later ones fold into it); once the
    // active reload settles, whatever its outcome, exactly one follow-up
    // reload re-reads the file. The active reload may have read the file
    // before the operator's later edit, so dropping the signal could lose it.
    let mut reload_in_flight: Option<
        tokio::task::JoinHandle<Result<SighupAuthority, SighupReloadError>>,
    > = None;
    let mut sighup_follow_up_pending = false;
    // Wall-clock and CLOCK_MONOTONIC start of the active reload.
    let mut active_sighup_started: Option<(SystemTime, u64)> = None;
    let mut active_sighup_trace: Option<SighupReloadTraceHandle> = None;
    // Honor-knob steps the last acknowledged reload left known-partial; the
    // next reload, plain or coalesced follow-up, re-drives them.
    let mut honor_redrive = reload::HonorRedrive::default();
    // Set only by the peer-manager supervision arm, which consumes the
    // JoinHandle; the coordinated teardown below must not join it twice.
    let mut peer_mgr_exited = false;
    // Set only when the first-exit notification arm wins the shutdown race.
    // The supervisor remains owned here so the early teardown can collect its
    // bounded attribution report before emitting the single fatal receipt.
    let mut rpki_failure_notice: Option<RpkiFailureNotice> = None;
    let mut rpki_failure_triggered = false;
    // Set only by the gRPC supervision arm for the same reason: polling a
    // completed JoinHandle again during coordinated teardown would panic.
    let mut grpc_exited = false;
    let mut dampening_control_exited = false;
    let mut rpc_shutdown_closed = false;
    let mut stopped_by_signal = false;
    loop {
        if initial_peer_boot_failed {
            break;
        }
        // Copied out so the SIGHUP arm's future does not borrow the handle
        // the settlement arm polls.
        let sighup_follow_up_due = sighup_follow_up_pending && reload_in_flight.is_none();
        // Biased: shutdown requests are polled first, so a turn where one is
        // ready never starts a follow-up reload instead. No arm stays ready
        // across turns without breaking the loop (a closed shutdown channel
        // disables its arm), and the SIGHUP arm comes last, so none can
        // starve the arms polled after it.
        tokio::select! {
            biased;
            _ = sigint.recv() => {
                info!("received SIGINT");
                stopped_by_signal = true;
                break;
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM");
                stopped_by_signal = true;
                break;
            }
            changed = rpc_shutdown_rx.changed(), if !rpc_shutdown_closed => {
                // The gRPC supervisor owns the sender and hands each run a
                // clone; its own arm reports an exit.
                rpc_shutdown_closed = changed.is_err();
                if rpc_shutdown_closed || !*rpc_shutdown_rx.borrow() {
                    continue;
                }
                info!("shutdown initiated via gRPC");
                break;
            }
            // The supervisor restarts the server in place. It returns on the
            // stop sent at teardown, or once the gate reports shutdown; any
            // other end is a defect in the supervisor itself. That is still
            // a management-plane failure: BGP keeps running, with the API
            // down and readiness red.
            result = &mut grpc_handle, if !grpc_exited => {
                grpc_exited = true;
                if result.is_err() || !daemon_gate.is_shutting_down() {
                    daemon_gate.set_grpc_server_down(true);
                    error!(
                        ?result,
                        "gRPC supervisor exited unexpectedly; the gRPC API stays down until the daemon restarts"
                    );
                }
            }
            result = async {
                #[cfg(target_os = "linux")]
                if let Some(owner) = srv6_owner.as_mut() {return (&mut owner.task).await;}
                std::future::pending::<Result<Result<(),String>,tokio::task::JoinError>>().await
            } => {
                #[cfg(target_os = "linux")]
                drop(srv6_owner.take());
                // Like the FIB and EVPN owners, it does not end BGP. Its
                // status stays not ready, and its receipts let the next
                // start take over or remove what is in the kernel.
                error!(
                    ?result,
                    "SRv6 VPN owner exited unexpectedly; SRv6 VRFs stay unmanaged until the daemon restarts"
                );
            }
            result = &mut dampening_control_handle => {
                dampening_control_exited = true;
                let result = match result {
                    Ok(Ok(dampening_control::Outcome::RibChannelClosed)) => {
                        // The RIB owns the sole capacity-notice sender. Join
                        // its owner to retain the original failure attribution.
                        let result = (&mut rib_handle).await;
                        error!(?result, "RIB manager exited unexpectedly");
                        info!("initiating shutdown due to RIB manager failure");
                        component_failed = true;
                        break;
                    }
                    result => result,
                };
                error!(?result, "dampening capacity adapter exited unexpectedly");
                component_failed = true;
                break;
            }
            Some(reason) = vrf_ended.recv() => {
                error!(reason, "initiating shutdown: a VRF lost its routes");
                component_failed = true;
                break;
            }
            result = &mut rib_handle => {
                error!(?result, "RIB manager exited unexpectedly");
                info!("initiating shutdown due to RIB manager failure");
                component_failed = true;
                break;
            }
            result = &mut lease_expiry_handle => {
                lease_expiry_exited = true;
                if matches!(
                    result,
                    Ok(rustbgpd_rib::injection_lease::ExpiryExit::RibChannelClosed)
                ) {
                    // The RIB dropped its receiver while a batch was pending.
                    // Join it to report the original failure.
                    let result = (&mut rib_handle).await;
                    error!(?result, "RIB manager exited unexpectedly");
                    info!("initiating shutdown due to RIB manager failure");
                    component_failed = true;
                    break;
                }
                error!(?result, "injection lease expiry task exited unexpectedly");
                info!("initiating shutdown due to injection lease expiry failure");
                component_failed = true;
                break;
            }
            // The supervisor restarts the server in place. It returns on the
            // stop sent at teardown, or once the gate reports shutdown; any
            // other end is a defect in the supervisor itself. That is still
            // a management-plane failure: BGP keeps running with the
            // listener down.
            result = &mut metrics_handle, if !metrics_supervisor_exited => {
                metrics_supervisor_exited = true;
                if result.is_err() || !daemon_gate.is_shutting_down() {
                    error!(
                        ?result,
                        "metrics/readiness supervisor exited unexpectedly; /metrics, /readyz and /livez stay down until the daemon restarts"
                    );
                }
            }
            result = &mut bgp_listener_handle => {
                error!(?result, "BGP listener task exited unexpectedly");
                info!("initiating shutdown due to BGP listener task failure");
                component_failed = true;
                break;
            }
            result = &mut bgp_forwarder_handle => {
                let result = match result {
                    Ok(BgpForwarderOutcome::AcceptChannelClosed) => {
                        // The listener owns the sole accept sender. Its exit
                        // closed the channel, so its JoinHandle is ready and
                        // owns the exact failure attribution.
                        let result = (&mut bgp_listener_handle).await;
                        error!(?result, "BGP listener task exited unexpectedly");
                        info!("initiating shutdown due to BGP listener task failure");
                        component_failed = true;
                        break;
                    }
                    result => result,
                };
                error!(?result, "BGP accept-forwarding task exited unexpectedly");
                info!("initiating shutdown due to BGP accept-forwarding task failure");
                component_failed = true;
                break;
            }
            // Intentional shutdown never reaches this arm: the signal and
            // Shutdown RPC arms break first, and the peer manager only
            // returns once the teardown below sends `PeerManagerCommand::Shutdown`.
            result = &mut peer_mgr_handle => {
                error!(?result, "peer manager task exited unexpectedly");
                info!("initiating shutdown due to peer manager task failure");
                peer_mgr_exited = true;
                component_failed = true;
                break;
            }
            notice = async {
                match rpki_failure_rx.as_mut() {
                    Some(receiver) => Some(receiver.await),
                    None => std::future::pending().await,
                }
            } => {
                info!("initiating shutdown due to RPKI subsystem task failure");
                rpki_failure_notice = notice.and_then(Result::ok);
                rpki_failure_triggered = true;
                component_failed = true;
                break;
            }
            // Only polled when a reload is in flight. Standard tokio
            // idiom: `std::future::pending().await` parks the arm
            // forever in the no-handle case so `select!` ignores it.
            // The `take()` drops the borrow before we touch
            // `reload_in_flight` again in the body, sidestepping the
            // borrow-across-await complaint.
            outcome = async {
                match reload_in_flight.as_mut() {
                    Some(handle) => handle.await,
                    None => std::future::pending().await,
                }
            } => {
                reload_in_flight = None;
                metrics.record_sighup_reload_outcome(sighup_reload_metric_outcome(&outcome));
                let settled_trace = active_sighup_trace.take().map(|trace| {
                    let mut trace = trace.lock().expect("SIGHUP trace poisoned").clone();
                    if matches!(&outcome, Ok(Ok(_))) {
                        trace.settle_bmp_switch(metrics.bmp_switch_pending());
                    }
                    trace
                });
                if let (Some((started, started_monotonic)), Some(trace)) =
                    (active_sighup_started.take(), &settled_trace)
                {
                    publish_last_sighup(
                        &last_sighup_reload,
                        rustbgpd_api::proto::SighupReloadRecord {
                            started_monotonic_micros: started_monotonic,
                            ..last_sighup_record(started, &outcome, trace)
                        },
                    );
                }
                match outcome {
                    Ok(Ok(authority)) => {
                        if let Some(trace) = &settled_trace {
                            honor_redrive = honor_redrive.after(&authority.completion, trace);
                        }
                        match &authority.completion {
                            reload::SighupCompletion::Complete => {}
                            reload::SighupCompletion::KnownPartial { failures } => warn!(
                                failures = failures.len(),
                                "SIGHUP settled with an authoritative partial runtime receipt"
                            ),
                        }
                        config = authority.runtime;
                    }
                    Ok(Err(error)) => error!(error = %error, "SIGHUP reload rejected without runtime effect"),
                    Err(e) => error!(error = %e, "reload task panicked"),
                }
                sighup_test_hold("RUSTBGPD_TEST_SIGHUP_SETTLED_HOLD").await;
            }
            // A pending follow-up starts on the first turn after the active
            // reload settles, without waiting for another signal. Shutdown
            // breaks out of this loop before admission closes, and its arms
            // win a turn they share with this one, so it never starts one
            // during shutdown.
            () = async {
                if !sighup_follow_up_due {
                    sighup.recv().await;
                }
            } => {
                if reload_in_flight.is_some() {
                    record_sighup_coalesced(&metrics);
                    if std::mem::replace(&mut sighup_follow_up_pending, true) {
                        info!("SIGHUP received during a reload; a follow-up reload is already pending");
                    } else {
                        info!("SIGHUP received during a reload; one follow-up reload will re-read the config after it settles");
                    }
                    continue;
                }
                if std::mem::take(&mut sighup_follow_up_pending) {
                    info!("starting the follow-up reload for SIGHUP received during the previous reload");
                } else {
                    info!("SIGHUP received, reloading configuration");
                }
                // A signal already queued is served by this reload, which reads
                // the file after it; left queued, it would count as coalesced
                // and start a redundant follow-up.
                let mut queued = std::task::Context::from_waker(std::task::Waker::noop());
                while let std::task::Poll::Ready(Some(())) = sighup.poll_recv(&mut queued) {}
                active_sighup_started = Some((SystemTime::now(), sighup_monotonic_micros()));
                let trace: SighupReloadTraceHandle = Arc::new(Mutex::new(SighupReloadTrace::default()));
                active_sighup_trace = Some(Arc::clone(&trace));
                let path = config.file_path.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                let live_tcp = live_grpc_tcp.clone();
                let live_uds = live_grpc_uds.clone();
                let pm_tx = peer_mgr_tx.clone();
                let fib_cmd = fib_cmd_tx.clone();
                let evpn_runtime_reload_apply = evpn_runtime_reload_apply.clone();
                // Hold the runtime-config coordinator lock across BOTH the
                // reload and the outcome application (peer-manager +
                // config-bridge snapshot refresh), so concurrent persisted
                // runtime CRUD can't slip into the gap and have its
                // applied/persisted state clobbered by a stale reload snapshot.
                let runtime_config_lock = runtime_config_lock.clone();
                let config_transaction_controller = config_transaction_controller.clone();
                let pm_internal = peer_mgr_internal_tx.clone();
                let bridge_replace = bridge_replace_tx.clone();
                let grpc_credentials = grpc_credentials.clone();
                let reload_metrics = metrics.clone();
                let tcp_ao_listener = tcp_ao_listener_handle.clone();
                let limits_rib_tx = rib_tx.clone();
                let accepted_rx = accepted_rx.clone();
                let live_bindings = config.policy.dataset_bindings.clone();
                let runtime_config_settlement = runtime_config_settlement.clone();
                let daemon_gate = daemon_gate.clone();
                let dialout_manager = Arc::clone(&gnmi_dialout_manager);
                let last_sighup_reload = Arc::clone(&last_sighup_reload);
                reload_in_flight = Some(tokio::spawn(async move {
                    runtime_config_settlement.execute_owned(
                        RuntimeConfigOperationKind::Sighup,
                        runtime_config_lock,
                        daemon_gate,
                        OwnedRuntimeConfigRequestContext::detached().response_attached(),
                        move |operation| async move {
                    if let Err(error) = config_transaction_controller.reject_if_pending("SIGHUP reload").await {
                        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                            SighupReloadError::preflight("transaction.preflight", error.to_string()),
                        ));
                    }
                    // The record of this reload lists what waits in the file.
                    // Until then the stored one stands, without the edits that
                    // are gone. No transaction is pending that could put them
                    // back.
                    {
                        let mut stored = last_sighup_reload
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if config_transaction_controller
                            .waiting_edits_removed
                            .swap(false, Ordering::AcqRel)
                            && let Some(record) = stored.as_mut()
                        {
                            drop_removed_edits(record, accepted_rx.as_ref());
                        }
                    }
                    let Some(accepted_rx) = accepted_rx else {
                        return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                            SighupReloadError::preflight("authority.preflight", "accepted-config authority unavailable"),
                        ));
                    };
                    let prior_accepted = accepted_rx.borrow().clone();
                    let snapshot = match runtime_config_snapshot_accepted(&pm_tx, &prior_accepted, &live_bindings).await {
                        rustbgpd_transport::listener::ReloadDispatch::NotAccepted(error) => {
                            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                                SighupReloadError::step("runtime_snapshot.preflight", ReloadStepError::NotAccepted(error)),
                            ));
                        }
                        rustbgpd_transport::listener::ReloadDispatch::Replied(Ok(snapshot)) => snapshot,
                        rustbgpd_transport::listener::ReloadDispatch::Replied(Err(error)) => {
                            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                                SighupReloadError::step("runtime_snapshot.preflight", ReloadStepError::Rejected(error)),
                            ));
                        }
                        rustbgpd_transport::listener::ReloadDispatch::AcknowledgementLost => {
                            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                                SighupReloadError::step("runtime_snapshot.preflight", ReloadStepError::AcknowledgementLost),
                            ));
                        }
                    };
                    // ADR-0113: preflight every live peer's outbound prefix
                    // maxima before any reload bucket applies, so a lowering
                    // below current advertised usage rejects the reload as a
                    // whole. Lowering is not an implicit pruning policy: the
                    // running maxima, admission state, Adj-RIB-Out, and wire
                    // state must survive a rejected candidate intact, even
                    // though the operator's file still holds it. A candidate
                    // that will not parse is left for the reload itself to
                    // report.
                    let desired = load_sighup_config_for_reload(
                        path,
                        prior_accepted,
                        live_bindings,
                    )
                    .await;
                    sighup_test_hold("RUSTBGPD_TEST_SIGHUP_READ_HOLD").await;
                    let desired = match desired {
                        Ok(snapshot) => Arc::new(snapshot),
                        Err(diagnostic) => {
                            return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                                SighupReloadError::preflight("parse.preflight", diagnostic),
                            ));
                        }
                    };
                    // Dataset load failures reject before the runtime
                    // generation command, so record their existing counter
                    // here. Generation preparation records the reason on the
                    // live dataset status when it rejects for those failures.
                    for (name, _) in &desired.config_ref().policy.dataset_events.failed {
                        reload_metrics.record_policy_dataset_refresh_error(name);
                    }
                    operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
                    let publication = match dispatch_configured_owner_publication(
                        &pm_tx,
                        OWNER_PUBLICATION_TIMEOUT,
                        Some(operation.pre_effect_deadline()),
                        ConfiguredOwnerPublicationOperation::Begin,
                    ).await.begin_result() {
                        Ok(receipt) => receipt,
                        Err((error, None)) => return OwnedRuntimeConfigOutcome::CleanNoEffect(Err(
                            SighupReloadError::step("configured_owner_publication", ReloadStepError::Rejected(error.to_string())),
                        )),
                        Err((error, Some(reason))) => {
                            operation.record_sighup_recovery_step("configured_owner_publication");
                            return OwnedRuntimeConfigOutcome::Fenced {
                                error: SighupReloadError::step("configured_owner_publication", ReloadStepError::Rejected(error.to_string())),
                                reason,
                            };
                        }
                    };
                    let outcome = reload_config_with_tcp_ao_recorded(
                        SighupReloadPlan {
                            running_cluster_id: cluster_id,
                            baseline_runtime: snapshot,
                            desired,
                            honor_redrive,
                        },
                        live_tcp.as_ref(),
                        live_uds.as_ref(),
                        &pm_tx,
                        Some(&pm_internal),
                        Some(&limits_rib_tx),
                        fib_cmd.as_ref(),
                        Some(&evpn_runtime_reload_apply),
                        tcp_ao_listener.as_ref(),
                        Some(&operation),
                        Some(Arc::clone(&trace)),
                    )
                    .await;
                    match outcome {
                        SighupReloadOutcome::CleanNoEffect(error) => {
                            match dispatch_configured_owner_publication(
                                &pm_tx,
                                OWNER_PUBLICATION_TIMEOUT,
                                None,
                                ConfiguredOwnerPublicationOperation::Discard(publication),
                            ).await.settlement_result() {
                                Ok(_) => OwnedRuntimeConfigOutcome::CleanNoEffect(Err(error)),
                                Err((error, reason)) => {
                                    operation.record_sighup_recovery_step("configured_owner_publication");
                                    OwnedRuntimeConfigOutcome::Fenced {
                                        error: SighupReloadError::step("configured_owner_publication", ReloadStepError::Rejected(error.to_string())),
                                        reason,
                                    }
                                }
                            }
                        },
                        SighupReloadOutcome::RecoveryFenced { error, reason } => OwnedRuntimeConfigOutcome::Fenced { error, reason },
                        SighupReloadOutcome::Acknowledged(mut authority) => {
                            // Credential files are operator authority independent of
                            // the config generation: rotate them only once the runtime
                            // generation is acknowledged, so a rejected or restored
                            // candidate has no credential effect. A rotation failure
                            // stays non-fatal with the last-known-good generation
                            // active.
                            if let Some(credentials) = grpc_credentials {
                                trace
                                    .lock()
                                    .expect("SIGHUP trace poisoned")
                                    .plan("grpc_credentials.reload", "[global.telemetry]");
                                match reload_sighup_credentials(credentials.clone()).await {
                                    Ok(generation) => {
                                        settle_sighup_credential_reload(&trace, &mut authority.completion, true);
                                        // A config-unchanged SIGHUP reaches here without
                                        // any earlier mutation; the atomic credential
                                        // publication is one.
                                        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
                                        operation.mark_sighup_accepted_effect();
                                        reload_metrics.record_grpc_credential_reload("success");
                                        info!(generation, "gRPC credential generation reloaded");
                                        warn_grpc_credential_files(&credentials);
                                        if let Some((index, warning_seconds)) = grpc_tls_expiry_warning {
                                            warn_grpc_tls_expiry(&credentials, index, warning_seconds);
                                        }
                                    }
                                    Err(error) => {
                                        settle_sighup_credential_reload(&trace, &mut authority.completion, false);
                                        reload_metrics.record_grpc_credential_reload("failure");
                                        error!(error = %error, "gRPC credential reload rejected; last-known-good generation remains active");
                                    }
                                }
                            }
                            let Some(bridge_replace) = bridge_replace.as_ref() else {
                                operation.record_sighup_recovery_step("config_bridge");
                                return OwnedRuntimeConfigOutcome::Fenced {
                                    error: SighupReloadError::preflight("config_bridge", "bridge authority unavailable after runtime effects"),
                                    reason: rustbgpd_api::runtime_config_settlement::RuntimeConfigFenceReason::KnownDivergence,
                                };
                            };
                            finalize_sighup_authority(
                                &operation,
                                &pm_tx,
                                publication,
                                authority,
                                &pm_internal,
                                bridge_replace,
                                &dialout_manager,
                                Some(&trace),
                            ).await
                        }
                    }
                        },
                    ).await
                }));
            }
        }
    }

    if sighup_follow_up_pending {
        warn!(
            "shutdown dropped the pending follow-up SIGHUP reload; the config file was not re-read"
        );
    }
    // Coordinated shutdown closes admission first, then drains both logical
    // watchdog registrations and the acquire-to-registration physical gap.
    daemon_gate.begin_shutdown();
    sd_notify.stopping();
    let service_stop = tokio::time::Instant::now();
    // Read once, now. The Shutdown RPC stops the daemon for good and a failed
    // component stops it without a plan, so neither uses a preparation.
    let mut restart_prepared = take_shutdown_preparation(&daemon_gate, stopped_by_signal);
    runtime_config_lock.close();
    let _ = dampening_control_stop.send(true);
    info!("initiating coordinated shutdown");
    // The first signal asked for a graceful stop; a further one stops waiting
    // and fail-stops an owned runtime-config settlement instead of waiting it out.
    let stop_waiting = stop_waiting_on_signal(sigint, sigterm, runtime_config_settlement.clone());
    if let Some(handle) = rpki_supervisor.take() {
        if rpki_failure_triggered {
            let report = await_rpki_failure_report(handle, rpki_failure_notice).await;
            log_rpki_failure(&report);
        } else {
            // Intentional or unrelated shutdown: dropping a JoinHandle would
            // detach the supervisor and its JoinSet, so cancel and join it.
            handle.abort();
            let _ = handle.await;
        }
    }
    let runtime_config_drain = drain_runtime_config(
        &runtime_config_settlement,
        &runtime_config_lock,
        reload_in_flight.take(),
        (!dampening_control_exited).then_some(dampening_control_handle),
        RUNTIME_CONFIG_DRAIN_DEADLINE,
        &stop_waiting,
    )
    .await;
    if let Some(ShutdownWait::Completed(outcome)) = runtime_config_drain.reload {
        metrics.record_sighup_reload_outcome(sighup_reload_metric_outcome(&outcome));
        if let (Some((started, started_monotonic)), Some(trace)) =
            (active_sighup_started.take(), active_sighup_trace.take())
        {
            let mut trace = trace.lock().expect("SIGHUP trace poisoned").clone();
            if matches!(&outcome, Ok(Ok(_))) {
                trace.settle_bmp_switch(metrics.bmp_switch_pending());
            }
            publish_last_sighup(
                &last_sighup_reload,
                rustbgpd_api::proto::SighupReloadRecord {
                    started_monotonic_micros: started_monotonic,
                    ..last_sighup_record(started, &outcome, &trace)
                },
            );
        }
        match outcome {
            Ok(Ok(authority)) => {
                match &authority.completion {
                    reload::SighupCompletion::Complete => {}
                    reload::SighupCompletion::KnownPartial { failures } => warn!(
                        failures = failures.len(),
                        "SIGHUP settled with an authoritative partial runtime receipt"
                    ),
                }
                config = authority.runtime;
            }
            Ok(Err(error)) => warn!(error = %error, "SIGHUP rejected during shutdown drain"),
            Err(error) => error!(error = %error, "SIGHUP task failed during shutdown drain"),
        }
    }

    if dampening_control_drain_failed(runtime_config_drain.dampening_control) {
        component_failed = true;
    }

    // Drop the profiler now while all data structures are still alive,
    // so the heap snapshot captures the live working set.
    drop(profiler);

    let runtime_config_deadline = tokio::time::Instant::now() + WARM_CHECKPOINT_DEADLINE;
    // The committed runtime configuration: runtime neighbor CRUD and config
    // transactions publish to the accepted authority, never to this boot
    // copy, which only SIGHUP reassigns.
    let mut restart_time_secs = accepted_rx.as_ref().map_or_else(
        || max_gr_seconds(&config, gr_retention_secs),
        |accepted| max_gr_seconds(accepted.borrow().config_ref(), gr_retention_secs),
    );
    let mut checkpoint_generation = None;
    // The drained coordinator is the warm-checkpoint fence.
    let mut checkpoint_failure = runtime_config_drain
        .coordinator
        .abandoned()
        .filter(|_| warm_checkpoint_on_shutdown)
        .map(|_| "runtime config coordinator did not drain".to_string());
    let mut evpn_apply_fence = None;

    if warm_checkpoint_on_shutdown && !initial_peer_boot_failed {
        if let Some(directory) = warm_bundle_directory.clone() {
            let deadline = runtime_config_deadline;
            if checkpoint_failure.is_none() {
                match tokio::time::timeout_at(deadline, evpn_runtime_apply_lock.lock()).await {
                    Ok(guard) => evpn_apply_fence = Some(guard),
                    Err(_) => {
                        checkpoint_failure =
                            Some("timed out waiting for the EVPN runtime-apply fence".to_string());
                    }
                }
            }
            if checkpoint_failure.is_none() {
                match tokio::time::timeout_at(deadline, query_warm_checkpoint_capture(&peer_mgr_tx))
                    .await
                {
                    Ok(Ok(capture)) => {
                        // Marker expiry and bundle identity come from this same
                        // actor-consistent capture. The accepted window above
                        // is only the generationless compatibility fallback
                        // when capture itself fails.
                        restart_time_secs = capture.restart_time_secs;
                        if restart_time_secs.is_some() {
                            match tokio::time::timeout_at(
                                deadline,
                                publish_warm_checkpoint(
                                    capture,
                                    &rib_query_tx,
                                    directory,
                                    deadline.into_std(),
                                ),
                            )
                            .await
                            {
                                Ok(Ok(generation)) => {
                                    checkpoint_generation = Some(generation);
                                }
                                Ok(Err(error)) => checkpoint_failure = Some(error),
                                Err(_) => {
                                    checkpoint_failure = Some(format!(
                                        "warm checkpoint exceeded its {}s terminal deadline",
                                        WARM_CHECKPOINT_DEADLINE.as_secs()
                                    ));
                                }
                            }
                        }
                    }
                    Ok(Err(error)) => checkpoint_failure = Some(error),
                    Err(_) => {
                        checkpoint_failure = Some(format!(
                            "warm checkpoint capture exceeded its {}s terminal deadline",
                            WARM_CHECKPOINT_DEADLINE.as_secs()
                        ));
                    }
                }
            }
        } else {
            checkpoint_failure = Some(format!(
                "warm checkpoint directory {} was unavailable at startup",
                warm_bundle_path.display()
            ));
        }
    }

    if !initial_peer_boot_failed && let Some(error) = checkpoint_failure.as_deref() {
        warn!(
            %error,
            "warm checkpoint publication failed; retaining a generationless GR marker"
        );
    }

    let losses = gr_restart_marker_store
        .as_ref()
        .map_or_else(Vec::new, |store| {
            let losses = |config: &Config| {
                forwarding_losses(
                    store,
                    config,
                    &local_forwarding_state,
                    &vrf_runtimes,
                    Duration::from_secs(restart_time_secs.unwrap_or(0)),
                )
            };
            accepted_rx.as_ref().map_or_else(
                || losses(&config),
                |accepted| losses(accepted.borrow().config_ref()),
            )
        });
    let mut written_marker = None;
    if !initial_peer_boot_failed && let Some(restart_time_secs) = restart_time_secs {
        let restart_duration = Duration::from_secs(restart_time_secs);
        let store = gr_restart_marker_store.clone();
        let generation = checkpoint_generation.clone();
        let publication = bounded_gr_marker_io(GR_MARKER_IO_DEADLINE, move || {
            publish_gr_restart_marker_with_fallback(generation.as_deref(), |generation| {
                store.as_ref().map_or_else(
                    || {
                        Err(std::io::Error::other(
                            "pinned runtime-state marker storage is unavailable",
                        )
                        .into())
                    },
                    |store| store.write_selected(restart_duration, generation),
                )
            })
        })
        .await;
        if let Some(publication) = publication {
            if let Some(error) = publication.initial_error.as_ref() {
                warn!(
                    marker = %gr_restart_marker_path.display(),
                    marker_visible = error.visible_outcome.is_some(),
                    %error,
                    "initial GR restart marker publication did not reach directory-synced durability"
                );
            }
            if let Some(error) = publication.fallback_error.as_ref() {
                warn!(
                    marker = %gr_restart_marker_path.display(),
                    marker_visible = error.visible_outcome.is_some(),
                    %error,
                    "generationless GR restart marker fallback did not reach directory-synced durability"
                );
            }
            if let Some(visible) = publication.visible {
                let outcome = visible.outcome;
                written_marker = Some((restart_duration, outcome.checkpoint_generation.clone()));
                if visible.durability == GrRestartMarkerDurability::VisibleDirectorySyncUncertain {
                    warn!(
                        marker = %gr_restart_marker_path.display(),
                        marker_version = outcome.version,
                        checkpoint_generation = outcome.checkpoint_generation.as_deref().unwrap_or("none"),
                        publication_durability = visible.durability.as_str(),
                        "GR restart marker is visible but parent-directory durability is unconfirmed"
                    );
                }
                outcome.warn_on_clock_fallback(&gr_restart_marker_path);
                info!(
                    marker = %gr_restart_marker_path.display(),
                    restart_time_secs,
                    checkpoint_generation = outcome.checkpoint_generation.as_deref().unwrap_or("none"),
                    marker_version = outcome.version,
                    publication_durability = visible.durability.as_str(),
                    "finished GR restart marker publication for coordinated shutdown"
                );
            } else {
                warn!(
                    marker = %gr_restart_marker_path.display(),
                    "neither publication attempt made a new GR restart marker visible — restarting-speaker mode is not guaranteed on the next start"
                );
            }
        } else {
            warn!(
                marker = %gr_restart_marker_path.display(),
                deadline_secs = GR_MARKER_IO_DEADLINE.as_secs(),
                "GR restart marker publication exceeded its terminal deadline; continuing shutdown — restarting-speaker mode is not guaranteed on the next start"
            );
        }
    } else if !initial_peer_boot_failed && let Some(store) = gr_restart_marker_store.clone() {
        match bounded_gr_marker_io(GR_MARKER_IO_DEADLINE, move || store.remove()).await {
            Some(Ok(())) => {}
            Some(Err(e)) => {
                warn!(
                    marker = %gr_restart_marker_path.display(),
                    error = %e,
                    "failed to clear GR restart marker"
                );
            }
            None => {
                warn!(
                    marker = %gr_restart_marker_path.display(),
                    deadline_secs = GR_MARKER_IO_DEADLINE.as_secs(),
                    "clearing the GR restart marker exceeded its terminal deadline; continuing shutdown"
                );
            }
        }
    }
    // Unlike the marker also after a failed start: the teardown below is the
    // same, and removes kernel routes that a crash had left behind.
    persist_forwarding_loss(losses.clone()).await;
    // ADR-0080: fence in-flight EVPN runtime applies out of the teardown.
    // Applies run on detached tasks (a dropped or aborted caller cannot
    // cancel them mid-converge), so taking the apply lock here waits for
    // any such task to finish before we withdraw routes and drain actors —
    // and holding it for the rest of shutdown blocks a late apply from
    // re-originating routes after the withdraw-all sweep. Bounded so a
    // wedged converge cannot stall daemon exit.
    if evpn_apply_fence.is_none() {
        evpn_apply_fence = tokio::time::timeout(
            Duration::from_secs(10),
            evpn_runtime_apply_lock.lock(),
        )
        .await
        .inspect_err(|_| {
            warn!(
                "EVPN runtime apply still in flight after 10s; proceeding with shutdown teardown"
            );
        })
        .ok();
    }
    let _evpn_apply_fence_guard = evpn_apply_fence;

    // 1.9a-pre-lease Cancel and join the ADR-0141 lease expiry task, out of
    // its sleep or its RIB queue wait, before any teardown that depends on
    // the RIB. A cancelled expiry withdraws nothing; closing sessions
    // withdraw the routes at peers.
    let _ = lease_expiry_cancel.send(());
    if !lease_expiry_exited && let Err(error) = lease_expiry_handle.await {
        error!(%error, "injection lease expiry task panicked");
    }

    // 1.9a-pre Stop the ADR-0085 link-drain coordinator before the
    // EVPN actors drain: a carrier edge arriving mid-teardown must
    // not race the orchestrated withdraws (any in-flight apply still
    // serializes on the EVPN runtime apply lock).
    evpn_es_link_drain_shutdown.cancel();
    evpn_auto_esi_shutdown.cancel();
    // ADR-0140: stop deciding; held links stay down until the sessions
    // are closed (2.3 below).
    core_isolation_handle.freeze();
    // Admission closure for the segment actor: an apply that outlived
    // the fence can no longer start it, and one it already started is
    // handed to the 1.9a'' drain below, like a startup actor.
    let evpn_segment_handle = evpn_segment_runtime_control.close_for_shutdown();

    // 1.9a-close Tell the RIB shutdown has begun, on the same FIFO lane the
    // drains below use: every withdrawal they stage is then admitted
    // against channel capacity alone, not the peer's outbound credit, so a
    // receiver whose queue holds its whole credit still gets them ahead of
    // its Cease.
    // Wait for the RIB's own withdrawal attempts before the peer manager
    // starts closing sessions: a session stops draining at an empty queue.
    // This does not wait for socket writes or guarantee channel space.
    let vrfs_closing = shutdown_wait(Some(RIB_BEGIN_CLOSE_DEADLINE), &stop_waiting, async {
        vrf_runtimes.begin_close().await;
    });
    let (begin_close, vrfs_closing) = tokio::join!(
        begin_rib_outbound_close(&rib_tx, RIB_BEGIN_CLOSE_DEADLINE, &stop_waiting),
        vrfs_closing,
    );
    if let Some(reason) = vrfs_closing.abandoned() {
        warn!(reason, "stopped waiting for the outbound close of a VRF");
    }
    match begin_close {
        ShutdownWait::Completed(true) => {}
        ShutdownWait::Completed(false) => {
            warn!(
                "RIB outbound close was not acknowledged; sessions may close before withdrawals are queued"
            );
        }
        _ => {
            warn!(
                reason = begin_close.abandoned().unwrap_or("unknown"),
                "stopped waiting for the RIB outbound close; sessions may close before withdrawals are queued"
            );
        }
    }

    // Keep the local SIDs installed until the peer sessions close: withdraw
    // the local VPN routes while sessions are still up, then let the owner
    // remove its SIDs after the PeerManager drain below.
    #[cfg(target_os = "linux")]
    if let Some(owner) = srv6_owner.as_mut()
        && !owner.withdraw().await
    {
        component_failed = true;
    }

    // 1.9a Drain the EVPN local-MAC originator first — BEFORE the
    // peer manager shutdown — so its Type 2 Withdraws ride the still-
    // open BGP sessions to peers. `RibUpdate::WithdrawEvpn` recomputes
    // and stages outbound updates before replying, so the transport
    // path picks them up if (and only if) the peer sessions are still
    // alive. Doing this after `PeerManagerCommand::Shutdown` would
    // leave peers with stale Type 2 routes on their LocRib until our
    // hold-timer expired on their side.
    //
    // Bounded 5 s drain — the originator's `drain_to_withdraws`
    // emits one Withdraw per still-advertised MAC.
    if let Some(handle) = evpn_originator_handle {
        info!("draining EVPN originator");
        handle.shutdown().await;
    }

    // 1.9a' Drain the SVI-MAC originator first — same ordering
    // rationale as the local-MAC originator: SVI Type 2 withdraws
    // must land while peer sessions are still up.
    if let Some(handle) = evpn_svi_handle {
        info!("draining EVPN SVI-MAC originator");
        handle.shutdown().await;
    }

    // 1.9a''' Drain the EVPN L3 (Type 5) originator. Same ordering
    // rationale: Type 5 withdraws must reach peers before BGP
    // sessions tear down so remote VTEPs flush their kernel FIBs
    // cleanly. The originator's diff loop emits one
    // `RibUpdate::WithdrawEvpn` per currently-originated prefix.
    if let Some(handle) = evpn_l3_originator_handle {
        info!("draining EVPN L3 originator");
        handle.shutdown().await;
    }

    // 1.9a'' Drain the EVPN segment orchestrator — withdraws all
    // Type 4 ES + Type 1 EAD-per-ES + Type 1 EAD-per-EVI routes
    // before peer sessions tear down. Same ordering rationale as
    // the originator + SVI tasks.
    if let Some(handle) = evpn_segment_handle {
        info!("draining EVPN segment orchestrator");
        handle.shutdown().await;
    }

    // 1.9b Withdraw the Type 3 IMET routes we originated at startup
    // so peers cleanly remove us from their ingress-replication
    // lists. Same ordering rationale as the Type 2 drain — must land
    // before peer sessions tear down.
    let imet_withdrawal = shutdown_wait(None, &stop_waiting, async {
        let mut imet_controller = evpn_imet_controller.lock().await;
        if !imet_controller.is_empty() {
            info!(
                count = imet_controller.len(),
                "withdrawing EVPN Type 3 IMET routes"
            );
            imet_controller.withdraw_all(&rib_tx).await;
        }
    })
    .await;
    if let Some(reason) = imet_withdrawal.abandoned() {
        warn!(reason, "stopped waiting for EVPN Type 3 IMET withdrawal");
    }

    let kept_routes = if restart_prepared {
        let wait = Some(Duration::from_secs(1));
        match shutdown_wait(wait, &stop_waiting, shortest_kept_routes(&peer_mgr_tx)).await {
            ShutdownWait::Completed(kept) => kept,
            _ => None,
        }
    } else {
        None
    };

    // The sessions close in batches. From here the RIB sends nothing more, so
    // that the routes of a session closed early are not withdrawn from a
    // neighbor that is still up and keeps them through the restart. The end
    // of each session follows on the same FIFO lane.
    let outbound_closed = shutdown_wait(
        Some(RIB_BEGIN_CLOSE_DEADLINE),
        &stop_waiting,
        rib_tx.send(RibUpdate::CloseOutbound),
    )
    .await;
    let vrfs_closed = shutdown_wait(
        Some(RIB_BEGIN_CLOSE_DEADLINE),
        &stop_waiting,
        vrf_runtimes.close_outbound(),
    );
    if let Some(reason) = vrfs_closed.await.abandoned() {
        warn!(reason, "the RIB of a VRF did not take the outbound close");
    }
    if !matches!(outbound_closed, ShutdownWait::Completed(Ok(()))) {
        warn!(
            "the RIB did not take the outbound close; neighbors may be sent withdrawals for sessions closed before theirs"
        );
    }

    // The marker above is there in case the daemon is killed while it stops.
    // The steps since then can take longer than a short restart time, and the
    // neighbors count from the close of their session: start its time again.
    let mut marker_renewed = false;
    if let (Some(store), Some((duration, generation))) =
        (gr_restart_marker_store.as_ref(), written_marker)
    {
        let renewed = renew_gr_restart_marker(store, duration, generation).await;
        marker_renewed = renewed.is_ok();
    }
    persist_forwarding_loss(losses).await;
    // Without the marker the next start is not a restart to the neighbors, so
    // they must not keep routes for it.
    if restart_prepared && !marker_renewed {
        warn!(
            "prepared restart: the restart marker was not written, so every neighbor is sent a Cease"
        );
        restart_prepared = false;
    }
    if restart_prepared && let Some(handle) = &fib_runtime_handle {
        handle.keep_routes();
    }
    #[cfg(target_os = "linux")]
    if restart_prepared {
        vrf_runtimes.keep_routes();
    }
    if restart_prepared {
        info!(
            "prepared restart: neighbors with plain graceful restart are closed without a NOTIFICATION and keep the routes"
        );
        bfd_runtime_handle.repeat_final_admin_down();
    }

    // The neighbors count the restart time from the close of their session,
    // and the first batch closes right after this.
    let sessions_close_from = std::time::Instant::now();

    // 2. Tell PeerManager to shut down and wait for it to finish draining all
    // peers (unless the supervision arm already observed its exit and consumed
    // the handle).
    let peer_manager_closed = shutdown_wait(None, &stop_waiting, async {
        let stop = if restart_prepared {
            PeerManagerCommand::ShutdownForRestart
        } else {
            PeerManagerCommand::Shutdown
        };
        let sent = peer_mgr_tx.send(stop).await.is_ok();
        if !peer_mgr_exited && let Err(e) = peer_mgr_handle.await {
            error!(error = %e, "peer manager task panicked");
            return false;
        }
        sent && !peer_mgr_exited
    })
    .await;
    if let Some(reason) = peer_manager_closed.abandoned() {
        warn!(
            reason,
            "stopped waiting for the peer manager; peers may not receive a Cease"
        );
    }

    // Remove the local SIDs only after the peer sessions have closed. An
    // abandoned stop keeps them and their receipts for the next start.
    #[cfg(target_os = "linux")]
    if let Some(owner) = srv6_owner.take() {
        let sessions_closed = matches!(&peer_manager_closed, ShutdownWait::Completed(true));
        if !owner.cleanup(sessions_closed).await {
            component_failed = true;
        }
    }

    // 2.3 ADR-0140 clean-shutdown release: with the EVPN sessions closed,
    // raise every link the core-isolation hold took down, through the
    // fresh checks, and remove the receipt. Bounded; the stop hook or the
    // next start releases whatever this does not.
    if tokio::time::timeout(Duration::from_secs(10), core_isolation_handle.release())
        .await
        .is_err()
    {
        warn!(
            "core-isolation shutdown release exceeded 10s; run rustbgpd \
             --release-core-isolation or restart to release the held links"
        );
    }

    // 2.4 Drain daemon-owned BLACKHOLE discard routes. This is local
    // kernel state only, so it does not need live BGP sessions. The
    // actor removes only prefixes it successfully installed during
    // this daemon lifetime.
    if let Some(handle) = blackhole_handle {
        info!("draining BLACKHOLE discard routes");
        handle.shutdown().await;
    }

    // 2.45 Drain daemon-owned ADR-0061 general FIB routes. This is
    // local kernel state only, so it does not need live BGP sessions.
    let vrf_writers_stop = async {
        #[cfg(target_os = "linux")]
        vrf_runtimes.shut_down_writers(service_stop).await;
    };
    tokio::join!(
        async {
            if let Some(handle) = fib_runtime_handle {
                handle.shutdown_with_budget(service_stop).await;
            }
        },
        vrf_writers_stop
    );

    // Drain BFD sessions (emits AdminDown so peers go Down promptly).
    info!("draining BFD sessions");
    bfd_runtime_handle.shutdown().await;

    // 2.5 Drain the EVPN Linux dataplane reconciler. The actor
    // withdraws every owned remote-MAC FDB entry under a bounded
    // 5 s drain (ADR-0054 §7) and exits; foreign entries
    // (kernel-learned local MACs, operator-static FDB entries) are
    // structurally untouched by the diff loop and survive the drain.
    // This runs after the peer manager because the kernel-side FDB
    // teardown does not need an active BGP session.
    if let Some(handle) = evpn_dataplane_handle {
        info!("draining EVPN dataplane");
        handle.shutdown().await;
    }

    // BMP drains with the peer manager after its sessions have closed.
    // 4. Stop the gRPC server
    let _ = grpc_shutdown_tx.send(());
    // The server owns its bounded listener drain and UDS cleanup.
    if !grpc_exited && let Err(error) = grpc_handle.await {
        error!(%error, "gRPC server task panicked during shutdown");
        component_failed = true;
    }

    runtime_probe.shutdown(&stop_waiting).await;
    // Last to stop, as when it shared the daemon runtime: probes keep getting
    // `503 not ready: daemon is shutting down` through the whole teardown.
    drop(metrics_stop);
    if !metrics_supervisor_exited && let Err(error) = metrics_handle.await {
        error!(%error, "metrics/readiness supervisor panicked");
    }
    if restart_prepared {
        if let Some(kept_routes) = kept_routes {
            info!(
                seconds = kept_routes
                    .saturating_sub(sessions_close_from.elapsed())
                    .as_secs(),
                "prepared restart: start the daemon again now; the first neighbor removes the kept routes in this many seconds at most"
            );
        } else {
            info!(
                "prepared restart: start the daemon again now; the time that neighbors keep the routes is not known"
            );
        }
    }
    info!("rustbgpd exiting");
    component_failed
}

fn take_shutdown_preparation(gate: &DaemonGate, stopped_by_signal: bool) -> bool {
    if stopped_by_signal && gate.prepared_restart_expired() {
        warn!("the prepared restart had run out, so every neighbor is sent the ordinary Cease");
    }
    let was_prepared = gate.take_prepared_restart();
    if was_prepared && !stopped_by_signal {
        warn!(
            "the prepared restart is not used because no signal stopped the daemon, so every neighbor is sent the ordinary Cease"
        );
    }
    was_prepared && stopped_by_signal
}

/// Result of quiescing runtime-config work at coordinated shutdown.
struct RuntimeConfigDrain<R> {
    coordinator: ShutdownWait<()>,
    reload: Option<ShutdownWait<Result<R, tokio::task::JoinError>>>,
    dampening_control: Option<
        ShutdownWait<Result<Result<dampening_control::Outcome, String>, tokio::task::JoinError>>,
    >,
}

/// Wait for the closed coordinator to go quiet, then join SIGHUP and the
/// capacity adapter concurrently within the existing shutdown wait budget.
///
/// An owned mutation is waited for without any deadline of this function's:
/// only the settlement watchdog may end that wait, by settlement or fail-stop
/// (budget expiry, or the operator-forced fence a further signal applies in
/// `stop_waiting_on_signal`). `deadline` and `stop_waiting` apply solely while
/// no owner is registered,
/// when the permit can only be held outside the watchdog. An owner that
/// registers before the abandon check sends the loop back to the watchdog
/// wait instead of being abandoned.
///
/// The loop alone does not cover a task that took the permit before the
/// coordinator closed and registers after that check. Every registration
/// site closes the gap from its side: it re-reads the shutdown gate right
/// after registering and, once `begin_shutdown()` has run, settles without
/// running its body. The gate flag and the owner cell are both sequentially
/// consistent, so this function sees the owner or the owner sees shutdown.
/// `begin_shutdown()` must therefore precede this call.
async fn drain_runtime_config<R>(
    runtime_config_settlement: &RuntimeConfigSettlementWatchdog,
    runtime_config_lock: &RuntimeConfigCoordinator,
    reload_in_flight: Option<tokio::task::JoinHandle<R>>,
    dampening_control: Option<tokio::task::JoinHandle<Result<dampening_control::Outcome, String>>>,
    deadline: Duration,
    stop_waiting: &tokio_util::sync::CancellationToken,
) -> RuntimeConfigDrain<R> {
    let coordinator = loop {
        let settlement_wait = runtime_config_settlement.clone();
        tokio::task::spawn_blocking(move || settlement_wait.wait_until_idle_or_fail_stop())
            .await
            .expect("runtime-config settlement wait task must not panic");
        let drained = shutdown_wait(Some(deadline), stop_waiting, async {
            runtime_config_lock.wait_until_drained().await;
        })
        .await;
        if drained.abandoned().is_none() || !runtime_config_settlement.has_owner() {
            break drained;
        }
    };
    let (reload, dampening_control) = tokio::join!(
        async {
            match reload_in_flight {
                Some(handle) => Some(shutdown_wait(Some(deadline), stop_waiting, handle).await),
                None => None,
            }
        },
        async {
            match dampening_control {
                Some(handle) => Some(shutdown_wait(Some(deadline), stop_waiting, handle).await),
                None => None,
            }
        },
    );
    let drain = RuntimeConfigDrain {
        coordinator,
        reload,
        dampening_control,
    };
    if let Some(reason) = drain.coordinator.abandoned() {
        error!(
            reason,
            deadline_secs = deadline.as_secs(),
            "runtime config coordinator permit is still held outside settlement ownership; continuing shutdown without the coordinator fence"
        );
    }
    if let Some(reason) = drain.reload.as_ref().and_then(ShutdownWait::abandoned) {
        error!(
            reason,
            deadline_secs = deadline.as_secs(),
            "SIGHUP reload task is still running with no settlement owner; continuing shutdown without joining it"
        );
    }
    drain
}

/// Log how the dampening capacity adapter's shutdown wait ended; true when the
/// adapter failed. A wait a second signal skipped is not a failure: the
/// operator asked to stop waiting, so the daemon still exits cleanly.
fn dampening_control_drain_failed(
    wait: Option<
        ShutdownWait<Result<Result<dampening_control::Outcome, String>, tokio::task::JoinError>>,
    >,
) -> bool {
    match wait {
        Some(ShutdownWait::Completed(Ok(Ok(dampening_control::Outcome::Stopped)))) | None => false,
        Some(ShutdownWait::Completed(result)) => {
            error!(?result, "dampening capacity adapter failed during shutdown");
            true
        }
        Some(ShutdownWait::SecondSignal) => {
            warn!(
                reason = "second_signal",
                "stopped waiting for the dampening capacity adapter"
            );
            false
        }
        Some(ShutdownWait::DeadlineExpired) => {
            error!(
                reason = "deadline_expired",
                "dampening capacity adapter did not finish after owned settlement drained"
            );
            true
        }
    }
}

/// Resolve effective BMP Initiation `sysName` and `sysDescr` strings.
///
/// RFC 7854 §4.3 requires both `sysDescr` (type 1) and `sysName` (type 2) TLVs
/// in every Initiation message. Serde's default only fires when `sys_name` is
/// absent from TOML, so an explicit `sys_name = ""` falls back to the default
/// here the same way an empty `sys_descr` does.
fn effective_bmp_initiation_strings(bmp_config: &config::BmpConfig) -> (String, String) {
    let sys_name = if bmp_config.sys_name.is_empty() {
        config::DEFAULT_BMP_SYS_NAME.to_string()
    } else {
        bmp_config.sys_name.clone()
    };
    let sys_descr = if bmp_config.sys_descr.is_empty() {
        format!("rustbgpd {}", env!("CARGO_PKG_VERSION"))
    } else {
        bmp_config.sys_descr.clone()
    };
    (sys_name, sys_descr)
}

#[cfg(test)]
mod tests {
    use rustbgpd_rib::PeerId;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use super::*;
    use crate::test_support::{
        assert_tier_authorized_test_config, capture_json_log, json_log_rows,
        tier_authorized_uds_test_config,
    };

    fn shutdown_log(
        log: &tempfile::NamedTempFile,
        level: &str,
        message: &str,
    ) -> serde_json::Value {
        json_log_rows(log)
            .into_iter()
            .find(|row| row["level"] == level && row["fields"]["message"] == message)
            .unwrap_or_else(|| panic!("missing {level}: {message}"))["fields"]
            .take()
    }

    fn fib_read_status(table_id: u32) -> fib_runtime::FibRuntimeStatus {
        let prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "192.0.2.0".parse().unwrap(),
            24,
        ));
        fib_runtime::FibRuntimeStatus::new(
            prefix,
            fib_runtime::FibStatusValue {
                table_name: "edge".into(),
                table_id,
                metric: 200,
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                next_hop: None,
                next_hops: fib_runtime::FibNextHops::None,
                peer: None,
                peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                state: fib_runtime::FibRuntimeState::Installed,
                reason: "owned".into(),
                sampling: None,
                detail: None,
            },
        )
    }

    fn fib_status_rows(
        rows: Vec<fib_runtime::FibRuntimeStatus>,
    ) -> Arc<rustbgpd_api::fib_status::FibStatusRows> {
        Arc::new(rustbgpd_api::fib_status::FibStatusRows::from(rows))
    }

    #[tokio::test]
    async fn fib_snapshot_reuses_projection_between_publications() {
        let source = fib_status_rows(vec![fib_read_status(1000)]);
        let source_row = std::ptr::from_ref(&source[0]);
        let (_tx, rx) = tokio::sync::watch::channel(source);
        let provider = make_fib_route_snapshot(rx).await.unwrap();
        provider.with_snapshot(|first| {
            assert_eq!(first.len(), 1);
            assert_eq!(
                std::ptr::from_ref(&first[0]),
                source_row,
                "API snapshot copied the runtime rows"
            );
            provider.with_snapshot(|second| {
                assert_eq!(
                    std::ptr::from_ref(&first[0]),
                    std::ptr::from_ref(&second[0]),
                    "unchanged publication was converted again"
                );
            });
        });
    }

    #[tokio::test]
    async fn fib_snapshot_rebuild_releases_source_and_publishes_before_coalescing() {
        let (source_tx, source_rx) = tokio::sync::watch::channel(Arc::new(
            rustbgpd_api::fib_status::FibStatusRows::default(),
        ));
        let (published_tx, mut published_rx) =
            tokio::sync::watch::channel(rustbgpd_api::rib_service::FibRouteSnapshot::default());
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let executor_thread = std::thread::current().id();
        let worker = tokio::spawn(refresh_fib_route_snapshots(
            source_rx,
            published_tx,
            move |rows| {
                assert_ne!(std::thread::current().id(), executor_thread);
                started_tx.send(rows[0].table_id).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
                project_fib_route_snapshot(rows)
            },
        ));

        source_tx.send_replace(fib_status_rows(vec![fib_read_status(1)]));
        assert_eq!(started_rx.recv().await, Some(1));
        // A publication must not wait for the reader's paused index builder.
        let changes = tokio::task::spawn_blocking(move || {
            source_tx.send_replace(fib_status_rows(vec![fib_read_status(2)]));
            source_tx.send_replace(fib_status_rows(vec![fib_read_status(3)]));
            source_tx
        });
        let publication = tokio::time::timeout(std::time::Duration::from_secs(5), changes).await;
        release_tx.send(()).unwrap();
        let source_tx = publication
            .expect("FIB publication waited for a reader rebuild")
            .unwrap();
        assert_eq!(started_rx.recv().await, Some(3));
        let first = published_rx.borrow_and_update()[0].clone();
        assert_eq!(first.table_id, 1, "completed generation must be published");
        release_tx.send(()).unwrap();
        published_rx.changed().await.unwrap();
        assert_eq!(published_rx.borrow()[0].table_id, 3);
        assert_eq!(
            first.table_id, 1,
            "retained publication must stay immutable"
        );
        drop(source_tx);
        worker.await.unwrap();
    }

    fn fib_measurement_rows(
        count: u32,
        generation: u32,
        shape: &str,
    ) -> Arc<rustbgpd_api::fib_status::FibStatusRows> {
        fib_status_rows(
            (0..count)
                .map(|i| {
                    let mut row = fib_read_status(1000);
                    row.metric = generation;
                    row.prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                        (0x0a00_0000 + i).into(),
                        32,
                    ));
                    row.peer = Some(
                        std::net::Ipv4Addr::new(198, 51, 100, u8::try_from(i % 8 + 1).unwrap())
                            .into(),
                    );
                    if shape == "all" {
                        row.table_name = format!("table{}", i % 4).into();
                        row.table_id += i % 4;
                        row.state = [
                            fib_runtime::FibRuntimeState::Installed,
                            fib_runtime::FibRuntimeState::Rejected,
                            fib_runtime::FibRuntimeState::Failed,
                        ][i as usize % 3];
                        row.reason = format!("reason{}", i % 2).into();
                    }
                    row
                })
                .collect::<Vec<_>>(),
        )
    }

    fn report_fib_measurement_memory(phase: &str) {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        for line in status
            .lines()
            .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
        {
            eprintln!("fib_memory phase={phase} {line}");
        }
    }

    #[tokio::test]
    #[ignore = "large FIB publication overlap measurement"]
    #[expect(
        clippy::too_many_lines,
        reason = "one receipt retains the publication overlap schedule before separate cold and warm read measurements"
    )]
    async fn fib_publication_overlap_receipt() {
        use rustbgpd_api::proto::rib_service_server::RibService as _;
        let count: u32 = std::env::var("FIB_READ_RECEIPT_ROUTES")
            .map_or(100_000, |value| value.parse().unwrap());
        let shape =
            std::env::var("FIB_READ_RECEIPT_SHAPE").unwrap_or_else(|_| "common".to_string());
        assert!(["common", "all"].contains(&shape.as_str()));
        let (source_tx, source_rx) = tokio::sync::watch::channel(Arc::new(
            rustbgpd_api::fib_status::FibStatusRows::default(),
        ));
        let (published_tx, mut published_rx) =
            tokio::sync::watch::channel(rustbgpd_api::rib_service::FibRouteSnapshot::default());
        let (built_tx, mut built_rx) = tokio::sync::mpsc::unbounded_channel();
        let executor_thread = std::thread::current().id();
        let worker = tokio::spawn(refresh_fib_route_snapshots(
            source_rx,
            published_tx,
            move |rows| {
                assert_ne!(std::thread::current().id(), executor_thread);
                let generation = rows[0].metric;
                let started = std::time::Instant::now();
                let snapshot = project_fib_route_snapshot(rows);
                eprintln!(
                    "fib_build generation={generation} rows={} elapsed_ms={}",
                    snapshot.len(),
                    started.elapsed().as_millis()
                );
                built_tx.send(generation).unwrap();
                snapshot
            },
        ));
        let first = fib_measurement_rows(count, 1, &shape);
        let first_start = std::time::Instant::now();
        source_tx.send_replace(first);
        published_rx.changed().await.unwrap();
        assert_eq!(built_rx.recv().await, Some(1));
        assert_eq!(published_rx.borrow_and_update()[0].metric, 1);
        eprintln!(
            "fib_publish shape={shape} generation=1 rows={count} lag_ms={}",
            first_start.elapsed().as_millis()
        );
        report_fib_measurement_memory("first");

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let held = published_rx.clone();
        let reader = tokio::task::spawn_blocking(move || {
            let snapshot = held.borrow();
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            assert_eq!(snapshot[0].metric, 1);
        });
        entered_rx.await.unwrap();
        let second = fib_measurement_rows(count, 2, &shape);
        source_tx.send_replace(second);
        assert_eq!(built_rx.recv().await, Some(2));
        assert!(
            !published_rx.has_changed().unwrap(),
            "held reader must pin the old publication"
        );
        report_fib_measurement_memory("old_and_prepared");
        let third = fib_measurement_rows(count, 3, &shape);
        let latest_start = std::time::Instant::now();
        source_tx.send_replace(third);
        eprintln!(
            "fib_source_publish rows={count} elapsed_ms={}",
            latest_start.elapsed().as_millis()
        );
        report_fib_measurement_memory("old_prepared_and_latest_source");
        release_tx.send(()).unwrap();
        reader.await.unwrap();
        loop {
            published_rx.changed().await.unwrap();
            if published_rx.borrow_and_update()[0].metric == 3 {
                break;
            }
        }
        assert_eq!(built_rx.recv().await, Some(3));
        eprintln!(
            "fib_publish shape={shape} generation=3 rows={count} lag_ms={}",
            latest_start.elapsed().as_millis()
        );
        report_fib_measurement_memory("latest");

        // Report-only: first-use preparation is separate from publication cost.
        let selected = count.saturating_sub(1).min(7);
        let mut request = rustbgpd_api::proto::ListFibRoutesRequest {
            peer_address: format!("198.51.100.{}", selected % 8 + 1),
            page_size: 1000,
            ..Default::default()
        };
        if shape == "all" {
            request.table_name = format!("table{}", selected % 4);
            request.state = [
                rustbgpd_api::proto::FibRouteState::Installed,
                rustbgpd_api::proto::FibRouteState::Rejected,
                rustbgpd_api::proto::FibRouteState::Failed,
            ][selected as usize % 3] as i32;
            request.reason = format!("reason{}", selected % 2);
            request.prefix = std::net::Ipv4Addr::from(0x0a00_0000 + selected).to_string();
            request.prefix_length = 32;
        }
        let expected_total = if shape == "all" {
            1
        } else {
            u64::from((count - selected % 8).div_ceil(8))
        };
        let (rib_tx, _rib_rx) = tokio::sync::mpsc::channel(1);
        let service = rustbgpd_api::rib_service::RibService::with_status_snapshots(
            rib_tx,
            Arc::new(Vec::new),
            rustbgpd_api::rib_service::FibRouteSnapshotReader::new(published_rx.clone()),
        );
        for pass in ["cold", "warm"] {
            let started = std::time::Instant::now();
            let response = service
                .list_fib_routes(tonic::Request::new(request.clone()))
                .await
                .unwrap()
                .into_inner();
            eprintln!(
                "fib_filter_read shape={shape} pass={pass} returned={} total={} elapsed_us={}",
                response.routes.len(),
                response.total_count,
                started.elapsed().as_micros()
            );
            assert_eq!(response.total_count, expected_total);
            assert_eq!(
                response.routes.len(),
                usize::try_from(expected_total.min(1000)).unwrap()
            );
            for row in response.routes {
                assert_eq!(row.peer_address, request.peer_address);
                assert_eq!(row.prefix_length, 32);
                let address: std::net::Ipv4Addr = row.prefix.parse().unwrap();
                let index = u32::from(address) - 0x0a00_0000;
                assert!(index < count);
                assert_eq!(index % 8, selected % 8);
                if shape == "all" {
                    assert_eq!(row.prefix, request.prefix);
                    assert_eq!(row.table_name, request.table_name);
                    assert_eq!(row.state, request.state);
                    assert_eq!(row.reason, request.reason);
                }
            }
        }
        report_fib_measurement_memory("filtered");
        tokio::task::spawn_blocking(move || drop(service))
            .await
            .unwrap();
        drop(source_tx);
        worker.await.unwrap();
        tokio::task::spawn_blocking(move || drop(published_rx))
            .await
            .unwrap();
        report_fib_measurement_memory("released");
    }

    /// Each refresh queue keeps one revalidation pass in flight and
    /// merges the deltas that arrive meanwhile into one, sent when that pass
    /// ends. Forwarding never waits for a pass, so the next delta's RIB
    /// update is not held behind it, and validation passes never fill the
    /// peer manager's shared command lane.
    #[tokio::test]
    async fn validation_refresh_keeps_one_pass_in_flight_and_merges_the_rest() {
        use futures::FutureExt as _;

        fn asns(list: &[u32]) -> rustbgpd_transport::ValidationDelta {
            rustbgpd_transport::ValidationDelta::Aspa(Some((
                Arc::new(list.iter().copied().collect()),
                std::sync::Weak::new(),
            )))
        }
        fn sent_asns(
            command: PeerManagerCommand,
        ) -> (BTreeSet<u32>, oneshot::Sender<Result<(), String>>) {
            let PeerManagerCommand::SoftResetImportValidationDependents {
                delta: rustbgpd_transport::ValidationDelta::Aspa(Some((asns, _))),
                reply,
            } = command
            else {
                panic!("an ASPA delta reaches the peer manager");
            };
            (asns.iter().copied().collect(), reply)
        }

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let mut queue = ValidationRefreshQueue::new(peer_mgr_tx);
        for delta in [asns(&[1]), asns(&[2]), asns(&[3])] {
            assert!(
                queue.push(delta, usize::MAX).now_or_never().is_some(),
                "forwarding never waits for a revalidation pass"
            );
        }
        let (first, reply) = sent_asns(peer_mgr_rx.try_recv().unwrap());
        assert_eq!(first, BTreeSet::from([1]));
        assert!(
            peer_mgr_rx.try_recv().is_err(),
            "one revalidation pass in flight per queue"
        );

        reply.send(Ok(())).unwrap();
        let outcome = queue.finished().await;
        assert!(queue.complete(outcome).now_or_never().is_some());
        let (merged, _reply) = sent_asns(peer_mgr_rx.try_recv().unwrap());
        assert_eq!(
            merged,
            BTreeSet::from([2, 3]),
            "the deltas that waited go as one"
        );
        assert!(peer_mgr_rx.try_recv().is_err());
    }

    fn vrp(prefix_len: u8) -> rustbgpd_rpki::VrpEntry {
        rustbgpd_rpki::VrpEntry {
            prefix: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 0)),
            prefix_len,
            max_len: 32,
            origin_asn: 64500,
        }
    }

    fn asns(asn: u32) -> rustbgpd_transport::ValidationDelta {
        rustbgpd_transport::ValidationDelta::Aspa(Some((
            Arc::new([asn].into_iter().collect()),
            std::sync::Weak::new(),
        )))
    }

    fn rpki_delta(entries: &[rustbgpd_rpki::VrpEntry]) -> rustbgpd_transport::ValidationDelta {
        rustbgpd_transport::ValidationDelta::Rpki(Some((
            entries.iter().cloned().collect(),
            std::sync::Weak::new(),
        )))
    }

    /// Merged deltas keep every entry of both, and a full re-evaluation in
    /// either position wins over a concrete delta.
    #[test]
    fn validation_deltas_merge_without_losing_either() {
        use rustbgpd_transport::ValidationDelta::{Aspa, Rpki};

        let newest = vrp_table(65_000, 1);
        let newer = Rpki(Some((Arc::from([vrp(25)]), Arc::downgrade(&newest))));
        let Rpki(Some((merged, table))) = merge_validation_deltas(rpki_delta(&[vrp(24)]), newer, 2)
        else {
            panic!("two concrete VRP deltas merge into one");
        };
        assert!(
            table.ptr_eq(&Arc::downgrade(&newest)),
            "it leads to the newer table"
        );
        assert_eq!(
            merged
                .iter()
                .cloned()
                .collect::<std::collections::HashSet<_>>(),
            std::collections::HashSet::from([vrp(24), vrp(25)])
        );
        let Aspa(Some((merged, _))) = merge_validation_deltas(asns(2), asns(3), 2) else {
            panic!("two concrete ASPA deltas merge into one");
        };
        assert_eq!(
            merged.iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([2, 3])
        );
        assert!(matches!(
            merge_validation_deltas(rpki_delta(&[vrp(24)]), Rpki(None), usize::MAX),
            Rpki(None)
        ));
        assert!(matches!(
            merge_validation_deltas(Rpki(None), rpki_delta(&[vrp(24)]), usize::MAX),
            Rpki(None)
        ));
        for (older, newer) in [(Aspa(None), asns(2)), (asns(2), Aspa(None))] {
            assert!(matches!(
                merge_validation_deltas(older, newer, usize::MAX),
                Aspa(None)
            ));
        }
    }

    /// A pass that failed or was dropped must not hold back the changes that
    /// waited for it: they would keep a stale validation state.
    #[tokio::test]
    async fn a_failed_revalidation_pass_releases_the_waiting_delta() {
        use futures::FutureExt as _;

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let mut queue = ValidationRefreshQueue::new(peer_mgr_tx);
        let mut sent = |expected: u8| {
            let Ok(PeerManagerCommand::SoftResetImportValidationDependents {
                delta: rustbgpd_transport::ValidationDelta::Rpki(Some((vrps, _))),
                reply,
            }) = peer_mgr_rx.try_recv()
            else {
                panic!("the /{expected} delta reaches the peer manager");
            };
            assert_eq!(vrps.to_vec(), vec![vrp(expected)]);
            reply
        };
        queue.push(rpki_delta(&[vrp(24)]), usize::MAX).await;
        for (running, waiting, failed) in [(24, 25, true), (25, 26, false)] {
            let reply = sent(running);
            queue.push(rpki_delta(&[vrp(waiting)]), usize::MAX).await;
            if failed {
                reply.send(Err("refresh failed".to_string())).unwrap();
            } else {
                drop(reply);
            }
            let outcome = queue.finished().await;
            assert!(queue.complete(outcome).now_or_never().is_some());
        }
        sent(26);
    }

    /// A session-side delta merged past the size of the table it leads to
    /// becomes a full re-evaluation, as the forwarder's merge does: the
    /// pending delta never grows beyond one table.
    #[tokio::test]
    async fn a_merged_session_delta_larger_than_the_table_is_a_full_reevaluation() {
        use futures::FutureExt as _;
        use rustbgpd_transport::ValidationDelta::{Aspa, Rpki};

        assert!(matches!(
            merge_validation_deltas(rpki_delta(&[vrp(24)]), rpki_delta(&[vrp(25)]), 1),
            Rpki(None)
        ));
        assert!(matches!(
            merge_validation_deltas(asns(2), asns(3), 1,),
            Aspa(None)
        ));

        // Through the queue: while a pass is in flight, deltas pushed for a
        // one-entry table merge into a full re-evaluation.
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let mut queue = ValidationRefreshQueue::new(peer_mgr_tx);
        for len in [24, 25, 26] {
            assert!(
                queue
                    .push(rpki_delta(&[vrp(len)]), 1)
                    .now_or_never()
                    .is_some()
            );
        }
        let Ok(PeerManagerCommand::SoftResetImportValidationDependents { reply, .. }) =
            peer_mgr_rx.try_recv()
        else {
            panic!("the first delta reaches the peer manager");
        };
        reply.send(Ok(())).unwrap();
        let outcome = queue.finished().await;
        assert!(queue.complete(outcome).now_or_never().is_some());
        let Ok(PeerManagerCommand::SoftResetImportValidationDependents { delta, .. }) =
            peer_mgr_rx.try_recv()
        else {
            panic!("the merged delta follows");
        };
        assert!(matches!(delta, Rpki(None)), "{delta:?}");
    }

    fn vrp_update(
        table: &Arc<rustbgpd_rpki::VrpTable>,
        delta: Option<&[u8]>,
    ) -> rustbgpd_rpki::RpkiTableUpdate {
        rustbgpd_rpki::RpkiTableUpdate::new(
            Arc::clone(table),
            delta.map(|lens| lens.iter().map(|&len| vrp(len)).collect()),
        )
    }

    fn delta_lens(update: &rustbgpd_rpki::RpkiTableUpdate) -> Option<BTreeSet<u8>> {
        update
            .delta
            .as_ref()
            .map(|delta| delta.iter().map(|entry| entry.prefix_len).collect())
    }

    /// Two VRP table updates merge into the newer table with the union of
    /// their deltas. A full re-evaluation on either side wins, and so does
    /// a union larger than the newer table.
    #[test]
    fn vrp_table_updates_merge_into_the_newer_table() {
        let older = vrp_table(65_000, 4);
        let newer = vrp_table(65_001, 2);

        let merged = merge_vrp_table_updates(
            Some(vrp_update(&older, Some(&[24]))),
            vrp_update(&newer, Some(&[24, 25])),
        );
        assert!(Arc::ptr_eq(&merged.table, &newer), "the newer table");
        assert_eq!(delta_lens(&merged), Some(BTreeSet::from([24, 25])));

        for (first, second) in [(None, Some(&[24][..])), (Some(&[24][..]), None)] {
            let merged = merge_vrp_table_updates(
                Some(vrp_update(&older, first)),
                vrp_update(&newer, second),
            );
            assert!(Arc::ptr_eq(&merged.table, &newer));
            assert_eq!(delta_lens(&merged), None, "a full re-evaluation wins");
        }

        // Three distinct entries against a two-entry newer table.
        let merged = merge_vrp_table_updates(
            Some(vrp_update(&older, Some(&[24, 25]))),
            vrp_update(&newer, Some(&[26])),
        );
        assert!(Arc::ptr_eq(&merged.table, &newer));
        assert_eq!(delta_lens(&merged), None, "a union larger than the table");

        // Nothing pending: the update's own delta is kept, unless the table
        // shrank below it.
        let alone = merge_vrp_table_updates(None, vrp_update(&newer, Some(&[24])));
        assert_eq!(delta_lens(&alone), Some(BTreeSet::from([24])));
        let shrunk = merge_vrp_table_updates(None, vrp_update(&newer, Some(&[24, 25, 26])));
        assert!(Arc::ptr_eq(&shrunk.table, &newer));
        assert_eq!(delta_lens(&shrunk), None, "a delta larger than its table");
    }

    fn aspa_update(
        table: &Arc<rustbgpd_rpki::AspaTable>,
        changed: Option<&[u32]>,
    ) -> rustbgpd_rpki::AspaTableUpdate {
        rustbgpd_rpki::AspaTableUpdate::new(
            Arc::clone(table),
            changed.map(|asns| asns.iter().copied().collect()),
        )
    }

    fn aspa_table(customers: std::ops::Range<u32>) -> Arc<rustbgpd_rpki::AspaTable> {
        Arc::new(rustbgpd_rpki::AspaTable::new(
            customers
                .map(|customer_asn| rustbgpd_rpki::AspaRecord {
                    customer_asn,
                    provider_asns: vec![64_500],
                })
                .collect(),
        ))
    }

    /// ASPA table updates merge the same way: the newer table, the union of
    /// the changed customers, and a full re-evaluation when either side asks
    /// for one or the union outgrows the newer table.
    #[test]
    fn aspa_table_updates_merge_into_the_newer_table() {
        let changed = |update: &rustbgpd_rpki::AspaTableUpdate| {
            update
                .changed_customer_asns
                .as_ref()
                .map(|asns| asns.iter().copied().collect::<BTreeSet<_>>())
        };
        let older = aspa_table(1..5);
        let newer = aspa_table(1..3);

        let merged = merge_aspa_table_updates(
            Some(aspa_update(&older, Some(&[1]))),
            aspa_update(&newer, Some(&[1, 2])),
        );
        assert!(Arc::ptr_eq(&merged.table, &newer), "the newer table");
        assert_eq!(changed(&merged), Some(BTreeSet::from([1, 2])));

        for (first, second) in [(None, Some(&[1][..])), (Some(&[1][..]), None)] {
            let merged = merge_aspa_table_updates(
                Some(aspa_update(&older, first)),
                aspa_update(&newer, second),
            );
            assert!(Arc::ptr_eq(&merged.table, &newer));
            assert_eq!(changed(&merged), None, "a full re-evaluation wins");
        }

        // Three changed customers against a two-record newer table.
        let merged = merge_aspa_table_updates(
            Some(aspa_update(&older, Some(&[1, 2]))),
            aspa_update(&newer, Some(&[3])),
        );
        assert!(Arc::ptr_eq(&merged.table, &newer));
        assert_eq!(changed(&merged), None, "a union larger than the table");

        // Nothing pending: the update's own changes are kept, unless the
        // table shrank below them.
        let alone = merge_aspa_table_updates(None, aspa_update(&newer, Some(&[1])));
        assert_eq!(changed(&alone), Some(BTreeSet::from([1])));
        let shrunk = merge_aspa_table_updates(None, aspa_update(&newer, Some(&[1, 2, 3])));
        assert!(Arc::ptr_eq(&shrunk.table, &newer));
        assert_eq!(changed(&shrunk), None, "changes larger than their table");
    }

    /// A VRP that changes again and again while a pass is in flight is
    /// carried once in the merged delta: every copy would cost each
    /// dependent session another re-evaluation of the VRP's routes.
    #[tokio::test]
    async fn a_repeatedly_changed_vrp_is_merged_once() {
        use futures::FutureExt as _;

        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let mut queue = ValidationRefreshQueue::new(peer_mgr_tx);
        for _ in 0..6 {
            assert!(
                queue
                    .push(rpki_delta(&[vrp(24)]), usize::MAX)
                    .now_or_never()
                    .is_some()
            );
        }
        let Ok(PeerManagerCommand::SoftResetImportValidationDependents { reply, .. }) =
            peer_mgr_rx.try_recv()
        else {
            panic!("the first delta reaches the peer manager");
        };
        reply.send(Ok(())).unwrap();
        let outcome = queue.finished().await;
        assert!(queue.complete(outcome).now_or_never().is_some());
        let Ok(PeerManagerCommand::SoftResetImportValidationDependents {
            delta: rustbgpd_transport::ValidationDelta::Rpki(Some((merged, _))),
            ..
        }) = peer_mgr_rx.try_recv()
        else {
            panic!("the merged delta follows");
        };
        assert_eq!(merged.to_vec(), vec![vrp(24)], "one copy of the VRP");
    }

    /// The forwarding loop sends each table update the RIB is ready for and,
    /// when the pass in flight ends, the deltas that waited for it as one.
    /// Every wait is bounded under paused time, so a loop that never sends
    /// something fails at once instead of hanging.
    #[tokio::test(start_paused = true)]
    async fn validation_forwarder_sends_the_merged_delta_when_the_pass_ends() {
        async fn next<T>(receiver: &mut mpsc::Receiver<T>) -> Option<T> {
            tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .ok()
                .flatten()
        }

        let (updates_tx, updates_rx) = mpsc::channel(8);
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let forwarder = tokio::spawn(forward_validation_cache(
            updates_rx,
            rib_tx,
            peer_mgr_tx,
            |_, newer| newer,
            // `PeerDown` carries no admission permit, so none is held.
            |(peer, delta): (PeerId, rustbgpd_transport::ValidationDelta), _admission| {
                (
                    RibUpdate::PeerDown {
                        peer,
                        session_id: 0,
                    },
                    [Some((delta, usize::MAX)), None],
                )
            },
            Clone::clone,
            || {},
        ));
        let peer = |last| {
            PeerId::from_addr(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                192, 0, 2, last,
            )))
        };
        // One at a time, so none is coalesced with the next.
        for (index, entry) in [24, 25, 26].into_iter().enumerate() {
            let index = u8::try_from(index).unwrap();
            updates_tx
                .send((peer(index), rpki_delta(&[vrp(entry)])))
                .await
                .unwrap();
            let Some(RibUpdate::PeerDown { peer: sent, .. }) = next(&mut rib_rx).await else {
                panic!("each table update reaches the RIB");
            };
            assert_eq!(sent, peer(index), "in arrival order");
        }
        let Some(PeerManagerCommand::SoftResetImportValidationDependents {
            delta: rustbgpd_transport::ValidationDelta::Rpki(Some((first, _))),
            reply,
        }) = next(&mut peer_mgr_rx).await
        else {
            panic!("the first delta reaches the peer manager");
        };
        assert_eq!(first.to_vec(), vec![vrp(24)]);
        assert!(peer_mgr_rx.try_recv().is_err(), "one pass in flight");

        reply.send(Ok(())).unwrap();
        let Some(PeerManagerCommand::SoftResetImportValidationDependents {
            delta: rustbgpd_transport::ValidationDelta::Rpki(Some((merged, _))),
            reply,
        }) = next(&mut peer_mgr_rx).await
        else {
            panic!("the deltas that waited follow when the pass ends");
        };
        assert_eq!(
            merged
                .iter()
                .cloned()
                .collect::<std::collections::HashSet<_>>(),
            std::collections::HashSet::from([vrp(25), vrp(26)])
        );
        reply.send(Ok(())).unwrap();
        drop(updates_tx);
        tokio::time::timeout(Duration::from_secs(1), forwarder)
            .await
            .expect("the forwarder ends when its channel closes")
            .unwrap();
    }

    /// A distinct VRP table of `size` entries, all from AS `asn`.
    fn vrp_table(asn: u32, size: u16) -> Arc<rustbgpd_rpki::VrpTable> {
        Arc::new(rustbgpd_rpki::VrpTable::new(
            (0..size)
                .map(|index| {
                    let [high, low] = index.to_be_bytes();
                    rustbgpd_rpki::VrpEntry {
                        prefix: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, high, low, 0)),
                        prefix_len: 24,
                        max_len: 24,
                        origin_asn: asn,
                    }
                })
                .collect(),
        ))
    }

    /// The VRP half of a forwarded RIB update.
    fn vrps_of(update: RibUpdate) -> rustbgpd_rpki::RpkiTableUpdate {
        let RibUpdate::ValidationTables { update, .. } = update else {
            panic!("expected a validation table update");
        };
        update.vrps.expect("a VRP table")
    }

    /// The daemon's validation forwarder behind the one-slot channel from the
    /// manager. The peer manager never answers.
    fn spawn_vrp_forwarder(
        rib_capacity: usize,
    ) -> (
        mpsc::Sender<rustbgpd_rpki::ValidationTableUpdate>,
        mpsc::Receiver<RibUpdate>,
        mpsc::Receiver<PeerManagerCommand>,
    ) {
        let (updates_tx, rib_rx, peer_mgr_rx, _restarts) =
            spawn_vrp_forwarder_panicking_on(rib_capacity, None, false);
        (updates_tx, rib_rx, peer_mgr_rx)
    }

    /// [`spawn_vrp_forwarder`] whose `panic_on`-th forwarded table panics,
    /// with the count of panics the forwarder recovered from.
    fn spawn_vrp_forwarder_panicking_on(
        rib_capacity: usize,
        panic_on: Option<usize>,
        panic_on_restart: bool,
    ) -> (
        mpsc::Sender<rustbgpd_rpki::ValidationTableUpdate>,
        mpsc::Receiver<RibUpdate>,
        mpsc::Receiver<PeerManagerCommand>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (updates_tx, updates_rx) = mpsc::channel(1);
        let (rib_tx, rib_rx) = mpsc::channel(rib_capacity);
        let (peer_mgr_tx, peer_mgr_rx) = mpsc::channel(8);
        let restarts = Arc::new(AtomicUsize::new(0));
        let restart_count = Arc::clone(&restarts);
        let (snapshot_tx, _) =
            tokio::sync::watch::channel(rustbgpd_rpki::ValidationSnapshot::default());
        tokio::spawn(forward_validation_tables(
            updates_rx,
            rib_tx,
            peer_mgr_tx,
            snapshot_tx,
            panic_on,
            move || {
                restart_count.fetch_add(1, Ordering::SeqCst);
                assert!(!panic_on_restart, "injected restart observer panic");
            },
        ));
        (updates_tx, rib_rx, peer_mgr_rx, restarts)
    }

    /// A panic while a table is being forwarded does not end the forwarder
    /// or lose the table: after the first restart backoff the latest table
    /// is forwarded again as a full re-evaluation, because what the RIB last
    /// applied is unknown, and later updates are forwarded as before.
    #[tokio::test(start_paused = true)]
    async fn forwarder_panic_forwards_the_latest_table_again_in_full_after_the_backoff() {
        async fn next_table(
            rib_rx: &mut mpsc::Receiver<RibUpdate>,
        ) -> (
            Arc<rustbgpd_rpki::VrpTable>,
            Option<Vec<rustbgpd_rpki::VrpEntry>>,
        ) {
            let update = tokio::time::timeout(Duration::from_secs(60), rib_rx.recv())
                .await
                .expect("the forwarder forwards a table")
                .expect("the forwarder is running");
            // Dropping the update returns its admission permit.
            let update = vrps_of(update);
            (update.table, update.delta)
        }
        let delta = || Some(vec![vrp(24)]);

        let (updates_tx, mut rib_rx, _peer_mgr_rx, restarts) =
            spawn_vrp_forwarder_panicking_on(8, Some(2), false);
        let first = vrp_table(65_001, 2);
        let table = Arc::clone(&first);
        updates_tx
            .send(rustbgpd_rpki::RpkiTableUpdate::new(table, None).into())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&next_table(&mut rib_rx).await.0, &first));

        let second = vrp_table(65_002, 2);
        let update = rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&second), delta());
        updates_tx.send(update.into()).await.unwrap();
        let lost_at = tokio::time::Instant::now();
        let (table, forwarded_delta) = next_table(&mut rib_rx).await;
        assert_eq!(
            lost_at.elapsed(),
            rustbgpd_api::restart::RESTART_BACKOFF_INITIAL
        );
        assert!(Arc::ptr_eq(&table, &second));
        assert_eq!(forwarded_delta, None, "forwarded again as a full table");
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 1);

        let third = vrp_table(65_003, 2);
        let update = rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&third), delta());
        updates_tx.send(update.into()).await.unwrap();
        let (table, forwarded_delta) = next_table(&mut rib_rx).await;
        assert!(Arc::ptr_eq(&table, &third));
        assert_eq!(forwarded_delta, delta());
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    fn both_tables(size: u16) -> rustbgpd_rpki::ValidationTableUpdate {
        rustbgpd_rpki::ValidationTableUpdate::new(
            Some(vrp_update(&vrp_table(65_000, size), Some(&[24]))),
            Some(aspa_update(&aspa_table(1..u32::from(size) + 1), Some(&[1]))),
        )
    }

    /// An update that changes one table keeps what an older one, still
    /// waiting, changed in the other.
    #[test]
    fn a_merged_update_keeps_the_table_the_newer_one_left_alone() {
        let older = both_tables(3);
        let (vrps, aspas) = (older.vrps.clone().unwrap(), older.aspas.clone().unwrap());

        let newer = aspa_table(1..5);
        let merged = merge_validation_table_updates(
            Some(older.clone()),
            aspa_update(&newer, Some(&[2])).into(),
        );
        let (kept, changed) = (merged.vrps.unwrap(), merged.aspas.unwrap());
        assert!(Arc::ptr_eq(&kept.table, &vrps.table));
        assert_eq!(delta_lens(&kept), Some(BTreeSet::from([24])));
        assert!(Arc::ptr_eq(&changed.table, &newer));
        assert_eq!(changed.changed_customer_asns.unwrap().len(), 2);

        let newer = vrp_table(65_001, 3);
        let merged =
            merge_validation_table_updates(Some(older), vrp_update(&newer, Some(&[25])).into());
        let (changed, kept) = (merged.vrps.unwrap(), merged.aspas.unwrap());
        assert!(Arc::ptr_eq(&kept.table, &aspas.table));
        assert_eq!(kept.changed_customer_asns.unwrap().len(), 1);
        assert!(Arc::ptr_eq(&changed.table, &newer));
        assert_eq!(delta_lens(&changed), Some(BTreeSet::from([24, 25])));
    }

    /// The RIB gets what one update changes in one message, the sessions get
    /// one pass per table, and whoever reads the snapshot at any moment sees
    /// both tables of an update or neither.
    #[tokio::test]
    async fn no_reader_sees_half_of_an_update() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (updates_tx, updates_rx) = mpsc::channel(1);
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        let (peer_mgr_tx, mut peer_mgr_rx) = mpsc::channel(8);
        let (snapshot_tx, snapshot_rx) =
            tokio::sync::watch::channel(rustbgpd_rpki::ValidationSnapshot::default());
        let forwarder = tokio::spawn(forward_validation_tables(
            updates_rx,
            rib_tx,
            peer_mgr_tx,
            snapshot_tx,
            None,
            || {},
        ));
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let watched = snapshot_rx.clone();
        let reader = std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let snapshot = watched.borrow().clone();
                assert_eq!(
                    snapshot.vrp_table.map(|table| table.len()),
                    snapshot.aspa_table.map(|table| table.len()),
                    "half of an update"
                );
            }
        });
        for round in 0..2000 {
            let update = both_tables(1 + round % 2);
            updates_tx.send(update.clone()).await.unwrap();
            let Some(RibUpdate::ValidationTables { update: sent, .. }) = rib_rx.recv().await else {
                panic!("a validation table update");
            };
            let (vrps, aspas) = (sent.vrps.unwrap(), sent.aspas.unwrap());
            assert!(Arc::ptr_eq(&vrps.table, &update.vrps.unwrap().table));
            assert!(Arc::ptr_eq(&aspas.table, &update.aspas.unwrap().table));
        }
        done.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        let mut passes = Vec::new();
        while let Ok(PeerManagerCommand::SoftResetImportValidationDependents { delta, reply }) =
            peer_mgr_rx.try_recv()
        {
            // The first table re-evaluates everything.
            passes.push(match delta {
                rustbgpd_transport::ValidationDelta::Rpki(None) => "vrps",
                rustbgpd_transport::ValidationDelta::Aspa(None) => "aspas",
                other => panic!("a full pass: {other:?}"),
            });
            // Unanswered: the later deltas wait for this pass.
            std::mem::forget(reply);
        }
        assert_eq!(passes, ["vrps", "aspas"]);
        forwarder.abort();
    }

    /// A panic while an update of one table is forwarded redelivers the
    /// latest table of both kinds: what the RIB last applied is unknown. An
    /// update of one table during the backoff keeps the other's latest.
    #[tokio::test(start_paused = true)]
    async fn forwarder_panic_forwards_both_latest_tables_again() {
        for during_backoff in [false, true] {
            let (updates_tx, mut rib_rx, _peer_mgr_rx, restarts) =
                spawn_vrp_forwarder_panicking_on(8, Some(2), false);
            let first = both_tables(3);
            updates_tx.send(first.clone()).await.unwrap();
            vrps_of(rib_rx.recv().await.unwrap());

            let mut newest = aspa_table(1..5);
            let update = aspa_update(&newest, Some(&[4]));
            updates_tx.send(update.into()).await.unwrap();
            if during_backoff {
                // Paused time cannot end the backoff while this task yields.
                while restarts.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                newest = aspa_table(1..6);
                let update = aspa_update(&newest, Some(&[5]));
                updates_tx.send(update.into()).await.unwrap();
            }
            let Some(RibUpdate::ValidationTables { update, .. }) = rib_rx.recv().await else {
                panic!("a validation table update");
            };
            let vrps = update.vrps.expect("the VRP table from before the panic");
            let aspas = update.aspas.unwrap();
            assert!(Arc::ptr_eq(&vrps.table, &first.vrps.unwrap().table));
            assert!(Arc::ptr_eq(&aspas.table, &newest));
            assert!(vrps.delta.is_none() && aspas.changed_customer_asns.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn forwarder_restart_observer_panic_does_not_interrupt_redelivery() {
        let (updates, mut rib_rx, _peer_mgr_rx, restarts) =
            spawn_vrp_forwarder_panicking_on(1, Some(1), true);
        let table = vrp_table(65_001, 2);
        updates
            .send(
                rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&table), Some(vec![vrp(24)])).into(),
            )
            .await
            .unwrap();
        let recovered = tokio::time::timeout(Duration::from_secs(1), rib_rx.recv())
            .await
            .expect("redelivery after backoff")
            .expect("forwarder remains running");
        let received = vrps_of(recovered);
        assert!(Arc::ptr_eq(&table, &received.table));
        assert_eq!(received.delta, None);
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FullCallbackFault {
        Receive,
        Backoff,
        Redelivery,
    }

    async fn assert_full_callback_fault_ends_forwarder(boundary: FullCallbackFault) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (updates_tx, updates_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (restarted_tx, mut restarted_rx) = mpsc::unbounded_channel();
        let full_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&full_calls);
        let task = tokio::spawn(forward_validation_cache(
            updates_rx,
            rib_tx,
            peer_tx,
            |_, newer: u8| newer,
            |_, _| panic!("injected forwarding panic"),
            move |update| {
                let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
                assert!(
                    !(boundary == FullCallbackFault::Receive
                        || (boundary == FullCallbackFault::Backoff && *update == 2)
                        || (boundary == FullCallbackFault::Redelivery && call == 2)),
                    "injected full callback panic"
                );
                *update
            },
            move || {
                let _ = restarted_tx.send(());
            },
        ));
        updates_tx.send(1).await.unwrap();
        if boundary == FullCallbackFault::Backoff {
            restarted_rx
                .recv()
                .await
                .expect("forwarding entered backoff");
            updates_tx.send(2).await.unwrap();
        }
        let error = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("a broken full-table reconstruction ends the task")
            .unwrap_err();
        assert!(error.is_panic());
        assert_eq!(
            full_calls.load(Ordering::SeqCst),
            if boundary == FullCallbackFault::Receive {
                1
            } else {
                2
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn full_callback_panic_on_receive_ends_the_forwarder() {
        assert_full_callback_fault_ends_forwarder(FullCallbackFault::Receive).await;
    }

    #[tokio::test(start_paused = true)]
    async fn full_callback_panic_during_backoff_ends_the_forwarder() {
        assert_full_callback_fault_ends_forwarder(FullCallbackFault::Backoff).await;
    }

    #[tokio::test(start_paused = true)]
    async fn full_callback_panic_at_redelivery_ends_the_forwarder() {
        assert_full_callback_fault_ends_forwarder(FullCallbackFault::Redelivery).await;
    }

    /// A RIB that stops reading does not make the forwarder queue one whole
    /// VRP table per update. With room for 64 messages in the RIB mailbox,
    /// 20 distinct 1000-entry tables leave only two alive: the one queued for
    /// the RIB and the newest, pending. The others are freed as they are
    /// superseded, and the manager never waits on the forwarder.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_rib_holds_two_vrp_tables_however_many_arrive() {
        const TABLES: u32 = 20;
        const SIZE: u16 = 1000;
        let (updates_tx, _rib_rx, _peer_mgr_rx) = spawn_vrp_forwarder(64);
        let mut sent = Vec::new();
        for asn in 0..TABLES {
            let table = vrp_table(65_000 + asn, SIZE);
            sent.push(Arc::downgrade(&table));
            tokio::time::timeout(
                Duration::from_secs(1),
                updates_tx.send(rustbgpd_rpki::RpkiTableUpdate::new(table, None).into()),
            )
            .await
            .expect("the forwarder keeps taking updates while the RIB is stalled")
            .unwrap();
        }
        // Let the forwarder take the last update off the channel.
        tokio::time::sleep(Duration::from_millis(1)).await;
        let live: Vec<usize> = sent
            .iter()
            .enumerate()
            .filter_map(|(index, table)| table.upgrade().map(|_| index))
            .collect();
        let live_records: usize = sent
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .map(|table| table.len())
            .sum();
        assert_eq!(
            live,
            vec![0, usize::try_from(TABLES).unwrap() - 1],
            "only the table queued for the RIB and the newest are alive \
             ({live_records} live VRP records, {SIZE} per table)"
        );
    }

    /// Once the RIB applies the queued table, it gets the newest one, with a
    /// delta covering every update it skipped, or a full re-evaluation when
    /// any of them asked for one. The first table always reaches the RIB as
    /// sent, so its first-table full re-evaluation is never merged away.
    #[tokio::test(start_paused = true)]
    async fn the_rib_gets_the_newest_vrp_table_with_the_skipped_deltas() {
        type Applied = (
            Arc<rustbgpd_rpki::VrpTable>,
            Option<BTreeSet<u8>>,
            tokio::sync::OwnedSemaphorePermit,
        );
        async fn next(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Applied {
            let update = tokio::time::timeout(Duration::from_secs(1), rib_rx.recv())
                .await
                .expect("the RIB gets an update")
                .expect("the forwarder is running");
            let RibUpdate::ValidationTables {
                update:
                    rustbgpd_rpki::ValidationTableUpdate {
                        vrps: Some(rustbgpd_rpki::RpkiTableUpdate { table, delta, .. }),
                        aspas: None,
                        ..
                    },
                admission: Some(admission),
            } = update
            else {
                panic!("a VRP table update with its permit");
            };
            let delta = delta.map(|delta| delta.iter().map(|entry| entry.prefix_len).collect());
            (table, delta, admission)
        }
        async fn settle(rib_rx: &mut mpsc::Receiver<RibUpdate>) {
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(rib_rx.try_recv().is_err(), "one table queued at a time");
        }
        let update = |table: &Arc<rustbgpd_rpki::VrpTable>, delta: Option<&[u8]>| {
            rustbgpd_rpki::RpkiTableUpdate::new(
                Arc::clone(table),
                delta.map(|lens| lens.iter().map(|&len| vrp(len)).collect()),
            )
            .into()
        };
        let (updates_tx, mut rib_rx, _peer_mgr_rx) = spawn_vrp_forwarder(64);
        let tables: Vec<_> = (0..7).map(|asn| vrp_table(65_000 + asn, 4)).collect();

        updates_tx.send(update(&tables[0], None)).await.unwrap();
        let (table, delta, admission) = next(&mut rib_rx).await;
        assert!(Arc::ptr_eq(&table, &tables[0]), "the first table, as sent");
        assert_eq!(delta, None);

        // While the first is unapplied, three concrete deltas coalesce.
        for (index, len) in [(1, 24), (2, 25), (3, 24)] {
            updates_tx
                .send(update(&tables[index], Some(&[len])))
                .await
                .unwrap();
        }
        settle(&mut rib_rx).await;
        drop(admission);
        let (table, delta, admission) = next(&mut rib_rx).await;
        assert!(Arc::ptr_eq(&table, &tables[3]), "the newest table");
        assert_eq!(
            delta,
            Some(BTreeSet::from([24, 25])),
            "every skipped change, once"
        );

        // A full re-evaluation in the middle wins over the deltas around it.
        for (index, delta) in [(4, Some(&[26][..])), (5, None), (6, Some(&[27][..]))] {
            updates_tx
                .send(update(&tables[index], delta))
                .await
                .unwrap();
        }
        settle(&mut rib_rx).await;
        drop(admission);
        let (table, delta, _admission) = next(&mut rib_rx).await;
        assert!(Arc::ptr_eq(&table, &tables[6]));
        assert_eq!(delta, None, "a skipped full re-evaluation is kept");
        settle(&mut rib_rx).await;
    }

    /// A table that shrank, with a delta larger than the table itself, is
    /// forwarded as a full re-evaluation even when nothing is waiting to merge
    /// with it: no forwarded change list outgrows its table.
    #[tokio::test(start_paused = true)]
    async fn a_shrinking_vrp_table_is_forwarded_as_a_full_reevaluation() {
        let (updates_tx, mut rib_rx, mut peer_mgr_rx) = spawn_vrp_forwarder(64);
        // The first table always re-evaluates everything; get past it.
        let first = rustbgpd_rpki::RpkiTableUpdate::new(vrp_table(65_000, 1000), None);
        updates_tx.send(first.into()).await.unwrap();
        vrps_of(rib_rx.recv().await.unwrap());
        let Some(PeerManagerCommand::SoftResetImportValidationDependents { reply, .. }) =
            peer_mgr_rx.recv().await
        else {
            panic!("a revalidation pass");
        };
        reply.send(Ok(())).unwrap();
        // 999 of 1000 VRPs withdrawn: a one-entry table, a 999-entry delta.
        let withdrawn: Vec<_> = (0..999u16)
            .map(|index| {
                let [high, low] = index.to_be_bytes();
                rustbgpd_rpki::VrpEntry {
                    prefix: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, high, low, 0)),
                    prefix_len: 24,
                    max_len: 24,
                    origin_asn: 65_000,
                }
            })
            .collect();
        updates_tx
            .send(rustbgpd_rpki::RpkiTableUpdate::new(vrp_table(65_001, 1), Some(withdrawn)).into())
            .await
            .unwrap();
        let update = tokio::time::timeout(Duration::from_secs(1), rib_rx.recv())
            .await
            .expect("the RIB gets the update")
            .unwrap();
        assert_eq!(
            vrps_of(update).delta.map(|delta| delta.len()),
            None,
            "the RIB rescans fully"
        );
        let Some(PeerManagerCommand::SoftResetImportValidationDependents { delta, .. }) =
            tokio::time::timeout(Duration::from_secs(1), peer_mgr_rx.recv())
                .await
                .expect("a revalidation pass")
        else {
            panic!("a revalidation pass");
        };
        assert!(
            matches!(delta, rustbgpd_transport::ValidationDelta::Rpki(None)),
            "sessions re-evaluate fully: {delta:?}"
        );
    }

    /// The forwarder caps the sessions' merged delta at the size of the
    /// table it forwards: deltas that wait behind a pass for a one-entry
    /// table reach the peer manager as one full re-evaluation.
    #[tokio::test(start_paused = true)]
    async fn the_forwarder_caps_the_session_delta_at_the_table_size() {
        async fn applied(rib_rx: &mut mpsc::Receiver<RibUpdate>) {
            let update = tokio::time::timeout(Duration::from_secs(1), rib_rx.recv())
                .await
                .expect("the RIB gets an update")
                .expect("the forwarder is running");
            vrps_of(update);
        }
        async fn pass(
            peer_mgr_rx: &mut mpsc::Receiver<PeerManagerCommand>,
        ) -> (
            rustbgpd_transport::ValidationDelta,
            oneshot::Sender<Result<(), String>>,
        ) {
            let Some(PeerManagerCommand::SoftResetImportValidationDependents { delta, reply }) =
                tokio::time::timeout(Duration::from_secs(1), peer_mgr_rx.recv())
                    .await
                    .expect("a revalidation pass")
            else {
                panic!("a revalidation pass");
            };
            (delta, reply)
        }
        let (updates_tx, mut rib_rx, mut peer_mgr_rx) = spawn_vrp_forwarder(64);
        let table = vrp_table(65_000, 1);
        // The first table re-evaluates everything, so a second change waits.
        for len in [23, 24, 25, 26] {
            updates_tx
                .send(
                    rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&table), Some(vec![vrp(len)]))
                        .into(),
                )
                .await
                .unwrap();
            // Applied at once, so each update reaches the sessions' queue.
            applied(&mut rib_rx).await;
        }
        let (_first, reply) = pass(&mut peer_mgr_rx).await;
        reply.send(Ok(())).unwrap();
        let (merged, _reply) = pass(&mut peer_mgr_rx).await;
        assert!(
            matches!(merged, rustbgpd_transport::ValidationDelta::Rpki(None)),
            "three waiting changes against a one-entry table: {merged:?}"
        );
    }

    fn ip_vrf_definitions(
        configured: &[(rustbgpd_evpn::IpVrfId, &str)],
    ) -> std::sync::Arc<rustbgpd_evpn::ip_vrf::IpVrfTable> {
        let mut table = rustbgpd_evpn::ip_vrf::IpVrfTable::new();
        for (index, (vrf_id, name)) in configured.iter().enumerate() {
            table
                .insert(
                    rustbgpd_evpn::ip_vrf::IpVrf::new(
                        (*name).to_string(),
                        *vrf_id,
                        "65000:1".parse().unwrap(),
                        vec!["65000:1".parse().unwrap()],
                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                        rustbgpd_wire::MacAddress::new([2, 0, 0, 0, 0, 0x10]),
                        format!("vrf{name}"),
                        format!("l3vxlan{name}"),
                        u32::try_from(100 + index).unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        std::sync::Arc::new(table)
    }

    fn ip_vrf_report(
        status: Vec<(rustbgpd_evpn::IpVrfId, &str)>,
        configured: &[(rustbgpd_evpn::IpVrfId, &str)],
        observed: &[(rustbgpd_evpn::IpVrfId, usize)],
        installed: &[(rustbgpd_evpn::IpVrfId, u32)],
        filtered: &[(
            rustbgpd_evpn::IpVrfId,
            rustbgpd_evpn::ip_vrf::RouteFilterReason,
        )],
    ) -> rustbgpd_evpn::DataplaneReport {
        let mut dump = rustbgpd_evpn::ip_vrf::IpVrfRouteDump::default();
        for &(vrf_id, count) in observed {
            dump.observations.insert(
                vrf_id,
                (0..count)
                    .map(|_| rustbgpd_evpn::ip_vrf::LocalIpRouteObservation {
                        vrf_id,
                        prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(
                            rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
                        ),
                        source: rustbgpd_evpn::ip_vrf::RouteSource::Connected,
                        via: None,
                        metric: 0,
                    })
                    .collect(),
            );
        }
        for &(vrf_id, reason) in filtered {
            dump.filter_counts.insert((vrf_id, reason), 1);
        }
        rustbgpd_evpn::DataplaneReport {
            intent_generation: 1,
            reconcile_generation: 1,
            instance_status: Vec::new(),
            instance_definitions: std::sync::Arc::new(rustbgpd_evpn::EvpnInstanceTable::default()),
            applied: Vec::new(),
            failed: Vec::new(),
            current_apply_failures: BTreeMap::new(),
            unscoped_apply_failures: rustbgpd_evpn::CurrentApplyFailureSummary::default(),
            bum_enforcement: Vec::new(),
            ip_vrf_definitions: ip_vrf_definitions(configured),
            ip_vrf_status: status
                .into_iter()
                .map(|(vrf_id, vrf_name)| rustbgpd_evpn::IpVrfDataplaneStatus {
                    vrf_id,
                    vrf_name: vrf_name.to_string(),
                    status: rustbgpd_evpn::ip_vrf::IpVrfStatus::NotReady {
                        reasons: Vec::new(),
                    },
                })
                .collect(),
            ip_vrf_routes: Some(dump),
            ip_vrf_installed_routes: installed.iter().copied().collect(),
            ip_vrf_install_drop_counts: BTreeMap::new(),
            fdb_nexthops: rustbgpd_evpn::FdbNexthopDataplaneStatus::default(),
            fdb_nhg_drift_counters: rustbgpd_evpn::FdbNhgDriftCounters::default(),
            l3_adoption_counters: rustbgpd_evpn::L3AdoptionCounters::default(),
            single_active_counters: rustbgpd_evpn::SingleActiveCounters::default(),
            foreign_state_counters: rustbgpd_evpn::ForeignStateCounters::default(),
            managed_netdevs: Vec::new(),
        }
    }

    #[test]
    fn api_drops_include_those_of_the_kernel_install() {
        let one = |vrf: &str, reason: &str, count| {
            BTreeMap::from([((vrf.to_string(), reason.to_string()), count)])
        };
        let rows = remote_ip_prefix_drops(
            &one("blue", "self_originated", 1),
            &one("blue", "router_mac_not_updated", 3),
        );
        let rows: Vec<_> = rows
            .iter()
            .map(|row| (row.vrf.as_str(), row.reason.as_str(), row.count))
            .collect();
        assert_eq!(
            rows,
            [
                ("blue", "self_originated", 1),
                ("blue", "router_mac_not_updated", 3)
            ]
        );
    }

    fn ip_vrf_metric(
        metrics: &BgpMetrics,
        family_name: &str,
        vrf: &str,
        reason: Option<&str>,
        counter: bool,
    ) -> Option<f64> {
        let family = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == family_name)?;
        family.get_metric().iter().find_map(|metric| {
            let labels = metric.get_label();
            let matches = |name: &str, value: &str| {
                labels
                    .iter()
                    .any(|label| label.name() == name && label.value() == value)
            };
            if !matches("vrf", vrf) {
                return None;
            }
            if let Some(reason) = reason
                && !matches("reason", reason)
            {
                return None;
            }
            Some(if counter {
                metric.get_counter().get_value()
            } else {
                metric.get_gauge().get_value()
            })
        })
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture walks add, delete and re-add across every IP-VRF gauge"
    )]
    fn ip_vrf_route_metrics_follow_live_names_and_remove_deleted_gauges() {
        let metrics = BgpMetrics::new();
        let mut previous = IpVrfMetricLabels::default();
        let id = rustbgpd_evpn::IpVrfId::new(5000).unwrap();
        let malformed = rustbgpd_evpn::ip_vrf::RouteFilterReason::Malformed;

        let add = ip_vrf_report(
            vec![(id, "blue")],
            &[(id, "blue")],
            &[(id, 2)],
            &[(id, 3)],
            &[(id, malformed)],
        );
        evpn_dataplane::record_ip_vrf_filter_metrics(&metrics, &add);
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &add);
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "blue", None, false),
            Some(2.0)
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_installed_routes",
                "blue",
                None,
                false
            ),
            Some(3.0)
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_observed_routes_filtered_total",
                "blue",
                Some("malformed"),
                true
            ),
            Some(1.0)
        );

        let delete = ip_vrf_report(Vec::new(), &[], &[], &[], &[]);
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &delete);
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "blue", None, false),
            None,
            "a deleted VRF's observed gauge is removed"
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_installed_routes",
                "blue",
                None,
                false
            ),
            None,
            "a deleted VRF's installed gauge is removed"
        );
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "5000", None, false),
            None,
            "no numeric fallback label"
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_observed_routes_filtered_total",
                "blue",
                Some("malformed"),
                true
            ),
            Some(1.0),
            "counters are not reset or removed"
        );

        let readd = ip_vrf_report(
            vec![(id, "green")],
            &[(id, "green")],
            &[(id, 1)],
            &[(id, 1)],
            &[(id, malformed)],
        );
        evpn_dataplane::record_ip_vrf_filter_metrics(&metrics, &readd);
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &readd);
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_observed_routes",
                "green",
                None,
                false
            ),
            Some(1.0)
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_installed_routes",
                "green",
                None,
                false
            ),
            Some(1.0)
        );
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "blue", None, false),
            None
        );
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "5000", None, false),
            None
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_observed_routes_filtered_total",
                "blue",
                Some("malformed"),
                true
            ),
            Some(1.0)
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_observed_routes_filtered_total",
                "green",
                Some("malformed"),
                true
            ),
            Some(1.0)
        );
    }

    #[test]
    fn ip_vrf_metrics_survive_an_unread_readiness_verdict() {
        let metrics = BgpMetrics::new();
        let mut previous = IpVrfMetricLabels::default();
        let id = rustbgpd_evpn::IpVrfId::new(5000).unwrap();
        let malformed = rustbgpd_evpn::ip_vrf::RouteFilterReason::Malformed;

        let first = ip_vrf_report(
            vec![(id, "blue")],
            &[(id, "blue")],
            &[(id, 2)],
            &[(id, 3)],
            &[(id, malformed)],
        );
        evpn_dataplane::record_ip_vrf_filter_metrics(&metrics, &first);
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &first);
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "blue", None, false),
            Some(2.0)
        );

        // The readiness read failed, so the status list is empty, but the
        // definition is still live and the route dump covered no rows.
        let unread = ip_vrf_report(
            Vec::new(),
            &[(id, "blue")],
            &[],
            &[(id, 4)],
            &[(id, malformed)],
        );
        evpn_dataplane::record_ip_vrf_filter_metrics(&metrics, &unread);
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &unread);
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "blue", None, false),
            Some(2.0),
            "an unread VRF keeps its last observed value"
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_installed_routes",
                "blue",
                None,
                false
            ),
            Some(4.0)
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_observed_routes_filtered_total",
                "blue",
                Some("malformed"),
                true
            ),
            Some(2.0),
            "the unread VRF's filtered delta is still counted"
        );

        let deleted = ip_vrf_report(Vec::new(), &[], &[], &[], &[]);
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &deleted);
        assert_eq!(
            ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", "blue", None, false),
            None
        );
        assert_eq!(
            ip_vrf_metric(
                &metrics,
                "evpn_ip_vrf_installed_routes",
                "blue",
                None,
                false
            ),
            None
        );
    }

    #[test]
    fn ip_vrf_gauges_are_pruned_when_the_route_dump_is_unavailable() {
        let metrics = BgpMetrics::new();
        let mut previous = IpVrfMetricLabels::default();
        let blue = rustbgpd_evpn::IpVrfId::new(5000).unwrap();
        let green = rustbgpd_evpn::IpVrfId::new(5001).unwrap();
        let observed =
            |name| ip_vrf_metric(&metrics, "evpn_ip_vrf_observed_routes", name, None, false);
        let installed =
            |name| ip_vrf_metric(&metrics, "evpn_ip_vrf_installed_routes", name, None, false);

        let first = ip_vrf_report(
            Vec::new(),
            &[(blue, "blue"), (green, "green")],
            &[(blue, 2), (green, 1)],
            &[(blue, 3), (green, 1)],
            &[],
        );
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &first);
        assert_eq!(observed("blue"), Some(2.0));
        assert_eq!(installed("blue"), Some(3.0));

        // The dump failed and blue was deleted; green is still configured.
        let mut outage = ip_vrf_report(Vec::new(), &[(green, "green")], &[], &[(green, 1)], &[]);
        outage.ip_vrf_routes = None;
        update_evpn_ip_vrf_route_metrics(&metrics, &mut previous, &outage);
        assert_eq!(observed("blue"), None);
        assert_eq!(installed("blue"), None);
        assert_eq!(
            observed("green"),
            Some(1.0),
            "a configured VRF keeps its value"
        );
        assert_eq!(installed("green"), Some(1.0));
    }

    #[test]
    fn current_apply_failure_metrics_clear_empty_and_retired_vni_snapshots() {
        let metrics = BgpMetrics::new();
        let mut previous = BTreeSet::new();
        let vni = rustbgpd_evpn::EvpnInstanceId::new(100).unwrap();
        let mut report = rustbgpd_evpn::DataplaneReport {
            intent_generation: 1,
            reconcile_generation: 1,
            instance_status: Vec::new(),
            instance_definitions: std::sync::Arc::new(rustbgpd_evpn::EvpnInstanceTable::default()),
            applied: Vec::new(),
            failed: Vec::new(),
            current_apply_failures: BTreeMap::from([
                ((Some(vni), "fdb", "permanent"), 2),
                ((None, "managed_netdev", "transient"), 1),
            ]),
            unscoped_apply_failures: rustbgpd_evpn::CurrentApplyFailureSummary::default(),
            bum_enforcement: Vec::new(),
            ip_vrf_status: Vec::new(),
            ip_vrf_definitions: std::sync::Arc::new(rustbgpd_evpn::ip_vrf::IpVrfTable::default()),
            ip_vrf_routes: None,
            ip_vrf_installed_routes: std::collections::HashMap::default(),
            ip_vrf_install_drop_counts: BTreeMap::default(),
            fdb_nexthops: rustbgpd_evpn::FdbNexthopDataplaneStatus::default(),
            fdb_nhg_drift_counters: rustbgpd_evpn::FdbNhgDriftCounters::default(),
            l3_adoption_counters: rustbgpd_evpn::L3AdoptionCounters::default(),
            single_active_counters: rustbgpd_evpn::SingleActiveCounters::default(),
            foreign_state_counters: rustbgpd_evpn::ForeignStateCounters::default(),
            managed_netdevs: Vec::new(),
        };
        update_current_apply_failure_metrics(&metrics, &mut previous, &report);
        let family = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "evpn_current_apply_failures")
            .unwrap();
        assert_eq!(family.get_metric().len(), 2);
        assert!(family.get_metric().iter().any(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "vni" && label.value() == "unscoped")
        }));

        report
            .current_apply_failures
            .remove(&(Some(vni), "fdb", "permanent"));
        update_current_apply_failure_metrics(&metrics, &mut previous, &report);
        let family = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "evpn_current_apply_failures")
            .unwrap();
        assert_eq!(family.get_metric().len(), 1);

        report.current_apply_failures.clear();
        update_current_apply_failure_metrics(&metrics, &mut previous, &report);
        assert!(previous.is_empty());
        assert!(
            metrics
                .registry()
                .gather()
                .iter()
                .all(|family| family.name() != "evpn_current_apply_failures"
                    || family.get_metric().is_empty())
        );
    }

    #[test]
    fn settled_sighup_result_replaces_previous_record() {
        let state: LastSighupReloadState = Arc::new(Mutex::new(None));
        publish_last_sighup(
            &state,
            rustbgpd_api::proto::SighupReloadRecord {
                outcome: "rejected_no_effect".to_string(),
                ..Default::default()
            },
        );
        publish_last_sighup(
            &state,
            rustbgpd_api::proto::SighupReloadRecord {
                outcome: "complete".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(state.lock().unwrap().as_ref().unwrap().outcome, "complete");
        publish_last_sighup(
            &state,
            rustbgpd_api::proto::SighupReloadRecord {
                outcome: "known_partial".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(
            state.lock().unwrap().as_ref().unwrap().outcome,
            "known_partial"
        );
    }

    /// A reload refused because a transaction was open read no file, so what
    /// still waits for a restart is what the reload before it found.
    #[test]
    fn only_a_reload_that_read_the_file_replaces_the_pending_restart_fields() {
        for (bucket, kept) in [("transaction.preflight", true), ("parse.preflight", false)] {
            let pending = vec!["[global].cluster_id".to_string()];
            let state: LastSighupReloadState =
                Arc::new(Mutex::new(Some(rustbgpd_api::proto::SighupReloadRecord {
                    pending_restart_required_fields: pending.clone(),
                    ..Default::default()
                })));
            publish_last_sighup(
                &state,
                rustbgpd_api::proto::SighupReloadRecord {
                    failure_bucket: bucket.to_string(),
                    ..Default::default()
                },
            );
            let state = state.lock().unwrap();
            let record = state.as_ref().unwrap();
            assert_eq!(record.failure_bucket, bucket);
            let expected = if kept { pending } else { Vec::new() };
            assert_eq!(record.pending_restart_required_fields, expected, "{bucket}");
        }
    }

    /// `rbgp reload` turns these codes into its advice and exit status.
    #[tokio::test]
    async fn failed_reload_records_name_their_reason_and_step() {
        let failed = |bucket, error| {
            Ok(Err(SighupReloadError::Failed(reload::ReloadStepFailure {
                bucket,
                target: String::new(),
                error,
            })))
        };
        let text = || "text".to_string();
        let panicked = tokio::spawn(async { panic!("injected reload panic") })
            .await
            .unwrap_err();
        for (outcome, expected) in [
            (
                Ok(Err(SighupReloadError::CoordinatorClosed)),
                ["coordinator_closed", "coordinator", "[config]"],
            ),
            (
                failed("authority.preflight", ReloadStepError::Rejected(text())),
                ["authority_unavailable", "authority.preflight", "[config]"],
            ),
            (
                failed("evpn_runtime.apply", ReloadStepError::NotAccepted(text())),
                [
                    "step_not_accepted",
                    "evpn_runtime.apply",
                    "[[evpn_instances]]",
                ],
            ),
            (
                failed(
                    "grpc_credentials.reload",
                    ReloadStepError::AcknowledgementLost,
                ),
                [
                    "acknowledgement_lost",
                    "grpc_credentials.reload",
                    "[global.telemetry]",
                ],
            ),
            (Err(panicked), ["task_failed", "reload.task", "[config]"]),
        ] {
            let record =
                last_sighup_record(SystemTime::now(), &outcome, &SighupReloadTrace::default());
            assert_eq!(
                [
                    record.reason_code.as_str(),
                    record.failure_bucket.as_str(),
                    record.failure_target.as_str(),
                ],
                expected
            );
        }
    }

    #[test]
    fn compound_rejection_record_uses_closed_reason_and_section_target() {
        let trace = SighupReloadTrace {
            rejection_target: Some("[[dynamic_neighbors]]".to_string()),
            ..Default::default()
        };
        let outcome: Result<Result<SighupAuthority, SighupReloadError>, tokio::task::JoinError> =
            Ok(Err(SighupReloadError::preflight(
                "reload.preflight",
                "candidate contains private text that must not escape",
            )));
        let record = last_sighup_record(SystemTime::now(), &outcome, &trace);
        assert_eq!(record.outcome, "rejected_no_effect");
        assert_eq!(record.reason_code, "unsupported_compound");
        assert_eq!(record.failure_target, "[[dynamic_neighbors]]");
        assert!(!format!("{record:?}").contains("private text"));
    }

    #[test]
    fn failed_policy_snapshot_sync_receipt_names_every_changed_section() {
        for (explain, retention, expected) in [
            (true, false, "[policy.explain]"),
            (false, true, "[policy.reject_retention]"),
            (true, true, "[policy.explain], [policy.reject_retention]"),
        ] {
            let target = reload::policy_snapshot_sync_target(explain, retention);
            let outcome: Result<
                Result<SighupAuthority, SighupReloadError>,
                tokio::task::JoinError,
            > = Ok(Err(SighupReloadError::Failed(reload::ReloadStepFailure {
                bucket: "policy.explain.sync",
                target,
                error: ReloadStepError::Rejected("sync failed".to_string()),
            })));
            let record =
                last_sighup_record(SystemTime::now(), &outcome, &SighupReloadTrace::default());
            assert_eq!(record.failure_bucket, "policy.explain.sync");
            assert_eq!(record.failure_target, expected);
        }
    }

    #[test]
    fn empty_neighbor_failure_targets_keep_their_section() {
        let trace = SighupReloadTrace::default();
        for bucket in [
            "listener_auth.apply",
            "listener_auth.withdraw",
            "prefix_limit.prepare",
            "prefix_limit.activate",
        ] {
            assert_eq!(safe_sighup_target(bucket, "", &trace), "[neighbors]");
        }
    }

    #[test]
    fn bmp_switch_pending_receipt_stays_applied_and_names_running_state() {
        let mut trace = SighupReloadTrace::default();
        trace.applied("bmp.apply", "[bmp]");
        trace.settle_bmp_switch(true);
        assert!(trace.applied.contains(&SighupEffect {
            bucket: "bmp.apply",
            target: "[bmp]".to_string(),
        }));
        let pending = SighupEffect {
            bucket: "bmp.switch",
            target: BMP_SWITCH_PENDING_TARGET.to_string(),
        };
        assert!(trace.applied.contains(&pending));
        let served = sighup_effect_proto(&pending);
        assert_eq!(served.bucket, "bmp.switch");
        assert_eq!(served.target, BMP_SWITCH_PENDING_TARGET);
        trace.settle_bmp_switch(false);
        assert!(!trace.applied.contains(&pending));
    }

    #[test]
    fn a_comma_in_an_interface_name_does_not_hide_the_neighbor() {
        let trace = SighupReloadTrace::default();
        for (raw, shown) in [
            ("fe80::1%swp1,x", "fe80::1%swp1,x"),
            ("fe80::1%swp1, token", "[redacted]"),
            ("a,token='private'", "[redacted]"),
            ("a,/private/credential.toml", "[redacted]"),
        ] {
            let target = safe_sighup_target("neighbors.stop", raw, &trace);
            assert_eq!(target, shown, "{raw}");
        }
    }

    #[test]
    fn last_sighup_record_bounds_both_effect_lists_and_redacts_targets() {
        let config = Config::load_toml_with_diagnostics(
            &tier_authorized_uds_test_config(
                "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 1179\n\n[global.telemetry]\nlog_format = \"json\"\n",
            ),
            "SIGHUP receipt projection test",
        )
        .unwrap();
        let authority = SighupAuthority {
            admission_hold: Arc::default(),
            runtime: config.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(config),
            dialout_targets: Vec::new(),
            deletions: Vec::new(),
            completion: reload::SighupCompletion::Complete,
        };
        let mut trace = SighupReloadTrace {
            route: Some("sequential"),
            ..Default::default()
        };
        for index in 0..80 {
            let effect = SighupEffect {
                bucket: "policy.add",
                target: format!("item-{index:03}"),
            };
            trace.planned.insert(effect.clone());
            if index < 40 {
                trace.applied.insert(effect);
            }
        }
        let unsafe_target = "/private/credential.toml";
        let unsafe_effect = SighupEffect {
            bucket: "policy.add",
            target: unsafe_target.to_string(),
        };
        trace.planned.insert(unsafe_effect.clone());
        trace.applied.insert(unsafe_effect);
        assert_eq!(
            safe_sighup_target("policy.add", unsafe_target, &trace),
            "[redacted]"
        );
        assert_eq!(
            safe_sighup_target("policy.add", "!secret token='private'\n", &trace),
            "[redacted]"
        );
        let record = last_sighup_record(SystemTime::now(), &Ok(Ok(authority)), &trace);
        assert_eq!(record.applied_total, 41);
        assert_eq!(record.applied.len(), LAST_SIGHUP_EFFECT_LIMIT);
        assert_eq!(record.applied_omitted, 9);
        assert_eq!(record.unapplied_total, 40);
        assert_eq!(record.unapplied.len(), LAST_SIGHUP_EFFECT_LIMIT);
        assert_eq!(record.unapplied_omitted, 8);
        assert!(
            record
                .applied
                .iter()
                .any(|effect| effect.target == "[redacted]")
        );
        assert!(!format!("{record:?}").contains(unsafe_target));
    }

    #[test]
    fn credential_publication_receipt_tracks_success_failure_and_prior_partial() {
        use rustbgpd_api::credentials::{CredentialSource, CredentialStore};

        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "private token").unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.clone()),
            tls: None,
        }])
        .unwrap();
        let config = Config::load_toml_with_diagnostics(
            &tier_authorized_uds_test_config(
                "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 1179\n\n[global.telemetry]\nlog_format = \"json\"\n",
            ),
            "credential SIGHUP receipt test",
        )
        .unwrap();
        let authority = SighupAuthority {
            admission_hold: Arc::default(),
            runtime: config.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(config),
            dialout_targets: Vec::new(),
            deletions: Vec::new(),
            completion: reload::SighupCompletion::Complete,
        };

        let success_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        success_trace
            .lock()
            .unwrap()
            .plan("grpc_credentials.reload", "[global.telemetry]");
        let mut complete = authority.clone();
        assert_eq!(store.reload().unwrap(), 2);
        settle_sighup_credential_reload(&success_trace, &mut complete.completion, true);
        let success_record = last_sighup_record(
            SystemTime::now(),
            &Ok(Ok(complete)),
            &success_trace.lock().unwrap(),
        );
        assert_eq!(success_record.outcome, "complete");
        assert_eq!(success_record.applied_total, 1);
        assert_eq!(success_record.unapplied_total, 0);
        assert_eq!(success_record.applied[0].bucket, "grpc_credentials.reload");
        assert_eq!(success_record.applied[0].target, "[global.telemetry]");

        std::fs::remove_file(&token).unwrap();
        let prior_generation = store.load().sequence();
        let error = store.reload().unwrap_err();
        assert_eq!(store.load().sequence(), prior_generation);
        let failure_trace: SighupReloadTraceHandle =
            Arc::new(Mutex::new(SighupReloadTrace::default()));
        failure_trace
            .lock()
            .unwrap()
            .plan("grpc_credentials.reload", "[global.telemetry]");
        let mut partial = authority.clone();
        settle_sighup_credential_reload(&failure_trace, &mut partial.completion, false);
        let failure_record = last_sighup_record(
            SystemTime::now(),
            &Ok(Ok(partial)),
            &failure_trace.lock().unwrap(),
        );
        assert_eq!(failure_record.outcome, "known_partial");
        assert_eq!(failure_record.reason_code, "step_rejected");
        assert_eq!(failure_record.failure_bucket, "grpc_credentials.reload");
        assert_eq!(failure_record.failure_target, "[global.telemetry]");
        assert_eq!(failure_record.applied_total, 0);
        assert_eq!(failure_record.unapplied_total, 1);
        assert!(!format!("{failure_record:?}").contains(&error));

        let mut prior_partial = authority;
        prior_partial.completion = reload::SighupCompletion::KnownPartial {
            failures: vec![reload::ReloadStepFailure {
                bucket: "evpn_runtime.apply",
                target: String::new(),
                error: ReloadStepError::Rejected("earlier rejection".to_string()),
            }],
        };
        settle_sighup_credential_reload(&failure_trace, &mut prior_partial.completion, false);
        let reload::SighupCompletion::KnownPartial { failures } = &prior_partial.completion else {
            panic!("credential rejection retains partial authority");
        };
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].bucket, "evpn_runtime.apply");
        assert_eq!(failures[1].bucket, "grpc_credentials.reload");
        let ordered_record = last_sighup_record(
            SystemTime::now(),
            &Ok(Ok(prior_partial)),
            &failure_trace.lock().unwrap(),
        );
        assert_eq!(ordered_record.failure_bucket, "evpn_runtime.apply");
    }

    #[test]
    fn the_missing_config_hint_works_where_the_daemon_runs() {
        assert!(
            missing_config_hint(true)
                .contains("`docker run --rm IMAGE rustbgpd --init-config lab > config.toml`")
        );
        assert!(!missing_config_hint(false).contains("docker"));
    }

    #[test]
    fn a_config_file_that_does_not_load_is_recorded_with_its_position() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert_eq!(
            recorded_load_error(&path, "[global]\nasnn = 65000\n"),
            format!(
                "{}:2:1: unknown field `asnn` in [global]; did you mean `asn`?",
                path.display()
            )
        );
        let recorded = |failure: config::LoadFailure| {
            last_sighup_record(
                SystemTime::now(),
                &Ok(Err(SighupReloadError::preflight(
                    "parse.preflight",
                    failure,
                ))),
                &SighupReloadTrace::default(),
            )
            .failure_detail
        };
        // Only a text that is made for it is served.
        assert_eq!(recorded("the text of the log".into()), "");
        let long = config::LoadFailure {
            text: String::new(),
            located: "é".repeat(4096),
        };
        assert_eq!(recorded(long).len(), 4096);
    }

    /// The load error of a file, as `GetLastSighupReload` serves it.
    fn recorded_load_error(path: &std::path::Path, text: &str) -> String {
        std::fs::write(path, text).unwrap();
        let diagnostic = AcceptedConfigSnapshot::load(path, None)
            .err()
            .unwrap_or_else(|| panic!("this file loads: {text}"));
        last_sighup_record(
            SystemTime::now(),
            &Ok(Err(SighupReloadError::preflight(
                "parse.preflight",
                diagnostic,
            ))),
            &SighupReloadTrace::default(),
        )
        .failure_detail
    }

    #[test]
    fn a_recorded_load_error_holds_no_secret_of_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let head = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                    [global.telemetry]\nprometheus_addr = \"127.0.0.1:9179\"\nlog_format = \"json\"\n\n";
        let peer = "[[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65002\n";
        let mut leaks = Vec::new();
        for (case, body) in [
            ("unquoted md5", format!("{peer}md5_password = S3CR3T\n")),
            (
                "open quote",
                format!("{peer}md5_password = \"S3CR3T\nhold_time = 90\n"),
            ),
            (
                "array md5",
                format!("{peer}md5_password = [\n  \"x\",\n  \"S3CR3T\",\n]\n"),
            ),
            (
                "open array md5",
                format!("{peer}md5_password = [\n  \"x\",\n  \"S3CR3T\"\nhold_time = 90\n"),
            ),
            (
                "multi-line md5",
                format!("{peer}md5_password = \"\"\"\nx\ny\\q S3CR3T\n\"\"\"\n"),
            ),
            (
                "table md5",
                format!("{peer}md5_password = {{ value = \"S3CR3T\" }}\n"),
            ),
            (
                "ao key type",
                format!("{peer}[neighbors.tcp_ao]\nkey = [\"S3CR3T\"]\n"),
            ),
            (
                "ao key typo",
                format!("{peer}[neighbors.tcp_ao]\nkye = \"S3CR3T\"\n"),
            ),
            (
                "misspelled password",
                format!("{peer}pasword = \"S3CR3T\"\n"),
            ),
            (
                "comment after a bad value",
                format!("{peer}hold_time = x # old md5 S3CR3T\n"),
            ),
            (
                "long md5",
                format!("{peer}md5_password = \"S3CR3T{}\"\n", "x".repeat(90)),
            ),
            (
                "tcp token in the file",
                "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\ntoken = \"S3CR3T\"\n"
                    .into(),
            ),
            (
                "token in place of its path",
                "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\
                 token_file = \"S3CR3T\"\n"
                    .into(),
            ),
            (
                "bearer token in the file",
                "[global.telemetry.grpc_tcp]\nbearer_token = \"S3CR3T\"\n".into(),
            ),
        ] {
            let detail = recorded_load_error(&path, &format!("{head}{body}"));
            if detail.contains("S3CR3T") {
                leaks.push(format!("{case}:\n{detail}"));
            }
        }
        assert!(leaks.is_empty(), "{}", leaks.join("\n\n"));
    }

    /// An API error never quotes a policy or dataset file (`SourceRules::Api`).
    #[test]
    fn a_recorded_load_error_quotes_no_file_outside_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let policy = dir.path().join("site.rpol");
        let list = dir.path().join("list.txt");
        let config = |datasets: &str| {
            crate::test_support::tier_authorized_uds_test_config(&format!(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                 [global.telemetry]\nprometheus_addr = \"127.0.0.1:9179\"\nlog_format = \"json\"\n\n\
                 [policy]\nrpol_files = [{policy:?}]\n{datasets}"
            ))
        };
        let mut leaks = Vec::new();
        std::fs::write(&policy, "root:S3CR3T:20000:0:99999:7:::\n").unwrap();
        let detail = recorded_load_error(&path, &config(""));
        assert!(detail.contains("site.rpol"), "{detail}");
        if detail.contains("S3CR3T") {
            leaks.push(detail);
        }
        std::fs::write(
            &policy,
            "dataset prefix-set bogons\npolicy p { term t { if route.prefix in bogons { reject } } term rest { accept } }\n",
        )
        .unwrap();
        std::fs::write(&list, "S3CR3T\n").unwrap();
        for list in [list.as_path(), std::path::Path::new("S3CR3T")] {
            let detail = recorded_load_error(
                &path,
                &config(&format!("[policy.datasets.bogons]\npath = {list:?}\n")),
            );
            assert!(detail.contains("dataset bogons: cannot load"), "{detail}");
            if detail.contains("S3CR3T") {
                leaks.push(detail);
            }
        }
        std::fs::write(
            &policy,
            "policy p { term t { accept } }\n\
             test S3CR3T { route { prefix 192.0.2.0/24 } expect p == reject }\n",
        )
        .unwrap();
        let certificate = dir.path().join("server.pem");
        std::fs::write(
            &certificate,
            "-----BEGIN S3CR3T-----\n-----END S3CR3T-----\n",
        )
        .unwrap();
        let failing_test = config("require_passing_tests = true\n");
        let bad_certificate = format!(
            "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\
             tls_cert_file = {certificate:?}\ntls_key_file = {certificate:?}\n\
             tls_client_ca_file = {certificate:?}\n",
            config("")
        );
        for (text, reason) in [
            (failing_test, "1 of 1 in-language tests failed"),
            (bad_certificate, "no PEM block of expected kind"),
        ] {
            let detail = recorded_load_error(&path, &text);
            assert!(detail.contains(reason), "{detail}");
            if detail.contains("S3CR3T") {
                leaks.push(detail);
            }
        }
        assert!(leaks.is_empty(), "{}", leaks.join("\n\n"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sighup_config_read_off_runtime_does_not_stall_keepalive_task() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let raw = tier_authorized_uds_test_config(
            "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 1179\n\n[global.telemetry]\nlog_format = \"json\"\n",
        );
        std::fs::write(&config_path, &raw).unwrap();
        let prior = Arc::new(AcceptedConfigSnapshot::load(&config_path, None).unwrap());
        let live_bindings = prior.config_ref().policy.dataset_bindings.clone();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let released_in_hook = Arc::clone(&released);
        *SIGHUP_CONFIG_READ_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
            let _ = entered_tx.send(());
            if release_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_ok()
            {
                released_in_hook.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }));

        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_task = Arc::clone(&ticks);
        let keepalive = tokio::spawn(async move {
            entered_rx.await.expect("slow read entered");
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(5));
            for _ in 0..3 {
                interval.tick().await;
                ticks_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = release_tx.send(());
        });

        let reloaded = load_sighup_config_for_reload(
            config_path.to_string_lossy().into_owned(),
            Arc::clone(&prior),
            live_bindings,
        )
        .await
        .expect("config reload succeeds");
        keepalive.await.unwrap();

        assert!(
            released.load(std::sync::atomic::Ordering::SeqCst),
            "keepalive task must run and release the slow SIGHUP config read on a current-thread runtime"
        );
        assert!(
            ticks.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "keepalive task must complete ticks while SIGHUP config read is blocked"
        );
        assert_eq!(reloaded.config_ref().global.asn, 65000);
    }

    /// The daemon keeps serving with the old credentials when the reader of
    /// the new ones panics.
    #[tokio::test]
    async fn a_panicked_credential_reader_fails_the_reload_and_keeps_the_generation() {
        use rustbgpd_api::credentials::{CredentialSource, CredentialStore};

        let _serial = SIGHUP_CREDENTIAL_HOOK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "initial token").unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.clone()),
            tls: None,
        }])
        .unwrap();
        std::fs::write(&token, "rotated token").unwrap();
        *SIGHUP_CREDENTIAL_READ_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(Box::new(|| panic!("injected credential reader panic")));
        let error = reload_sighup_credentials(store.clone()).await.unwrap_err();
        assert!(error.contains("credential reload reader failed"), "{error}");
        assert_eq!(store.load().sequence(), 1);
    }

    #[test]
    fn grpc_tiers_and_roles_keep_their_authority() {
        use rustbgpd_api::authz::{AuthTier, PrincipalRole};

        for (configured, enforced) in [
            (GrpcMaxTier::Read, AuthTier::Read),
            (GrpcMaxTier::SensitiveRead, AuthTier::SensitiveRead),
            (GrpcMaxTier::Mutating, AuthTier::Mutating),
            (GrpcMaxTier::OperatorOnly, AuthTier::OperatorOnly),
        ] {
            assert_eq!(grpc_max_tier_to_auth_tier(configured), enforced);
        }
        for (configured, enforced) in [
            (GrpcRoleConfig::Observer, PrincipalRole::Observer),
            (GrpcRoleConfig::Automation, PrincipalRole::Automation),
            (GrpcRoleConfig::Operator, PrincipalRole::Operator),
        ] {
            assert_eq!(grpc_role_to_principal_role(configured), enforced);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sighup_credential_reload_off_runtime_does_not_stall_keepalive_task() {
        use rustbgpd_api::credentials::{CredentialSource, CredentialStore};

        let _serial = SIGHUP_CREDENTIAL_HOOK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "initial token").unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.clone()),
            tls: None,
        }])
        .unwrap();
        std::fs::write(&token, "rotated token").unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let released_in_hook = Arc::clone(&released);
        *SIGHUP_CREDENTIAL_READ_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
            let _ = entered_tx.send(());
            if release_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_ok()
            {
                released_in_hook.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }));

        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_task = Arc::clone(&ticks);
        let keepalive = tokio::spawn(async move {
            entered_rx.await.expect("slow credential read entered");
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(5));
            for _ in 0..3 {
                interval.tick().await;
                ticks_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = release_tx.send(());
        });

        let generation = reload_sighup_credentials(store.clone())
            .await
            .expect("credential reload succeeds");
        keepalive.await.unwrap();

        assert!(
            released.load(std::sync::atomic::Ordering::SeqCst),
            "keepalive task must run and release the slow SIGHUP credential reload on a current-thread runtime"
        );
        assert!(
            ticks.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "keepalive task must complete ticks while SIGHUP credential reload is blocked"
        );
        assert_eq!(generation, 2);
        assert_eq!(store.load().sequence(), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_sighup_credential_reload_does_not_publish_generation() {
        use rustbgpd_api::credentials::{CredentialSource, CredentialStore};

        let _serial = SIGHUP_CREDENTIAL_HOOK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "initial token").unwrap();
        let store = CredentialStore::stage(vec![CredentialSource {
            token_file: Some(token.clone()),
            tls: None,
        }])
        .unwrap();
        std::fs::write(&token, "rotated token").unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel::<()>();
        *SIGHUP_CREDENTIAL_READ_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(5));
        }));
        *SIGHUP_CREDENTIAL_DONE_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
            let _ = finished_tx.send(());
        }));

        let reload_task = tokio::spawn(reload_sighup_credentials(store.clone()));
        entered_rx.await.expect("blocking credential stage entered");

        // Cancel the SIGHUP reload task while the blocking reader is still in flight.
        reload_task.abort();
        let _ = reload_task.await;
        let _ = release_tx.send(());
        finished_rx
            .await
            .expect("detached blocking stage completed");

        assert_eq!(
            store.load().sequence(),
            1,
            "cancelling the SIGHUP reload future must not publish the staged credential generation"
        );
    }

    fn rpki_cache_gauge(metrics: &BgpMetrics, name: &str, cache: &str) -> Option<f64> {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == name)?
            .get_metric()
            .iter()
            .find(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.value() == cache)
            })
            .map(|metric| metric.get_gauge().get_value())
    }

    async fn read_rtr_pdu(stream: &mut tokio::net::TcpStream) -> rustbgpd_rpki::rtr_codec::RtrPdu {
        use tokio::io::AsyncReadExt as _;
        let mut header = [0u8; 8];
        stream.read_exact(&mut header).await.unwrap();
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let mut buf = header.to_vec();
        buf.resize(len, 0);
        stream.read_exact(&mut buf[8..]).await.unwrap();
        rustbgpd_rpki::rtr_codec::RtrPdu::decode(&buf).unwrap().0
    }

    async fn write_rtr_pdus(
        stream: &mut tokio::net::TcpStream,
        pdus: &[rustbgpd_rpki::rtr_codec::RtrPdu],
    ) {
        use tokio::io::AsyncWriteExt as _;
        let mut buf = Vec::new();
        for pdu in pdus {
            pdu.encode_with_version(&mut buf, rustbgpd_rpki::rtr_codec::RTR_VERSION_2)
                .unwrap();
        }
        stream.write_all(&buf).await.unwrap();
    }

    async fn wait_for_rpki_cache_gauges(
        metrics: &BgpMetrics,
        cache: &str,
        connected: f64,
        ready: f64,
        age: bool,
    ) {
        let observed = || {
            (
                rpki_cache_gauge(metrics, "bgp_rpki_cache_connected", cache),
                rpki_cache_gauge(metrics, "bgp_rpki_cache_end_of_data_ready", cache),
                rpki_cache_gauge(metrics, "bgp_rpki_cache_end_of_data_age_seconds", cache)
                    .is_some(),
            )
        };
        let reached = tokio::time::timeout(Duration::from_secs(10), async {
            while observed() != (Some(connected), Some(ready), age) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            reached.is_ok(),
            "expected connected={connected} ready={ready} age_present={age}, observed {:?}",
            observed()
        );
    }

    /// The connectivity gauge follows the RTR session, not End-of-Data
    /// readiness: it rises on connect before any data, falls on an ordinary
    /// disconnect while the retained contribution stays ready, and stays 0
    /// through a flush. Wiring it as an alias of readiness makes the
    /// connected-before-data and disconnected-but-ready waits time out. The
    /// End-of-Data age series exists exactly while a contribution is
    /// retained: from End of Data, through the ordinary disconnect, until
    /// the flush removes it.
    #[tokio::test]
    async fn rpki_cache_connectivity_gauge_tracks_the_session_not_readiness() {
        use rustbgpd_rpki::rtr_codec::RtrPdu;

        let refuser = crate::test_support::reserve_loopback_port();
        let addr = refuser.local_addr().unwrap();
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        let cache = addr.to_string();
        let metrics = BgpMetrics::new();
        let (table_tx, _table_rx) = mpsc::channel(16);
        let (inventory, updates, _queries) = rustbgpd_rpki::CacheInventoryAttachment::new([addr]);
        let manager = observe_rpki_cache_metrics(
            rustbgpd_rpki::VrpManager::new(inventory, table_tx),
            &metrics,
            &Arc::new(BTreeMap::from([(
                addr,
                CacheEndpoint {
                    address: cache.clone(),
                    last_error: std::sync::Mutex::new(None),
                    connected_address: std::sync::Mutex::new(None),
                },
            )])),
            false,
        );
        assert_eq!(
            rpki_cache_gauge(&metrics, "bgp_rpki_cache_connected", &cache),
            Some(0.0)
        );
        let manager = tokio::spawn(manager.run());
        let mut client_cfg = rustbgpd_rpki::RtrClientConfig::new(addr);
        client_cfg.retry_interval = 3600;
        let client = rustbgpd_rpki::RtrClient::new(client_cfg, updates);
        let client = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_rtr_pdu(&mut stream).await, RtrPdu::ResetQuery);
        wait_for_rpki_cache_gauges(&metrics, &cache, 1.0, 0.0, false).await;
        write_rtr_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: std::net::Ipv4Addr::new(192, 0, 2, 0),
                    asn: 64_496,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 3600,
                    retry: 1,
                    expire: 7200,
                },
            ],
        )
        .await;
        wait_for_rpki_cache_gauges(&metrics, &cache, 1.0, 1.0, true).await;

        // Ordinary disconnect: the retained contribution stays ready.
        drop(stream);
        wait_for_rpki_cache_gauges(&metrics, &cache, 0.0, 1.0, true).await;

        // The reconnect is told to flush (Cache Shutdown); no further dial
        // can succeed, so both gauges settle at 0.
        let (mut stream, _) = listener.accept().await.unwrap();
        drop(listener);
        let _query = read_rtr_pdu(&mut stream).await;
        write_rtr_pdus(
            &mut stream,
            &[RtrPdu::ErrorReport {
                code: 13,
                pdu: vec![],
                text: "cache shutdown".to_string(),
            }],
        )
        .await;
        wait_for_rpki_cache_gauges(&metrics, &cache, 0.0, 0.0, false).await;

        client.abort();
        manager.abort();
    }

    #[tokio::test]
    async fn rpki_lookup_failure_keeps_data_until_expiry_and_stop_cancels_lookup() {
        use rustbgpd_rpki::rtr_codec::RtrPdu;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let cache = "cache.invalid:3323";
        let addr = rpki_dial::key(cache, 0);
        let endpoints = Arc::new(BTreeMap::from([(
            addr,
            CacheEndpoint {
                address: cache.into(),
                last_error: std::sync::Mutex::new(None),
                connected_address: std::sync::Mutex::new(None),
            },
        )]));
        let metrics = BgpMetrics::new();
        let (table_tx, _table_rx) = mpsc::channel(16);
        let (inventory, updates, _queries) = rustbgpd_rpki::CacheInventoryAttachment::new([addr]);
        let manager = observe_rpki_cache_metrics(
            rustbgpd_rpki::VrpManager::new(inventory, table_tx),
            &metrics,
            &endpoints,
            false,
        );
        let manager = tokio::spawn(manager.run());
        let (started, mut attempts) = mpsc::unbounded_channel();
        let count = std::sync::atomic::AtomicUsize::new(0);
        let labels = Arc::clone(&endpoints);
        let client =
            rustbgpd_rpki::RtrClient::new(rustbgpd_rpki::RtrClientConfig::new(addr), updates)
                .with_dialer(move |key| {
                    let n = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let labels = Arc::clone(&labels);
                    let started = started.clone();
                    async move {
                        rpki_dial::dial(
                            &labels[&key],
                            async move {
                                started.send(n).unwrap();
                                match n {
                                    0 => Ok(std::iter::once(target)),
                                    1 => Err(std::io::Error::other("unknown cache")),
                                    _ => std::future::pending().await,
                                }
                            },
                            tokio::net::TcpStream::connect,
                        )
                        .await
                    }
                });
        let client = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(attempts.recv().await, Some(0));
        assert_eq!(read_rtr_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_rtr_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 2,
                    retry: 1,
                    expire: 4,
                },
            ],
        )
        .await;
        wait_for_rpki_cache_gauges(&metrics, cache, 1.0, 1.0, true).await;
        tokio::time::pause();
        drop(stream);
        wait_for_rpki_cache_gauges(&metrics, cache, 0.0, 1.0, true).await;
        assert_eq!(attempts.recv().await, Some(1));
        assert!(
            endpoints[&addr]
                .last_error
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains("unknown cache")
        );
        assert_eq!(attempts.recv().await, Some(2));
        assert_eq!(
            rpki_cache_gauge(&metrics, "bgp_rpki_cache_end_of_data_ready", cache),
            Some(1.0)
        );
        wait_for_rpki_cache_gauges(&metrics, cache, 0.0, 0.0, false).await;
        // Expiry ended the lookup, which is then the last failure.
        assert_eq!(
            endpoints[&addr].last_error.lock().unwrap().as_deref(),
            Some("DNS lookup canceled before it finished")
        );
        assert_eq!(attempts.recv().await, Some(3));
        client.abort();
        assert!(
            tokio::time::timeout(Duration::from_millis(1), client)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        manager.abort();
    }

    #[test]
    fn streamed_plan_authority_is_the_pinned_runtime_descriptor() {
        let parent = tempfile::TempDir::new().unwrap();
        let original = parent.path().join("runtime");
        let moved = parent.path().join("runtime-pinned");
        std::fs::create_dir(&original).unwrap();
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = PinnedRuntimeStateDirectory::prepare(&original).unwrap();
        std::fs::rename(&original, &moved).unwrap();
        std::fs::create_dir(&original).unwrap();
        let authority = stream_plan_runtime_state_authority(Some(&pinned)).unwrap();
        let authority_inode = authority.directory.metadata().unwrap().ino();
        assert_eq!(authority_inode, pinned.file.metadata().unwrap().ino());
        assert_eq!(authority_inode, moved.metadata().unwrap().ino());
        assert_ne!(authority_inode, original.metadata().unwrap().ino());
        let source = include_str!("main.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        assert!(
            production.contains(
                "stream_plan_runtime_state_directory: stream_plan_runtime_state_authority("
            )
        );
    }

    #[test]
    fn bgp_ingress_activation_follows_complete_initial_peer_registration() {
        // Load-bearing startup-order proof: moving either ingress spawn above
        // the configured-peer loop makes this test fail. BGP binding remains
        // earlier, while every configured gRPC listener must bind before peer
        // registration or any readiness publication.
        let source = include_str!("main.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        let listener_bind = production
            .find("BgpListener::bind_dual_with_options(")
            .expect("BGP listener bind must remain explicit");
        let peer_registration = production
            .find("for neighbor in peer_configs {")
            .expect("initial configured-peer registration loop must remain explicit");
        let grpc_startup = production
            .find("grpc_startup_rx.await")
            .expect("gRPC listener startup acknowledgement must remain explicit");
        let post_registration_barrier = production
            .find("// Activate BGP ingress only after the complete configured-peer roster is")
            .expect("post-registration BGP ingress barrier must remain explicit");
        let accept_forwarding_spawn = production
            .find("let mut bgp_forwarder_handle = tokio::spawn(async move {")
            .expect("BGP accept forwarding handle must remain retained");
        let listener_run_spawn = production
            .find("let mut bgp_listener_handle = tokio::spawn(async move {")
            .expect("BGP listener run handle must remain retained");
        let metrics_startup = production
            .find("// Spawn telemetry HTTP server (if configured).")
            .expect("metrics/readiness startup boundary must remain explicit");
        let peer_registration_loop = &production[peer_registration..post_registration_barrier];

        assert!(listener_bind < peer_registration);
        assert!(grpc_startup < peer_registration);
        assert!(
            peer_registration_loop.ends_with("\n    }\n\n    "),
            "ingress barrier must follow the rustfmt-indented closing brace of the peer loop"
        );
        assert!(!peer_registration_loop.contains("fatal_startup_error("));
        assert!(peer_registration_loop.contains("component_failed = true;"));
        assert!(peer_registration_loop.contains("break;"));
        // Startup resolves the configured roster with missing link-local
        // interfaces deferred instead of exiting on ENODEV before peers start.
        assert_eq!(
            production
                .matches("config.resolved_neighbors_for_startup()")
                .count(),
            1
        );
        assert!(!production.contains("config.resolved_neighbors()"));
        // One registration command for the whole configured set, so the
        // import roster is published once at startup.
        assert_eq!(
            peer_registration_loop
                .matches("PeerManagerCommand::AddConfiguredPeers {")
                .count(),
            1
        );
        assert!(!peer_registration_loop.contains("PeerManagerCommand::AddPeer {"));
        for fatal_message in [
            "failed to send configured peer to peer manager during startup",
            "failed to add configured peer during startup",
            "peer manager dropped configured-peer reply during startup",
        ] {
            assert!(
                peer_registration_loop.contains(fatal_message),
                "configured-peer loop lost fatal startup arm: {fatal_message}"
            );
        }
        assert!(post_registration_barrier < accept_forwarding_spawn);
        assert!(post_registration_barrier < listener_run_spawn);
        assert!(accept_forwarding_spawn < metrics_startup);
        assert!(listener_run_spawn < metrics_startup);
        assert_eq!(
            production
                .matches("std::future::pending::<()>().await;")
                .count(),
            2
        );
        assert!(production.contains("metrics_listener.filter(|_| !initial_peer_boot_failed)"));
        assert!(production.contains("Ok(targets) if !initial_peer_boot_failed"));
        assert!(
            production.contains("if initial_peer_boot_failed {\n            break;\n        }")
        );
        // systemd READY=1 shares the readiness boundary and is sent once;
        // STOPPING=1 follows the shutdown gate exactly once.
        assert_eq!(production.matches("sd_notify.ready();").count(), 1);
        let sd_ready = production.find("sd_notify.ready();").unwrap();
        assert!(metrics_startup < sd_ready);
        assert!(grpc_startup < sd_ready);
        assert!(production.contains("if !initial_peer_boot_failed {\n        sd_notify.ready();"));
        // The watchdog samples liveness, never the readiness check.
        // It runs on the watchdog's own thread, never as a task here.
        assert!(production.contains(
            "sd_notify.spawn_watchdog(metrics.clone(), move |deadline| {\n            let probe = core_probe.clone();\n            async move { sd_notify::core_actors_live(&probe, deadline).await }"
        ));
        assert!(!production.contains("run_watchdog"));
        assert_eq!(production.matches("sd_notify.stopping();").count(), 1);
        assert!(production.contains("daemon_gate.begin_shutdown();\n    sd_notify.stopping();"));
    }

    #[test]
    fn coordinated_shutdown_attempts_peer_visible_withdrawals_before_cease() {
        // Load-bearing shutdown-order proof. Peer-visible EVPN actor drains
        // are initiated and given their bounded wait while BGP sessions remain
        // available; the complete best-effort IMET sweep is awaited before the
        // one PeerManager shutdown. Local-only dataplane drains deliberately
        // follow it. Anchor on source constructs rather than incidental
        // log/telemetry order.
        let source = include_str!("main.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        let find = |needle| {
            assert_eq!(
                production.matches(needle).count(),
                1,
                "coordinated shutdown anchor must remain unique: `{needle}`"
            );
            production
                .find(needle)
                .unwrap_or_else(|| panic!("coordinated shutdown lost `{needle}`"))
        };
        let ordered_stages = [
            find("_evpn_apply_fence_guard = evpn_apply_fence"),
            find("begin_rib_outbound_close(&rib_tx, RIB_BEGIN_CLOSE_DEADLINE, &stop_waiting)"),
            find(
                "if let Some(handle) = evpn_originator_handle {\n        info!(\"draining EVPN originator\");\n        handle.shutdown().await;",
            ),
            find(
                "if let Some(handle) = evpn_svi_handle {\n        info!(\"draining EVPN SVI-MAC originator\");\n        handle.shutdown().await;",
            ),
            find(
                "if let Some(handle) = evpn_l3_originator_handle {\n        info!(\"draining EVPN L3 originator\");\n        handle.shutdown().await;",
            ),
            find(
                "if let Some(handle) = evpn_segment_handle {\n        info!(\"draining EVPN segment orchestrator\");\n        handle.shutdown().await;",
            ),
            find("imet_controller.withdraw_all(&rib_tx).await"),
            find("rib_tx.send(RibUpdate::CloseOutbound)"),
            // The restart marker's time starts again right before the close.
            find("renew_gr_restart_marker(store, duration, generation).await"),
            find("restart_prepared && !marker_renewed"),
            find("let sessions_close_from = std::time::Instant::now();"),
            find("peer_mgr_tx.send(stop).await"),
            find("if let Some(handle) = blackhole_handle"),
            find("if let Some(handle) = fib_runtime_handle"),
            find("bfd_runtime_handle.shutdown().await"),
            find("if let Some(handle) = evpn_dataplane_handle {"),
        ];
        assert!(
            ordered_stages
                .windows(2)
                .all(|stages| stages[0] < stages[1]),
            "coordinated shutdown must attempt peer-visible withdrawals before Cease"
        );
        assert_eq!(
            production.matches("peer_mgr_tx.send(stop)").count(),
            1,
            "coordinated shutdown must retain one PeerManager shutdown command"
        );
    }

    #[test]
    fn startup_preflight_precedes_first_owned_actor_and_late_activation() {
        let source = include_str!("main.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        let boundary = production
            .find("// ── STARTUP TEARDOWN-OWNERSHIP BOUNDARY")
            .expect("startup ownership boundary must remain explicit");

        for preflight in [
            "config.export_chain()",
            "config.resolve_evpn_instances()",
            "config.resolve_evpn_ip_vrfs()",
            "config.resolve_managed_netdevs()",
            "fib_runtime::Policies::resolve(",
            ".resolve_ethernet_segments_with(&evpn_auto_lacp_esis)",
            "bfd_runtime::prepare_runtime(&bfd_sockets)",
            "let listener_result =",
            "metrics_server::MetricsListener::bind(prometheus_addr)",
        ] {
            let position = production
                .find(preflight)
                .unwrap_or_else(|| panic!("missing startup preflight: {preflight}"));
            assert!(
                position < boundary,
                "{preflight} follows the ownership boundary"
            );
        }

        for activation in [
            "bfd_runtime::spawn_prepared_with_reload(",
            "let mut bgp_forwarder_handle = tokio::spawn(async move {",
            "let mut bgp_listener_handle = tokio::spawn(async move {",
            "metrics_server::supervise_metrics_server(",
        ] {
            let position = production
                .find(activation)
                .unwrap_or_else(|| panic!("missing retained-resource activation: {activation}"));
            assert!(
                boundary < position,
                "{activation} moved before ownership boundary"
            );
        }
        let bfd_activation = production
            .find("bfd_runtime::spawn_prepared_with_reload(")
            .unwrap();
        assert!(
            production
                .find("let fib_runtime_handle = fib_runtime::spawn(")
                .unwrap()
                < bfd_activation
        );
        assert!(bfd_activation < production.find("// Spawn gRPC API server").unwrap());
        assert!(
            production
                .find("// Activate BGP ingress only after the complete configured-peer roster is")
                .unwrap()
                < production
                    .find("metrics_server::supervise_metrics_server(")
                    .unwrap()
        );

        let after_boundary = &production[boundary..];
        assert_eq!(after_boundary.matches("fatal_startup_error(").count(), 0);
        for message in [
            "failed to send configured peer to peer manager during startup",
            "failed to add configured peer during startup",
            "peer manager dropped configured-peer reply during startup",
        ] {
            assert!(
                after_boundary.contains(message),
                "missing fatal arm: {message}"
            );
        }
        assert!(
            after_boundary.contains("warm_checkpoint_on_shutdown && !initial_peer_boot_failed")
        );
        assert_eq!(
            after_boundary
                .matches("else if !initial_peer_boot_failed")
                .count(),
            1,
            "GR marker removal must share the incomplete-boot guard"
        );
    }

    #[test]
    fn bgp_ingress_fault_parser_accepts_only_exact_modes() {
        assert_eq!(parse_test_bgp_ingress_exit(None), Ok(None));
        assert_eq!(
            parse_test_bgp_ingress_exit(Some("listener_panic")),
            Ok(Some(TestBgpIngressExit::ListenerPanic))
        );
        assert_eq!(
            parse_test_bgp_ingress_exit(Some("forwarder_return")),
            Ok(Some(TestBgpIngressExit::ForwarderReturn))
        );
        assert_eq!(
            parse_test_bgp_ingress_exit(Some("forwarder_panic")),
            Ok(Some(TestBgpIngressExit::ForwarderPanic))
        );
        for raw in [
            "",
            "listener",
            " listener_panic",
            "forwarder_return ",
            "forwarder_panic ",
        ] {
            assert_eq!(parse_test_bgp_ingress_exit(Some(raw)), Err(()));
        }
        assert_eq!(parse_test_initial_peer_rejection_at(None), Ok(None));
        assert_eq!(parse_test_initial_peer_rejection_at(Some("2")), Ok(Some(2)));
        for raw in ["", "0", " 2", "2 ", "peer-two"] {
            assert_eq!(parse_test_initial_peer_rejection_at(Some(raw)), Err(()));
        }
    }

    fn spawn_rpki_test_task<F>(
        tasks: &mut JoinSet<()>,
        registry: &mut BTreeMap<Id, RpkiTaskKind>,
        kind: RpkiTaskKind,
        task: F,
    ) -> tokio::task::AbortHandle
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle = tasks.spawn(task);
        assert!(registry.insert(handle.id(), kind).is_none());
        handle
    }

    #[tokio::test]
    async fn rpki_join_results_map_success_and_join_error_ids() {
        let mut tasks = JoinSet::new();
        let mut registry = BTreeMap::new();
        let _ = spawn_rpki_test_task(
            &mut tasks,
            &mut registry,
            RpkiTaskKind::VrpForwarder,
            async {},
        );
        let _ = spawn_rpki_test_task(&mut tasks, &mut registry, RpkiTaskKind::VrpManager, async {
            panic!("mapped panic")
        });

        let mut observations = Vec::new();
        while let Some(result) = tasks.join_next_with_id().await {
            observations.push(observe_rpki_task_exit(result, &mut registry));
        }
        assert!(registry.is_empty());
        assert!(observations.contains(&RpkiTaskExitObservation {
            task: RpkiTaskKind::VrpForwarder,
            outcome: RpkiTaskExitOutcome::Returned,
        }));
        assert!(observations.contains(&RpkiTaskExitObservation {
            task: RpkiTaskKind::VrpManager,
            outcome: RpkiTaskExitOutcome::Panicked,
        }));
    }

    #[tokio::test]
    async fn an_unexpected_return_of_each_rpki_task_notifies_shutdown_and_aborts_the_rest() {
        for kind in [
            RpkiTaskKind::VrpManager,
            RpkiTaskKind::VrpForwarder,
            RpkiTaskKind::RtrClient,
        ] {
            let mut tasks = JoinSet::new();
            let mut registry = BTreeMap::new();
            let (held_tx, held_rx) = oneshot::channel::<()>();
            let (started_tx, started_rx) = oneshot::channel();
            let _ = spawn_rpki_test_task(
                &mut tasks,
                &mut registry,
                RpkiTaskKind::RtrClient,
                async move {
                    let _hold = held_rx;
                    started_tx.send(()).unwrap();
                    std::future::pending::<()>().await;
                },
            );
            started_rx.await.unwrap();
            let _ = spawn_rpki_test_task(&mut tasks, &mut registry, kind, async {});
            let (notice_tx, notice_rx) = oneshot::channel();
            let report =
                supervise_rpki_tasks(tasks, registry, notice_tx, Duration::from_secs(1)).await;
            let notice = notice_rx
                .await
                .expect("every unexpected return initiates shutdown");
            assert_eq!(notice.fallback.primary(), (kind.label(), "returned"));
            assert_eq!(report.primary(), (kind.label(), "returned"));
            assert!(report.resolution_complete);
            assert_eq!(report.remaining_count, 0);
            assert!(held_tx.is_closed(), "the other task was aborted");
        }
    }

    #[tokio::test]
    async fn rpki_abort_drain_prefers_panic_over_clean_first_exit() {
        let mut tasks = JoinSet::new();
        let mut registry = BTreeMap::new();
        let clean = spawn_rpki_test_task(
            &mut tasks,
            &mut registry,
            RpkiTaskKind::VrpForwarder,
            async {},
        );
        while !clean.is_finished() {
            tokio::task::yield_now().await;
        }
        let panic =
            spawn_rpki_test_task(&mut tasks, &mut registry, RpkiTaskKind::VrpManager, async {
                panic!("manager panic")
            });
        while !panic.is_finished() {
            tokio::task::yield_now().await;
        }
        let _ = spawn_rpki_test_task(
            &mut tasks,
            &mut registry,
            RpkiTaskKind::RtrClient,
            std::future::pending(),
        );

        let (notice_tx, notice_rx) = oneshot::channel();
        let supervisor = tokio::spawn(supervise_rpki_tasks(
            tasks,
            registry,
            notice_tx,
            Duration::from_secs(1),
        ));
        let notice = notice_rx.await.unwrap();
        assert_eq!(
            notice.fallback.first_observed,
            Some(RpkiTaskExitObservation {
                task: RpkiTaskKind::VrpForwarder,
                outcome: RpkiTaskExitOutcome::Returned,
            })
        );
        let report = supervisor.await.unwrap();
        assert_eq!(report.panics, vec![RpkiTaskKind::VrpManager]);
        assert_eq!(report.primary(), ("VrpManager", "panic"));
        assert!(report.resolution_complete);
    }

    #[tokio::test]
    async fn rpki_abort_drain_sorts_multiple_panics() {
        let mut tasks = JoinSet::new();
        let mut registry = BTreeMap::new();
        let client =
            spawn_rpki_test_task(&mut tasks, &mut registry, RpkiTaskKind::RtrClient, async {
                panic!("client panic")
            });
        while !client.is_finished() {
            tokio::task::yield_now().await;
        }
        let manager =
            spawn_rpki_test_task(&mut tasks, &mut registry, RpkiTaskKind::VrpManager, async {
                panic!("manager panic")
            });
        while !manager.is_finished() {
            tokio::task::yield_now().await;
        }

        let (notice_tx, _notice_rx) = oneshot::channel();
        let report = supervise_rpki_tasks(tasks, registry, notice_tx, Duration::from_secs(1)).await;
        assert_eq!(
            report.panics,
            vec![RpkiTaskKind::VrpManager, RpkiTaskKind::RtrClient]
        );
        assert_eq!(report.primary(), ("Multiple", "multiple_panics"));
        assert!(report.resolution_complete);
    }

    #[tokio::test]
    async fn rpki_unknown_join_id_is_incomplete() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async {});
        let (notice_tx, _notice_rx) = oneshot::channel();
        let report =
            supervise_rpki_tasks(tasks, BTreeMap::new(), notice_tx, Duration::from_secs(1)).await;
        assert_eq!(report.primary(), ("Unknown", "returned"));
        assert!(!report.resolution_complete);
    }

    #[tokio::test(start_paused = true)]
    async fn rpki_abort_drain_uses_one_deadline_and_reports_remaining_registry() {
        let mut tasks = JoinSet::new();
        let mut registry = BTreeMap::new();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let handle = tasks.spawn_blocking(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        registry.insert(handle.id(), RpkiTaskKind::RtrClient);
        started_rx.await.unwrap();
        let clean = spawn_rpki_test_task(
            &mut tasks,
            &mut registry,
            RpkiTaskKind::VrpForwarder,
            async {},
        );
        while !clean.is_finished() {
            tokio::task::yield_now().await;
        }

        let budget = Duration::from_secs(1);
        let started = tokio::time::Instant::now();
        let (notice_tx, notice_rx) = oneshot::channel();
        let supervisor = tokio::spawn(supervise_rpki_tasks(tasks, registry, notice_tx, budget));
        let notice = notice_rx.await.unwrap();
        assert_eq!(notice.deadline.duration_since(started), budget);
        tokio::task::yield_now().await;
        tokio::time::advance(budget).await;

        let report = supervisor.await.unwrap();
        assert!(!report.resolution_complete);
        assert_eq!(report.remaining_count, 1);
        assert_eq!(report.remaining_classes, vec![RpkiTaskKind::RtrClient]);
        release_tx.send(()).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn rpki_outer_timeout_retains_notice_registry_snapshot() {
        let mut fallback = RpkiFailureReport::new(Some(RpkiTaskExitObservation {
            task: RpkiTaskKind::VrpForwarder,
            outcome: RpkiTaskExitOutcome::Returned,
        }));
        fallback.remaining_classes = vec![RpkiTaskKind::RtrClient];
        fallback.remaining_count = 2;
        let budget = Duration::from_secs(1);
        let notice = RpkiFailureNotice {
            deadline: tokio::time::Instant::now() + budget,
            fallback,
        };
        let supervisor = tokio::spawn(std::future::pending::<RpkiFailureReport>());
        let waiter = tokio::spawn(await_rpki_failure_report(supervisor, Some(notice)));
        tokio::task::yield_now().await;
        tokio::time::advance(budget).await;

        let report = waiter.await.unwrap();
        assert!(!report.resolution_complete);
        assert_eq!(report.remaining_classes, vec![RpkiTaskKind::RtrClient]);
        assert_eq!(report.remaining_count, 2);
    }

    #[tokio::test]
    async fn a_panicked_rpki_supervisor_still_reports_the_first_failure() {
        let fallback = RpkiFailureReport::new(Some(RpkiTaskExitObservation {
            task: RpkiTaskKind::RtrClient,
            outcome: RpkiTaskExitOutcome::Returned,
        }));
        let expected = fallback.first_observed;
        let notice = RpkiFailureNotice {
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            fallback,
        };
        let supervisor = tokio::spawn(async { panic!("injected supervisor panic") });
        let report = await_rpki_failure_report(supervisor, Some(notice)).await;
        assert_eq!(report.first_observed, expected);
    }

    #[test]
    fn signal_handlers_are_registered_before_external_reachability() {
        // Load-bearing startup-order proof: moving any registration below an
        // externally reachable boundary or restoring lazy ctrl_c() makes this
        // test fail without depending on a scheduler race.
        let source = include_str!("main.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        let run = production
            .split_once("async fn run<T>(")
            .expect("daemon run function must remain explicit")
            .1;
        let config_snapshot = run
            .find("let mut config = accepted.config();")
            .expect("runtime config snapshot must remain explicit");
        let registrations = [
            "SignalKind::interrupt()",
            "SignalKind::terminate()",
            "SignalKind::hangup()",
        ];
        let reachability_boundaries = [
            "let mut grpc_handle = tokio::spawn(async move {",
            "BgpListener::bind_dual_with_options(",
            "metrics_server::MetricsListener::bind(",
            "rustbgpd_api::gnmi_dialout::DialoutManager::new(",
        ];

        for registration in registrations {
            let position = run
                .find(registration)
                .unwrap_or_else(|| panic!("missing early signal registration: {registration}"));
            assert!(
                position < config_snapshot,
                "{registration} is not registered first"
            );
            for boundary in reachability_boundaries {
                let boundary_position = run
                    .find(boundary)
                    .unwrap_or_else(|| panic!("missing external boundary: {boundary}"));
                assert!(
                    position < boundary_position,
                    "{registration} follows external boundary {boundary}"
                );
            }
        }
        assert!(run.contains("_ = sigint.recv() => {"));
        assert!(!run.contains("tokio::signal::ctrl_c()"));
    }

    #[tokio::test]
    async fn sighup_reload_metric_outcomes_are_behavioral() {
        let config = Config::load_toml_with_diagnostics(
            &tier_authorized_uds_test_config(
                "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 1179\n\n[global.telemetry]\nlog_format = \"json\"\n",
            ),
            "SIGHUP metric outcome test",
        )
        .unwrap();
        let complete = SighupAuthority {
            admission_hold: Arc::default(),
            deletions: Vec::new(),
            runtime: config.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(config),
            dialout_targets: Vec::new(),
            completion: reload::SighupCompletion::Complete,
        };
        let complete_outcome = Ok(Ok(complete));
        assert_eq!(
            sighup_reload_metric_outcome(&complete_outcome),
            SighupReloadMetricOutcome::Complete
        );

        let rejected_outcome = Ok(Err(SighupReloadError::CoordinatorClosed));
        assert_eq!(
            sighup_reload_metric_outcome(&rejected_outcome),
            SighupReloadMetricOutcome::RejectedNoEffect
        );

        let task_failed: Result<
            Result<SighupAuthority, SighupReloadError>,
            tokio::task::JoinError,
        > = tokio::spawn(async { panic!("test reload task failure") }).await;
        assert_eq!(
            sighup_reload_metric_outcome(&task_failed),
            SighupReloadMetricOutcome::TaskFailed
        );
    }

    /// The SIGHUP lane settles the honor re-drive debt from each acknowledged
    /// outcome and hands it to the next reload plan, plain or coalesced.
    /// Dropping either line silently disables the re-drive.
    #[test]
    fn sighup_lane_carries_the_honor_redrive_debt() {
        let source = include_str!("main.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        assert!(
            production
                .contains("honor_redrive = honor_redrive.after(&authority.completion, trace);"),
            "the settlement arm must update the debt from the acknowledged outcome"
        );
        let plans: Vec<&str> = production
            .match_indices("SighupReloadPlan {")
            .map(|(at, _)| {
                &production[at..production[at..]
                    .find('}')
                    .map_or(production.len(), |end| at + end)]
            })
            .collect();
        assert_eq!(plans.len(), 1, "one SIGHUP plan construction");
        assert!(
            plans[0].contains("honor_redrive,"),
            "the reload plan must carry the debt: {}",
            plans[0]
        );
    }

    #[test]
    fn sighup_coalesced_counts_a_signal_not_a_reload_outcome() {
        let metrics = BgpMetrics::new();
        record_sighup_coalesced(&metrics);

        let gathered = metrics.registry().gather();
        let family = gathered
            .iter()
            .find(|family| family.name() == "bgp_sighup_reload_outcomes_total")
            .expect("SIGHUP outcome family registered");
        let mut outcomes = BTreeSet::new();
        for metric in family.get_metric() {
            let outcome = metric
                .get_label()
                .iter()
                .find(|label| label.name() == "outcome")
                .expect("outcome label")
                .value();
            assert!(outcomes.insert(outcome), "duplicate {outcome} row");
            assert!(
                metric.get_counter().get_value().abs() < f64::EPSILON,
                "coalesced signal must not increment outcome {outcome}"
            );
        }
        assert_eq!(
            outcomes,
            BTreeSet::from([
                "complete",
                "known_partial",
                "rejected_no_effect",
                "task_failed",
            ])
        );
        let coalesced = gathered
            .iter()
            .find(|family| family.name() == "bgp_sighup_signals_coalesced_total")
            .expect("coalesced SIGHUP signal family registered");
        assert_eq!(coalesced.get_metric().len(), 1);
        assert_eq!(coalesced.get_metric()[0].get_label(), []);
        assert!((coalesced.get_metric()[0].get_counter().get_value() - 1.0).abs() < f64::EPSILON);
    }

    /// Real-time ceiling that turns a hung drain into a fast failure.
    const DRAIN_TEST_GUARD: Duration = Duration::from_secs(5);
    /// Test-scale stand-in for `RUNTIME_CONFIG_DRAIN_DEADLINE`. The settlement
    /// wait blocks a real thread, so these tests run on the real clock.
    const DRAIN_TEST_DEADLINE: Duration = Duration::from_millis(50);

    /// A closed coordinator whose permit is held, outside settlement
    /// ownership, by a task that never releases it.
    async fn coordinator_held_outside_settlement() -> RuntimeConfigCoordinator {
        let coordinator = RuntimeConfigCoordinator::new();
        let permit = coordinator.acquire().await.unwrap();
        tokio::spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        coordinator.close();
        coordinator
    }

    #[tokio::test]
    async fn shutdown_drain_stops_waiting_for_a_permit_no_owner_holds() {
        let (log, _guard) = capture_json_log();
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = coordinator_held_outside_settlement().await;
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config::<()>(
                &settlement,
                &coordinator,
                None,
                None,
                DRAIN_TEST_DEADLINE,
                &tokio_util::sync::CancellationToken::new(),
            ),
        )
        .await
        .expect("shutdown drain hung on a coordinator permit no owner holds");
        assert_eq!(drain.coordinator, ShutdownWait::DeadlineExpired);
        assert_eq!(drain.coordinator.abandoned(), Some("deadline_expired"));
        assert!(drain.reload.is_none());
        let fields = shutdown_log(
            &log,
            "ERROR",
            "runtime config coordinator permit is still held outside settlement ownership; continuing shutdown without the coordinator fence",
        );
        assert_eq!(fields["reason"], "deadline_expired");
        assert_eq!(fields["deadline_secs"], DRAIN_TEST_DEADLINE.as_secs());
    }

    #[tokio::test]
    async fn shutdown_drain_stops_waiting_for_a_reload_task_that_never_finishes() {
        let (log, _guard) = capture_json_log();
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = RuntimeConfigCoordinator::new();
        coordinator.close();
        let reload = tokio::spawn(std::future::pending::<()>());
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config(
                &settlement,
                &coordinator,
                Some(reload),
                None,
                DRAIN_TEST_DEADLINE,
                &tokio_util::sync::CancellationToken::new(),
            ),
        )
        .await
        .expect("shutdown drain hung on a reload task that never finishes");
        assert_eq!(drain.coordinator, ShutdownWait::Completed(()));
        assert!(matches!(drain.reload, Some(ShutdownWait::DeadlineExpired)));
        let fields = shutdown_log(
            &log,
            "ERROR",
            "SIGHUP reload task is still running with no settlement owner; continuing shutdown without joining it",
        );
        assert_eq!(fields["reason"], "deadline_expired");
        assert_eq!(fields["deadline_secs"], DRAIN_TEST_DEADLINE.as_secs());
    }

    #[tokio::test]
    async fn shutdown_drain_bounds_capacity_adapter_after_owner_release() {
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = RuntimeConfigCoordinator::new();
        coordinator.close();
        let adapter = tokio::spawn(std::future::pending::<
            Result<dampening_control::Outcome, String>,
        >());
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config::<()>(
                &settlement,
                &coordinator,
                None,
                Some(adapter),
                DRAIN_TEST_DEADLINE,
                &tokio_util::sync::CancellationToken::new(),
            ),
        )
        .await
        .expect("shutdown drain hung on an adapter with no settlement owner");
        assert_eq!(drain.coordinator, ShutdownWait::Completed(()));
        assert!(drain.reload.is_none());
        assert!(matches!(
            drain.dampening_control,
            Some(ShutdownWait::DeadlineExpired)
        ));
    }

    #[tokio::test]
    async fn second_signal_skipping_the_dampening_wait_is_not_a_failure() {
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = RuntimeConfigCoordinator::new();
        coordinator.close();
        let adapter = tokio::spawn(std::future::pending::<
            Result<dampening_control::Outcome, String>,
        >());
        let stop_waiting = tokio_util::sync::CancellationToken::new();
        stop_waiting.cancel();
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config::<()>(
                &settlement,
                &coordinator,
                None,
                Some(adapter),
                Duration::from_secs(3600),
                &stop_waiting,
            ),
        )
        .await
        .expect("shutdown drain hung on a cancelled wait");
        assert!(matches!(
            drain.dampening_control,
            Some(ShutdownWait::SecondSignal)
        ));
        assert!(!dampening_control_drain_failed(drain.dampening_control));
    }

    #[tokio::test]
    async fn dampening_wait_outcomes_set_the_failure_flag() {
        let stopped = Ok(Ok(dampening_control::Outcome::Stopped));
        assert!(!dampening_control_drain_failed(None));
        assert!(!dampening_control_drain_failed(Some(
            ShutdownWait::Completed(stopped)
        )));
        assert!(!dampening_control_drain_failed(Some(
            ShutdownWait::SecondSignal
        )));
        assert!(dampening_control_drain_failed(Some(
            ShutdownWait::DeadlineExpired
        )));
        assert!(dampening_control_drain_failed(Some(
            ShutdownWait::Completed(Ok(Err("boom".to_string())))
        )));
        let panicked = tokio::spawn(async { panic!("adapter panic") })
            .await
            .map(|()| Ok(dampening_control::Outcome::Stopped));
        assert!(dampening_control_drain_failed(Some(
            ShutdownWait::Completed(panicked)
        )));
    }

    #[tokio::test]
    async fn second_signal_ends_a_held_shutdown_drain_immediately() {
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = coordinator_held_outside_settlement().await;
        let reload = tokio::spawn(std::future::pending::<()>());
        let stop_waiting = tokio_util::sync::CancellationToken::new();
        let second_signal = stop_waiting.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            second_signal.cancel();
        });
        // A deadline far beyond the guard: only the signal can end these waits.
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config(
                &settlement,
                &coordinator,
                Some(reload),
                None,
                Duration::from_secs(3600),
                &stop_waiting,
            ),
        )
        .await
        .expect("a second signal did not end the held shutdown drain");
        assert_eq!(drain.coordinator, ShutdownWait::SecondSignal);
        assert!(matches!(drain.reload, Some(ShutdownWait::SecondSignal)));

        // A stage that is already complete is not reported as skipped.
        assert_eq!(
            shutdown_wait(None, &stop_waiting, std::future::ready(7)).await,
            ShutdownWait::Completed(7)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn begin_close_waits_for_the_turn_not_just_admission() {
        for acknowledge in [true, false] {
            let stop = tokio_util::sync::CancellationToken::new();
            let (tx, mut rx) = mpsc::channel(1);
            let mut close = std::pin::pin!(begin_rib_outbound_close(
                &tx,
                RIB_BEGIN_CLOSE_DEADLINE,
                &stop
            ));
            let update = tokio::select! {
                biased;
                outcome = &mut close => panic!("closed before dispatch: {outcome:?}"),
                update = rx.recv() => update.unwrap(),
            };
            let RibUpdate::BeginClose { reply } = update else {
                panic!("expected BeginClose");
            };
            if acknowledge {
                reply.send(()).unwrap();
            } else {
                drop(reply);
            }
            assert_eq!(close.await, ShutdownWait::Completed(acknowledge));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn begin_close_shares_one_deadline_between_queue_and_held_turn() {
        let stop = tokio_util::sync::CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(1);
        let slot = tx.reserve().await.unwrap();
        let started = tokio::time::Instant::now();
        let actor = async {
            tokio::time::advance(Duration::from_secs(4)).await;
            drop(slot);
            let Some(RibUpdate::BeginClose { reply }) = rx.recv().await else {
                panic!("expected BeginClose");
            };
            reply
        };
        let (outcome, reply) = tokio::join!(
            biased;
            begin_rib_outbound_close(&tx, RIB_BEGIN_CLOSE_DEADLINE, &stop),
            actor
        );
        assert_eq!(outcome, ShutdownWait::DeadlineExpired);
        assert_eq!(started.elapsed(), RIB_BEGIN_CLOSE_DEADLINE);
        assert!(reply.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn begin_close_gives_up_on_a_full_rib_queue_at_its_deadline() {
        let stop_waiting = tokio_util::sync::CancellationToken::new();
        let (rib_tx, rib_rx) = mpsc::channel(1);
        let slot = rib_tx.reserve().await.unwrap();
        let started = tokio::time::Instant::now();
        let expired = tokio::time::timeout(
            2 * RIB_BEGIN_CLOSE_DEADLINE,
            begin_rib_outbound_close(&rib_tx, RIB_BEGIN_CLOSE_DEADLINE, &stop_waiting),
        )
        .await
        .expect("the wait is bounded by its own deadline");
        assert_eq!(expired, ShutdownWait::DeadlineExpired);
        assert_eq!(started.elapsed(), RIB_BEGIN_CLOSE_DEADLINE);
        assert!(!stop_waiting.is_cancelled());
        drop(slot);
        drop(rib_rx);
        assert_eq!(
            begin_rib_outbound_close(&rib_tx, RIB_BEGIN_CLOSE_DEADLINE, &stop_waiting).await,
            ShutdownWait::Completed(false)
        );
    }

    #[tokio::test]
    async fn shutdown_drain_returns_to_the_watchdog_for_an_owner_registered_mid_drain() {
        // The acquire-to-registration gap: the permit is held with no owner
        // when the drain passes its idle check, and the owner registers while
        // the bounded permit wait is already running. An owner registered
        // before the idle check would be held by that wait alone and would
        // never reach the guard under test.
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = RuntimeConfigCoordinator::new();
        let permit = coordinator.acquire().await.unwrap();
        coordinator.close();
        let stop_waiting = tokio_util::sync::CancellationToken::new();
        let drain = tokio::spawn({
            let (settlement, coordinator) = (settlement.clone(), coordinator.clone());
            let stop_waiting = stop_waiting.clone();
            async move {
                drain_runtime_config::<()>(
                    &settlement,
                    &coordinator,
                    None,
                    None,
                    Duration::from_secs(3600),
                    &stop_waiting,
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!drain.is_finished(), "drain ended with the permit held");
        let (operation, executor_guard) = settlement.register_owned(
            RuntimeConfigOperationKind::PolicySet,
            coordinator.clone(),
            permit,
            DaemonGate::new(),
            None,
            None,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        // A second signal ends the permit wait at once; the owner must send
        // the drain back to the watchdog wait instead of out of the function.
        stop_waiting.cancel();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let abandoned_while_owned = drain.is_finished();
        // Settle before asserting: an owner dropped unsettled would fail-stop
        // this test process.
        assert!(operation.try_settle());
        drop(executor_guard);
        let drain = tokio::time::timeout(DRAIN_TEST_GUARD, drain)
            .await
            .expect("shutdown drain did not finish after the owner settled")
            .unwrap();
        assert!(
            !abandoned_while_owned,
            "shutdown stopped waiting for an owned runtime-config operation"
        );
        assert_eq!(drain.coordinator, ShutdownWait::Completed(()));
    }

    #[tokio::test]
    async fn an_owner_registering_after_the_drain_was_abandoned_never_mutates() {
        // The abandon branch can race a task that took the permit before the
        // coordinator closed and has not registered yet. Model that task as an
        // `execute_owned` caller that receives the permit only after the drain
        // has given up on it: the drain saw a held permit with no owner, and
        // the registration happens with shutdown already begun.
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = RuntimeConfigCoordinator::new();
        let daemon_gate = DaemonGate::new();
        let permit = coordinator.acquire().await.unwrap();
        let body_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_owner = tokio::spawn({
            let (settlement, coordinator) = (settlement.clone(), coordinator.clone());
            let daemon_gate = daemon_gate.clone();
            let body_ran = Arc::clone(&body_ran);
            async move {
                settlement
                    .execute_owned(
                        RuntimeConfigOperationKind::PolicySet,
                        coordinator,
                        daemon_gate,
                        Arc::new(std::sync::atomic::AtomicBool::new(true)),
                        move |_operation| async move {
                            body_ran.store(true, std::sync::atomic::Ordering::SeqCst);
                            OwnedRuntimeConfigOutcome::<(), tonic::Status>::AcknowledgedAuthority(())
                        },
                    )
                    .await
            }
        });

        daemon_gate.begin_shutdown();
        let stop_waiting = tokio_util::sync::CancellationToken::new();
        stop_waiting.cancel();
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config::<()>(
                &settlement,
                &coordinator,
                None,
                None,
                Duration::from_secs(3600),
                &stop_waiting,
            ),
        )
        .await
        .expect("the drain did not give up on a permit no owner holds");
        assert_eq!(drain.coordinator, ShutdownWait::SecondSignal);

        // Only now does the late task get the permit and register.
        drop(permit);
        let status = tokio::time::timeout(DRAIN_TEST_GUARD, late_owner)
            .await
            .expect("the late owner did not finish")
            .unwrap()
            .expect_err("an owner registered after shutdown began must be rejected");
        assert!(
            !body_ran.load(std::sync::atomic::Ordering::SeqCst),
            "a mutation started after shutdown stopped waiting for its permit"
        );
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), "runtime config coordinator is closed");
        assert!(!settlement.has_owner());
        tokio::time::timeout(DRAIN_TEST_GUARD, coordinator.wait_until_drained())
            .await
            .expect("the late owner kept the coordinator permit");
    }

    /// Serializes the tests that raise a process-wide signal. A `raise`
    /// notifies every `Signal` stream registered for that kind anywhere in
    /// the process, so two listeners alive at once would cancel each other's
    /// token. Each test registers its streams while holding this, after any
    /// earlier raise has been delivered, and a stream never sees a signal
    /// raised before it was created.
    static SIGNAL_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn a_signal_during_coordinated_shutdown_stops_waiting() {
        use tokio::signal::unix::{SignalKind, signal};
        let _signals = SIGNAL_TEST_LOCK.lock().await;
        // SIGUSR1/SIGUSR2 stand in for SIGINT/SIGTERM so the raise cannot
        // reach the daemon's real listeners; the sibling signal test holds
        // the same lock so the two never overlap.
        let stop_waiting = stop_waiting_on_signal(
            signal(SignalKind::user_defined1()).unwrap(),
            signal(SignalKind::user_defined2()).unwrap(),
            RuntimeConfigSettlementWatchdog::new(),
        );
        tokio::task::yield_now().await;
        assert!(!stop_waiting.is_cancelled());
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGUSR2).unwrap();
        tokio::time::timeout(DRAIN_TEST_GUARD, stop_waiting.cancelled())
            .await
            .expect("a termination signal during shutdown did not stop the waits");
    }

    #[tokio::test]
    async fn a_signal_with_no_owner_fences_nothing_and_a_late_registrant_is_refused() {
        use tokio::signal::unix::{SignalKind, signal};
        let _signals = SIGNAL_TEST_LOCK.lock().await;
        // The real signal task against a production watchdog: fencing anything
        // here would `_exit(70)` this test process, so surviving it proves the
        // no-owner signal fenced nothing. A permit holder that registers only
        // after the signal is then refused by the gate rule, never fenced.
        let settlement = RuntimeConfigSettlementWatchdog::new();
        let coordinator = RuntimeConfigCoordinator::new();
        let daemon_gate = DaemonGate::new();
        let permit = coordinator.acquire().await.unwrap();
        let body_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_owner = tokio::spawn({
            let (settlement, coordinator) = (settlement.clone(), coordinator.clone());
            let daemon_gate = daemon_gate.clone();
            let body_ran = Arc::clone(&body_ran);
            async move {
                settlement
                    .execute_owned(
                        RuntimeConfigOperationKind::PolicySet,
                        coordinator,
                        daemon_gate,
                        Arc::new(std::sync::atomic::AtomicBool::new(true)),
                        move |_operation| async move {
                            body_ran.store(true, std::sync::atomic::Ordering::SeqCst);
                            OwnedRuntimeConfigOutcome::<(), tonic::Status>::AcknowledgedAuthority(())
                        },
                    )
                    .await
            }
        });
        daemon_gate.begin_shutdown();
        let stop_waiting = stop_waiting_on_signal(
            signal(SignalKind::user_defined1()).unwrap(),
            signal(SignalKind::user_defined2()).unwrap(),
            settlement.clone(),
        );
        tokio::task::yield_now().await;
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGUSR1).unwrap();
        tokio::time::timeout(DRAIN_TEST_GUARD, stop_waiting.cancelled())
            .await
            .expect("the signal did not stop the waits");
        let drain = tokio::time::timeout(
            DRAIN_TEST_GUARD,
            drain_runtime_config::<()>(
                &settlement,
                &coordinator,
                None,
                None,
                Duration::from_secs(3600),
                &stop_waiting,
            ),
        )
        .await
        .expect("the drain did not give up on a permit no owner holds");
        assert_eq!(drain.coordinator, ShutdownWait::SecondSignal);

        drop(permit);
        let status = tokio::time::timeout(DRAIN_TEST_GUARD, late_owner)
            .await
            .expect("the late owner did not finish")
            .unwrap()
            .expect_err("an owner registered after the signal must be refused");
        assert!(!body_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(!settlement.has_owner());
    }

    #[test]
    fn leaving_the_runtime_neither_waits_for_nor_breaks_a_blocked_task() {
        // Dropping the runtime instead waits for the task, so `left` is not
        // sent. `shutdown_background` closes the timers under the task, so
        // `finished` is not sent.
        let guard = Duration::from_secs(5);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (started_tx, started) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, finished) = std::sync::mpsc::channel();
        runtime.spawn(async move {
            tokio::task::block_in_place(|| {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            tokio::time::sleep(Duration::from_millis(1)).await;
            finished_tx.send(()).unwrap();
        });
        started.recv_timeout(guard).unwrap();
        let (left_tx, left) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            leave_daemon_runtime(runtime);
            left_tx.send(())
        });
        let left = left.recv_timeout(guard);
        release.send(()).unwrap();
        assert!(left.is_ok(), "leaving the runtime waited for a task");
        assert!(
            finished.recv_timeout(guard).is_ok(),
            "the task could not use its timers"
        );
    }

    #[derive(Default)]
    struct FlushFailure {
        flushes: usize,
    }

    impl std::io::Write for FlushFailure {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected flush failure",
            ))
        }
    }

    #[test]
    fn stdout_write_success_flush_failure_and_variants_remain_distinct() {
        let mut writer = FlushFailure::default();
        let result = write_stdout_with(&mut writer, |output| output.write_all(b"complete"));
        assert!(matches!(result, Err(StdoutWriteError::BrokenPipe)));
        assert_eq!(writer.flushes, 1, "terminal flush must run exactly once");
        let broken = StdoutWriteError::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        let other = StdoutWriteError::from(std::io::Error::other("other"));
        assert!(matches!(broken, StdoutWriteError::BrokenPipe));
        assert!(matches!(other, StdoutWriteError::Other(_)));
    }

    /// Load-bearing proof: deleting the field-5 projection (or defaulting it
    /// absent) makes both explicit-presence assertions red.
    #[test]
    fn bfd_status_projection_preserves_remote_admin_down_presence() {
        let mut status = bfd_runtime::BfdStatus {
            peer: "192.0.2.1".parse().unwrap(),
            peer_interface: String::new(),
            state: rustbgpd_bfd::SessionState::Down,
            diagnostic: rustbgpd_bfd::Diagnostic::None,
            strict: true,
            remote_admin_down: true,
            multihop: false,
        };

        let projected = bfd_status_to_proto(&status);
        assert_eq!(projected.remote_administrative_down, Some(true));
        assert!(!projected.multihop);

        status.remote_admin_down = false;
        status.multihop = true;
        let projected = bfd_status_to_proto(&status);
        assert_eq!(projected.remote_administrative_down, Some(false));
        assert!(
            projected.multihop,
            "RFC 5883 mode must reach the public snapshot"
        );
    }

    /// BFD rows and events keep a bare address beside a scoped peer's
    /// interface; numbered peers report none.
    #[test]
    fn bfd_projections_carry_the_peer_interface() {
        let mut status = bfd_runtime::BfdStatus {
            peer: "192.0.2.1".parse().unwrap(),
            peer_interface: String::new(),
            state: rustbgpd_bfd::SessionState::Up,
            diagnostic: rustbgpd_bfd::Diagnostic::None,
            strict: false,
            remote_admin_down: false,
            multihop: false,
        };
        assert_eq!(bfd_status_to_proto(&status).peer_interface, "");
        status.peer = "fe80::1".parse().unwrap();
        status.peer_interface = "eth0".to_string();
        let projected = bfd_status_to_proto(&status);
        assert_eq!(
            (
                projected.peer_address.as_str(),
                projected.peer_interface.as_str()
            ),
            ("fe80::1", "eth0")
        );

        let event = bfd_runtime_event_to_bgp_event(&bfd_runtime::BfdRuntimeEvent {
            peer: "fe80::1".parse().unwrap(),
            peer_interface: "eth0".to_string(),
            old_state: rustbgpd_bfd::SessionState::Init,
            new_state: rustbgpd_bfd::SessionState::Up,
            diagnostic: rustbgpd_bfd::Diagnostic::None,
            timestamp_unix_ms: 0,
        });
        assert_eq!(event.peer_address, "fe80::1");
        let Some(rustbgpd_api::proto::bgp_event::Payload::Bfd(payload)) = event.payload else {
            panic!("BFD payload");
        };
        assert_eq!(
            (
                payload.peer_address.as_str(),
                payload.peer_interface.as_str()
            ),
            ("fe80::1", "eth0")
        );
    }

    async fn assert_bridge_gap(
        mut rx: impl tokio_stream::Stream<
            Item = Result<
                rustbgpd_api::proto::BgpEvent,
                tokio_stream::wrappers::errors::BroadcastStreamRecvError,
            >,
        > + Unpin,
        category: rustbgpd_api::proto::EventCategory,
    ) {
        use rustbgpd_api::proto::{BgpEventType, bgp_event::Payload};
        use tokio_stream::StreamExt;

        let gap = rx.next().await.unwrap().unwrap();
        assert_eq!(gap.category, category as i32);
        assert_eq!(gap.event_type, BgpEventType::StreamLagged as i32);
        let Some(Payload::StreamLag(lag)) = gap.payload else {
            panic!("missing bridge lag payload");
        };
        assert_eq!(lag.source_category, category as i32);
        assert_eq!(lag.missed_count, 1);
        for stamp in [2, 3] {
            assert_eq!(rx.next().await.unwrap().unwrap().timestamp_unix_ms, stamp);
        }
        assert!(rx.next().await.is_none());
    }

    #[tokio::test]
    async fn fib_bridge_gap_precedes_surviving_routes() {
        let (tx, rx) = broadcast::channel(2);
        let events = rustbgpd_api::server::BridgeEvents::new(2);
        let watcher = events.subscribe_with_gaps();
        let metrics = BgpMetrics::new();
        let second = events.subscribe_with_gaps();
        let bridge = spawn_fib_dataplane_event_bridge(rx, events, metrics.clone());
        for timestamp_unix_ms in 1..=3 {
            tx.send(fib_runtime::FibRuntimeEvent {
                kind: fib_runtime::FibRuntimeEventKind::Installed,
                table_name: "edge".to_string(),
                table_id: 1000,
                metric: 200,
                prefix: rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                    "192.0.2.0".parse().unwrap(),
                    24,
                )),
                next_hop: None,
                peer: None,
                peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                timestamp_unix_ms,
                reason: String::new(),
            })
            .unwrap();
        }
        drop(tx);
        bridge.await.unwrap();
        assert_bridge_gap(watcher, rustbgpd_api::proto::EventCategory::Dataplane).await;
        assert_bridge_gap(second, rustbgpd_api::proto::EventCategory::Dataplane).await;
        assert_bridge_loss_counted_once(&metrics, "dataplane_route");
    }

    #[tokio::test]
    async fn bfd_bridge_gap_precedes_surviving_transitions() {
        let (tx, rx) = broadcast::channel(2);
        let events = rustbgpd_api::server::BridgeEvents::new(2);
        let watcher = events.subscribe_with_gaps();
        let metrics = BgpMetrics::new();
        let second = events.subscribe_with_gaps();
        let bridge = spawn_bfd_event_bridge(rx, events, metrics.clone());
        for timestamp_unix_ms in 1..=3 {
            tx.send(bfd_runtime::BfdRuntimeEvent {
                peer: "192.0.2.1".parse().unwrap(),
                peer_interface: String::new(),
                old_state: rustbgpd_bfd::SessionState::Init,
                new_state: rustbgpd_bfd::SessionState::Up,
                diagnostic: rustbgpd_bfd::Diagnostic::None,
                timestamp_unix_ms,
            })
            .unwrap();
        }
        drop(tx);
        bridge.await.unwrap();
        assert_bridge_gap(watcher, rustbgpd_api::proto::EventCategory::Bfd).await;
        assert_bridge_gap(second, rustbgpd_api::proto::EventCategory::Bfd).await;
        assert_bridge_loss_counted_once(&metrics, "bfd");
    }

    fn assert_bridge_loss_counted_once(metrics: &BgpMetrics, source: &str) {
        let family = metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_event_stream_lagged_total")
            .unwrap();
        let [row] = family.get_metric() else {
            panic!("expected one source of lost events");
        };
        assert!(
            row.get_label()
                .iter()
                .any(|l| l.name() == "source" && l.value() == source)
        );
        assert!((row.get_counter().get_value() - 1.0).abs() < f64::EPSILON);
    }

    /// A BFD event's summary, the line `rbgp events watch` prints, names a
    /// link-local peer in scoped form; a numbered peer is unchanged.
    #[test]
    fn bfd_event_summary_names_the_scoped_peer() {
        let summary = |peer: &str, interface: &str| {
            bfd_runtime_event_to_bgp_event(&bfd_runtime::BfdRuntimeEvent {
                peer: peer.parse().unwrap(),
                peer_interface: interface.to_string(),
                old_state: rustbgpd_bfd::SessionState::Init,
                new_state: rustbgpd_bfd::SessionState::Up,
                diagnostic: rustbgpd_bfd::Diagnostic::None,
                timestamp_unix_ms: 0,
            })
            .summary
        };
        assert_eq!(
            summary("fe80::1", "eth0"),
            "bfd fe80::1%eth0 Init → Up (none)"
        );
        assert_eq!(summary("192.0.2.1", ""), "bfd 192.0.2.1 Init → Up (none)");
    }

    /// FIB and BLACKHOLE rows and FIB events keep a bare address beside a
    /// scoped source neighbor's interface; numbered rows report none.
    #[test]
    fn dataplane_projections_carry_the_source_interface() {
        let prefix: rustbgpd_wire::Prefix = rustbgpd_wire::Prefix::V4(
            rustbgpd_wire::Ipv4Prefix::new("192.0.2.0".parse().unwrap(), 24),
        );
        let scoped = Some(Arc::<str>::from("eth0"));
        let scope = fib::interface_scope("eth0");
        let link_local: std::net::IpAddr = "fe80::1".parse().unwrap();
        let mut fib = fib_runtime::FibRuntimeStatus::new(
            prefix,
            fib_runtime::FibStatusValue {
                table_name: "edge".into(),
                table_id: 1000,
                metric: 200,
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                next_hop: None,
                next_hops: fib_runtime::FibNextHops::None,
                peer: Some(link_local),
                peer_scope: scope,
                state: fib_runtime::FibRuntimeState::Installed,
                reason: "owned".into(),
                sampling: None,
                detail: None,
            },
        );
        let row = rustbgpd_api::fib_status::fib_status_to_proto(&fib);
        assert_eq!(
            (row.peer_address.as_str(), row.peer_interface.as_str()),
            ("fe80::1", "eth0")
        );
        fib.peer = Some("192.0.2.9".parse().unwrap());
        fib.peer_scope = rustbgpd_rib::route::AspaContextId::DEFAULT;
        assert_eq!(
            rustbgpd_api::fib_status::fib_status_to_proto(&fib).peer_interface,
            ""
        );

        let row = blackhole_status_to_proto(&blackhole::BlackholeStatus {
            prefix,
            peer: link_local,
            peer_interface: scoped,
            state: blackhole::BlackholeState::Installed,
            reason: "owned".to_string(),
        });
        assert_eq!(
            (row.peer_address.as_str(), row.peer_interface.as_str()),
            ("fe80::1", "eth0")
        );

        let event = fib_runtime_event_to_bgp_event(&fib_runtime::FibRuntimeEvent {
            kind: fib_runtime::FibRuntimeEventKind::Installed,
            table_name: "edge".to_string(),
            table_id: 1000,
            metric: 200,
            prefix,
            next_hop: None,
            peer: Some(link_local),
            peer_scope: scope,
            timestamp_unix_ms: 0,
            reason: String::new(),
        });
        assert_eq!(event.peer_address, "fe80::1");
        let Some(rustbgpd_api::proto::bgp_event::Payload::DataplaneRoute(payload)) = event.payload
        else {
            panic!("dataplane route payload");
        };
        assert_eq!(
            (
                payload.peer_address.as_str(),
                payload.peer_interface.as_str()
            ),
            ("fe80::1", "eth0")
        );
    }

    fn unique_temp_path(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("rustbgpd-{name}-{suffix}.toml"))
    }

    #[test]
    fn forwarding_loss_survives_renewal_and_offline_edge_removal() {
        use forwarding_state::ForwardingState;
        use rustbgpd_transport::LocalForwardingState;
        let empty: Config = toml::from_str("[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'").unwrap();
        let (_dir, store) = marker_store();
        let running = ForwardingState::new(&empty);
        running.publish_evpn(true);
        #[cfg(target_os = "linux")]
        running.set_srv6(true);
        store.record_losses(running.shutdown_families(), Duration::ZERO);
        store
            .write_selected(Duration::from_mins(2), Some("checkpoint"))
            .unwrap();
        store.record_losses(running.shutdown_families(), Duration::from_mins(2));
        let cold = GrRestartMarkerStore::new(store.directory.clone());
        let until = StdInstant::now() + Duration::from_secs(10);
        let after = ForwardingState::new(&empty).with_restart_loss(cold.restart_loss(until));
        assert_eq!(after.kernel_families(), running.kernel_families());
        assert_eq!(after.shutdown_families(), [false; 4]);
        assert_eq!(
            cold.read()
                .unwrap()
                .unwrap()
                .checkpoint_generation
                .as_deref(),
            Some("checkpoint")
        );
        for name in LOSS_FILES {
            cold.loss_file(name)
                .write_inner(Duration::ZERO, None, MarkerFaultPoint::None)
                .unwrap();
        }
        let expired = ForwardingState::new(&empty).with_restart_loss(cold.restart_loss(until));
        assert_eq!(expired.kernel_families(), []);
    }

    /// A kernel table that leaves the file while the daemon is down: only the
    /// neighbors of its VRF learn that forwarding did not survive.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_vrf_remembers_its_own_forwarding_loss() {
        use rustbgpd_transport::LocalForwardingState;
        let config = |tables: &str| -> Config {
            let vrfs = ["blue", "red"].map(|vrf| {
                format!(
                    "[[vrfs]]\nname='{vrf}'\ndevice='{vrf}0'\ntable_id={}\n",
                    vrf.len()
                )
            });
            toml::from_str(&format!(
                "[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n\
                 [global.telemetry]\nlog_format='json'\n\
                 [[neighbors]]\naddress='192.0.2.1'\nremote_asn=65002\n{}{tables}",
                vrfs.concat()
            ))
            .unwrap()
        };
        let (_dir, store) = marker_store();
        let start = |config: &Config| {
            let (now, metrics) = (tokio::time::Instant::now(), BgpMetrics::new());
            let until = now.into_std() + loss_retention(config);
            let global = forwarding_state::ForwardingState::new(config)
                .with_restart_loss(store.restart_loss(until));
            let (vrfs, _) = vrf_runtime::VrfRuntimes::new(metrics, None);
            for vrf in config.plain_vrfs() {
                let loss = store.for_vrf(&vrf.name).restart_loss(until);
                open_vrf(&vrfs, config, vrf, &[], (now, None), &store.directory, loss);
            }
            (global, vrfs)
        };
        let families = |(global, vrfs): &(_, vrf_runtime::VrfRuntimes)| {
            let global: &forwarding_state::ForwardingState = global;
            let vrfs =
                (vrfs.tables().into_iter()).map(|(_, vrf)| vrf.forwarding_state.kernel_families());
            std::iter::once(global.kernel_families())
                .chain(vrfs)
                .collect::<Vec<_>>()
        };
        let ipv4 = vec![(Afi::Ipv4, Safi::Unicast)];
        let expected = [vec![], ipv4, vec![]];

        let with_table =
            config("[[fib_tables]]\nname='b'\nvrf='blue'\nmetric=20\nfamilies=['ipv4_unicast']\n");
        let before = start(&with_table);
        assert_eq!(families(&before), expected);
        // Each table has the longest time that its own sessions promised.
        let (_, blue) = before.1.tables().swap_remove(0);
        (blue.forwarding_state).advertise_retention(Duration::from_mins(62));
        let losses = forwarding_losses(&store, &with_table, &before.0, &before.1, Duration::ZERO);
        assert_eq!(
            losses.iter().map(|l| l.retention).collect::<Vec<_>>(),
            [2, 62, 2].map(Duration::from_mins)
        );
        persist_forwarding_loss(losses).await;
        let written = (store.for_vrf("blue").loss_file(LOSS_FILES[0]).read())
            .unwrap()
            .unwrap();
        assert_eq!(written.duration, Some(Duration::from_mins(62)));
        let later = StdInstant::now() + Duration::from_mins(90);
        let inherited = store.for_vrf("blue").inherited_losses(later);
        assert!(inherited[0].unwrap() > StdInstant::now() + Duration::from_mins(61));

        let without = config("");
        let after = start(&without);
        assert_eq!(families(&after), expected);
        // A second stop has nothing new to record.
        let losses = forwarding_losses(&store, &without, &after.0, &after.1, Duration::ZERO);
        assert!(losses.iter().all(|loss| loss.families == [false; 4]));
        // Routes that the cleanup of this start takes out count for their VRF.
        let (_, red) = after.1.tables().swap_remove(1);
        red.forwarding_state.record_fib_recovery([false, true]);
        let recorded =
            |store: &GrRestartMarkerStore| store.loss_file(LOSS_FILES[1]).read().unwrap().is_some();
        assert!(recorded(&store.for_vrf("red")));
        assert!(!recorded(&store.for_vrf("blue")) && !recorded(&store));
        // A removed VRF recorded its loss when its neighbors went.
        before.1.park("blue");
        let losses = forwarding_losses(&store, &with_table, &before.0, &before.1, Duration::ZERO);
        assert_eq!(losses.len(), 2);
    }

    /// A prepared restart on a disk that hangs while a loss file is written:
    /// the stop goes on, and the renewal of the marker does not wait for it.
    #[tokio::test]
    async fn a_hanging_loss_write_holds_up_neither_the_stop_nor_the_marker() {
        let (_dir, store) = marker_store();
        let duration = Duration::from_mins(2);
        store.write_selected(duration, None).unwrap();
        let first = store.read().unwrap().unwrap();
        let hanging = store.loss_file(LOSS_FILES[1]);
        let (holds, held) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let disk = std::thread::spawn(move || {
            let _guard = hanging.io_lock.lock().unwrap();
            holds.send(()).unwrap();
            let _ = released.recv();
        });
        held.recv().unwrap();
        // Nothing but the time limit ends this wait.
        tokio::time::pause();
        let loss = TableLoss {
            store: store.clone(),
            families: [false, true, false, false],
            retention: duration,
        };
        persist_forwarding_loss(vec![loss]).await;
        tokio::time::resume();
        renew_gr_restart_marker(&store, duration * 2, None)
            .await
            .expect("the marker is written while the loss file hangs");
        assert_ne!(store.read().unwrap().unwrap(), first);
        drop(release);
        disk.join().unwrap();
    }

    /// A start that reads the losses from a disk that hangs: it goes on, and no
    /// family is claimed as preserved until the files are read. The timers of
    /// this config say nothing about the time that is on the disk.
    #[tokio::test]
    async fn a_hanging_disk_at_the_start_counts_every_family_as_lost() {
        use rustbgpd_transport::LocalForwardingState as _;
        let config: Config = toml::from_str("[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'").unwrap();
        let (_dir, store) = marker_store();
        store.record_losses([false, true, false, false], Duration::from_mins(62));
        let hanging = store.loss_file(LOSS_FILES[1]);
        let (holds, held) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let disk = std::thread::spawn(move || {
            let _guard = hanging.io_lock.lock().unwrap();
            holds.send(()).unwrap();
            let _ = released.recv();
        });
        held.recv().unwrap();
        tokio::time::pause();
        let losses = load_forwarding_loss(&store, StdInstant::now()).await;
        tokio::time::resume();
        let state = forwarding_state::ForwardingState::new(&config).with_restart_loss(losses);
        assert_eq!(state.kernel_families().len(), 5);
        assert_eq!(state.shutdown_families(), [false; 4]);
        drop(release);
        disk.join().unwrap();
        // The late answer ends the wait and keeps what is on the disk.
        let deadline = StdInstant::now() + Duration::from_secs(30);
        while state.kernel_families().len() == 5 {
            assert!(StdInstant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(state.kernel_families(), [(Afi::Ipv6, Safi::Unicast)]);
    }

    #[test]
    fn a_stop_counts_the_timers_of_earlier_opens() {
        use forwarding_state::ForwardingState;
        use rustbgpd_transport::LocalForwardingState as _;
        let config: Config = toml::from_str("[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'\n[[neighbors]]\naddress='192.0.2.1'\nremote_asn=65002\ngraceful_restart=true\ngr_restart_time=120\n").unwrap();
        let state = ForwardingState::new(&config);
        assert_eq!(losses_of_stop(&state, &config).1, Duration::from_mins(2));
        // A session from before a reload that took LLGR away, then a new one.
        state.advertise_retention(Duration::from_mins(62));
        state.advertise_retention(Duration::from_mins(2));
        assert_eq!(losses_of_stop(&state, &config).1, Duration::from_mins(62));
    }

    #[test]
    fn the_restart_marker_rejects_the_time_of_a_forwarding_loss() {
        let (dir, store) = marker_store();
        store.record_losses([true, false, false, false], Duration::from_mins(2));
        assert!(store.loss_file(LOSS_FILES[0]).read().unwrap().is_some());
        std::fs::rename(
            dir.path().join(LOSS_FILES[0]),
            dir.path().join(GR_RESTART_MARKER_FILE),
        )
        .unwrap();
        assert!(store.read().unwrap_err().contains("duration_ms"));
    }

    #[test]
    fn forwarding_loss_lasts_as_long_as_neighbors_may_hold_the_routes() {
        let global = "[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'\n";
        let llgr = "graceful_restart=true\ngr_restart_time=120\nllgr_stale_time=3600\n";
        let retention = Duration::from_mins(62);
        for neighbors in [
            format!("[[neighbors]]\naddress='192.0.2.1'\nremote_asn=65002\n{llgr}"),
            format!(
                "[peer_groups.g]\n{llgr}[[dynamic_neighbors]]\nprefix='192.0.2.0/24'\npeer_group='g'\nremote_asn=65002\n"
            ),
        ] {
            let config: Config = toml::from_str(&format!("{global}{neighbors}")).unwrap();
            assert_eq!(loss_retention(&config), retention, "{neighbors}");
        }
        // The neighbors count by the OPEN of the old session, so a shorter
        // time in the new config does not end the loss.
        let (_dir, store) = marker_store();
        store.record_losses([false, true, false, false], retention);
        for _ in 0..2 {
            let start = StdInstant::now();
            let loss = store.inherited_losses(start + Duration::from_mins(2));
            let end = loss[1].unwrap();
            assert!(end + Duration::from_secs(30) > start + retention);
            assert!(end <= StdInstant::now() + retention);
            assert_eq!(loss[0], None);
        }
    }

    #[tokio::test]
    async fn a_second_stop_cannot_shorten_an_earlier_forwarding_loss() {
        use forwarding_state::RecoveryWriter as _;
        let (_dir, store) = marker_store();
        let long = Duration::from_mins(62);
        let short = Duration::from_mins(2);
        // Not there at the start: the cleanup of this run records it, before a
        // reload takes LLGR away.
        assert_eq!(store.inherited_losses(StdInstant::now() + long), [None; 4]);
        store.record([false, true, false, false], StdInstant::now() + long);
        let first = store.loss_file(LOSS_FILES[1]).read().unwrap().unwrap();
        // The old IPv6 neighbor is still down. The new session has no LLGR.
        let both = [true, true, false, false];
        let lost = |retention| {
            vec![TableLoss {
                store: store.clone(),
                families: both,
                retention,
            }]
        };
        persist_forwarding_loss(lost(short)).await;
        assert_eq!(store.loss_file(LOSS_FILES[1]).read().unwrap(), Some(first));
        let next = store.inherited_losses(StdInstant::now() + long);
        assert!(next[0].unwrap() <= StdInstant::now() + short);
        assert!(next[1].unwrap() > StdInstant::now() + short);

        // A longer renewal must still extend the short IPv4 loss.
        persist_forwarding_loss(lost(long)).await;
        let renewed = store.inherited_losses(StdInstant::now() + long);
        assert!(renewed[0].unwrap() > StdInstant::now() + short);
    }

    #[test]
    fn a_reboot_with_shorter_timers_keeps_the_forwarding_loss() {
        let (_dir, store) = marker_store();
        let long = Duration::from_mins(62);
        let file = store.loss_file(LOSS_FILES[1]);
        let mut old_boot = sample_gr_restart_clock().unwrap();
        old_boot.boot_id = "12345678-1234-4abc-8def-1234567890ab".to_owned();
        file.write_inner_with_sample(
            long,
            None,
            MarkerFaultPoint::None,
            SystemTime::now(),
            Ok(old_boot),
        )
        .unwrap();
        let written = file.read().unwrap();
        for _ in 0..2 {
            let now = StdInstant::now();
            let end = store.inherited_losses(now + Duration::from_mins(2))[1].unwrap();
            assert!(end > now + Duration::from_mins(61));
            assert!(end <= StdInstant::now() + long);
            assert_eq!(file.read().unwrap(), written);
        }
    }

    /// The FIB task and the startup record a loss without a runtime to wait on.
    #[test]
    fn a_hanging_disk_holds_up_the_record_of_a_recovery_only_briefly() {
        let (dir, store) = marker_store();
        let file = store.loss_file(LOSS_FILES[1]);
        let hanging = file.clone();
        let (holds, held) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let disk = std::thread::spawn(move || {
            let _guard = hanging.io_lock.lock().unwrap();
            holds.send(()).unwrap();
            let _ = released.recv_timeout(Duration::from_secs(5));
        });
        held.recv().unwrap();
        let families = [false, true, false, false];
        let until = StdInstant::now() + Duration::from_mins(2);
        store.record_within(Duration::from_millis(20), families, until);
        assert!(!dir.path().join(LOSS_FILES[1]).exists(), "it has waited");
        drop(release);
        disk.join().unwrap();
        // The late write still lands.
        let deadline = StdInstant::now() + Duration::from_secs(30);
        while file.read().unwrap().is_none() {
            assert!(StdInstant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_clock_set_back_over_a_reboot_cannot_prolong_a_forwarding_loss() {
        let (_dir, store) = marker_store();
        let day = Duration::from_hours(24);
        store
            .loss_file(LOSS_FILES[1])
            .write_inner_with_sample(
                Duration::from_millis(1500),
                None,
                MarkerFaultPoint::None,
                SystemTime::now() + day,
                Err("another boot".to_owned()),
            )
            .unwrap();
        // Its own recorded time is the limit, not the timers of this config.
        let first = store.inherited_losses(StdInstant::now() + day)[1].unwrap();
        assert!(first <= StdInstant::now() + Duration::from_millis(1500));
        std::thread::sleep(Duration::from_millis(1600));
        let second = store.inherited_losses(StdInstant::now() + day)[1];
        assert_eq!(second, None);
    }

    #[test]
    fn an_unreadable_forwarding_loss_ends_like_any_other() {
        let (dir, store) = marker_store();
        // For example the format of a later version.
        std::fs::write(dir.path().join(LOSS_FILES[0]), "version = 4\n").unwrap();
        let until = StdInstant::now() + Duration::from_millis(50);
        assert_eq!(
            store.inherited_losses(until),
            [Some(until), None, None, None]
        );
        std::thread::sleep(Duration::from_millis(60));
        let later = StdInstant::now() + Duration::from_mins(2);
        assert_eq!(store.inherited_losses(later), [None; 4]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn forwarding_loss_absent_for_legacy_marker_and_control_plane_shutdown() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, store) = marker_store();
        let path = dir.path().join(GR_RESTART_MARKER_FILE);
        std::fs::write(
            &path,
            include_bytes!("../tests/fixtures/state/v0.90.4/gr-restart.toml"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(store.read().unwrap().unwrap().version, GR_RESTART_MARKER_V3);
        let end = StdInstant::now() + Duration::from_mins(2);
        assert_eq!(store.inherited_losses(end), [None; 4]);
        store.write_selected(Duration::from_mins(2), None).unwrap();
        assert_eq!(store.inherited_losses(end), [None; 4]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    fn marker_store() -> (tempfile::TempDir, GrRestartMarkerStore) {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap();
        (dir, GrRestartMarkerStore::new(Arc::new(pinned)))
    }

    #[test]
    fn released_v074_gr_marker_accepts_bytes_but_preserves_expiry_and_version_refusal() {
        use std::os::unix::fs::PermissionsExt as _;

        let bytes = include_str!("../tests/fixtures/state/v0.74.0/gr-restart.toml");
        let (dir, store) = marker_store();
        let path = dir.path().join(GR_RESTART_MARKER_FILE);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let marker = store.read().unwrap().unwrap();
        assert_eq!(marker.version, 3);
        assert_eq!(marker.checkpoint_generation, None);
        let domain = marker.clock_domain.as_ref().unwrap();
        let sample = GrRestartClockSample {
            boot_id: domain.boot_id.clone(),
            time_namespace_dev: domain.time_namespace_dev,
            time_namespace_ino: domain.time_namespace_ino,
            boottime_offset_secs: domain.boottime_offset_secs,
            boottime_offset_nanos: domain.boottime_offset_nanos,
            boottime_ms: domain.expires_at_boottime_ms - 90_000,
        };
        let wall_now = marker.expires_at - Duration::from_secs(90);
        let resolution =
            resolve_gr_restart_marker(&marker, wall_now, Ok(sample.clone()), Some(20)).unwrap();
        assert_eq!(resolution.remaining, Duration::from_secs(20));
        assert_eq!(resolution.authority, GrRestartExpiryAuthority::Boottime);
        let expired = GrRestartClockSample {
            boottime_ms: domain.expires_at_boottime_ms,
            ..sample
        };
        assert!(
            resolve_gr_restart_marker(&marker, marker.expires_at, Ok(expired), Some(120)).is_none()
        );
        // On another boot/domain the archived wall expiry still forces a cold start.
        assert!(
            resolve_gr_restart_marker(
                &marker,
                marker.expires_at + Duration::from_secs(1),
                Err("different capture clock domain".to_string()),
                Some(120)
            )
            .is_none()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);

        std::fs::write(&path, bytes.replacen("version = 3", "version = 4", 1)).unwrap();
        assert!(
            store
                .read()
                .unwrap_err()
                .contains("unsupported marker version 4")
        );
    }

    /// v0.75.0 wrote this marker together with its warm checkpoint; the
    /// generation must survive decoding so it can bind that bundle.
    #[test]
    fn released_v075_gr_marker_keeps_warm_generation_and_refuses_version_4() {
        use std::os::unix::fs::PermissionsExt as _;

        let bytes = include_str!("../tests/fixtures/state/v0.75.0/gr-restart.toml");
        let (dir, store) = marker_store();
        let path = dir.path().join(GR_RESTART_MARKER_FILE);
        for (contents, accepted) in [
            (bytes.to_string(), true),
            (bytes.replacen("version = 3", "version = 4", 1), false),
        ] {
            std::fs::write(&path, &contents).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let read = store.read();
            if accepted {
                let marker = read.unwrap().unwrap();
                assert_eq!(marker.version, 3);
                assert_eq!(
                    marker.checkpoint_generation.as_deref(),
                    Some("0a75aa2867384f0891a21a3bba339918")
                );
                let domain = marker.clock_domain.as_ref().unwrap();
                let sample = GrRestartClockSample {
                    boot_id: domain.boot_id.clone(),
                    time_namespace_dev: domain.time_namespace_dev,
                    time_namespace_ino: domain.time_namespace_ino,
                    boottime_offset_secs: domain.boottime_offset_secs,
                    boottime_offset_nanos: domain.boottime_offset_nanos,
                    boottime_ms: domain.expires_at_boottime_ms - 90_000,
                };
                let wall_now = marker.expires_at - Duration::from_secs(90);
                let resolution =
                    resolve_gr_restart_marker(&marker, wall_now, Ok(sample), Some(20)).unwrap();
                assert_eq!(resolution.remaining, Duration::from_secs(20));
                assert_eq!(resolution.authority, GrRestartExpiryAuthority::Boottime);
            } else {
                assert!(read.unwrap_err().contains("unsupported marker version 4"));
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
        }
    }

    #[test]
    fn released_v087_v089_v090_gr_marker_binds_bundle_and_refuses_version_4() {
        use std::os::unix::fs::PermissionsExt as _;

        for version in ["0.87.0", "0.89.1", "0.90.4"] {
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/state/v{version}"));
            let bytes = std::fs::read_to_string(fixture.join("gr-restart.toml")).unwrap();
            let manifest: serde_json::Value = serde_json::from_slice(
                &std::fs::read(fixture.join("warm-bundle-v1/manifest.json")).unwrap(),
            )
            .unwrap();
            let (dir, store) = marker_store();
            let path = dir.path().join(GR_RESTART_MARKER_FILE);
            for (contents, accepted) in [
                (bytes.clone(), true),
                (bytes.replacen("version = 3", "version = 4", 1), false),
            ] {
                std::fs::write(&path, &contents).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                let read = store.read();
                if accepted {
                    let marker = read.unwrap().unwrap();
                    assert_eq!(marker.version, 3, "{version}");
                    assert_eq!(
                        marker.checkpoint_generation.as_deref(),
                        manifest["identity"]["checkpoint_generation"].as_str(),
                        "{version}"
                    );
                    let domain = marker.clock_domain.as_ref().unwrap();
                    let sample = GrRestartClockSample {
                        boot_id: domain.boot_id.clone(),
                        time_namespace_dev: domain.time_namespace_dev,
                        time_namespace_ino: domain.time_namespace_ino,
                        boottime_offset_secs: domain.boottime_offset_secs,
                        boottime_offset_nanos: domain.boottime_offset_nanos,
                        boottime_ms: domain.expires_at_boottime_ms - 90_000,
                    };
                    let wall_now = marker.expires_at - Duration::from_secs(90);
                    let resolution =
                        resolve_gr_restart_marker(&marker, wall_now, Ok(sample.clone()), Some(20))
                            .unwrap();
                    assert_eq!(resolution.remaining, Duration::from_secs(20), "{version}");
                    assert_eq!(
                        resolution.authority,
                        GrRestartExpiryAuthority::Boottime,
                        "{version}"
                    );
                    let expired = GrRestartClockSample {
                        boottime_ms: domain.expires_at_boottime_ms,
                        ..sample
                    };
                    assert!(
                        resolve_gr_restart_marker(
                            &marker,
                            marker.expires_at,
                            Ok(expired),
                            Some(120)
                        )
                        .is_none(),
                        "{version}"
                    );
                } else {
                    assert!(
                        read.unwrap_err().contains("unsupported marker version 4"),
                        "{version}"
                    );
                }
                assert_eq!(
                    std::fs::read_to_string(&path).unwrap(),
                    contents,
                    "{version}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn gr_restart_marker_refuses_named_pipe_without_blocking() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap());
        let store = GrRestartMarkerStore::new(pinned);
        let path = store.display_path();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inode = std::fs::symlink_metadata(&path).unwrap().ino();
        let result =
            crate::test_support::wait_for_pipe_refusal(&path, "GR restart marker", move || {
                store.read()
            });
        let error = result.expect_err("named pipe accepted as a restart marker");
        assert!(error.contains("unsafe type"), "{error}");
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    fn test_clock_sample(boottime_ms: u64) -> GrRestartClockSample {
        GrRestartClockSample {
            boot_id: "12345678-1234-4abc-8def-1234567890ab".to_string(),
            time_namespace_dev: 17,
            time_namespace_ino: 23,
            boottime_offset_secs: -4,
            boottime_offset_nanos: 500_000_000,
            boottime_ms,
        }
    }

    fn write_test_marker(
        store: &GrRestartMarkerStore,
        restart_duration: Duration,
        checkpoint_generation: Option<&str>,
        fault: MarkerFaultPoint,
        wall_now: SystemTime,
        clock_sample: Result<GrRestartClockSample, String>,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        store.write_inner_with_sample(
            restart_duration,
            checkpoint_generation,
            fault,
            wall_now,
            clock_sample,
        )
    }

    fn write_test_v3(
        store: &GrRestartMarkerStore,
        checkpoint_generation: Option<&str>,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        write_test_marker(
            store,
            Duration::from_mins(2),
            checkpoint_generation,
            MarkerFaultPoint::None,
            UNIX_EPOCH + Duration::from_hours(10),
            Ok(test_clock_sample(10_000)),
        )
    }

    fn write_test_legacy(
        store: &GrRestartMarkerStore,
        restart_duration: Duration,
        checkpoint_generation: Option<&str>,
        wall_now: SystemTime,
    ) -> Result<GrRestartMarkerWriteOutcome, GrRestartMarkerWriteError> {
        write_test_marker(
            store,
            restart_duration,
            checkpoint_generation,
            MarkerFaultPoint::None,
            wall_now,
            Err("injected clock sample failure".to_string()),
        )
    }

    fn valid_test_v3(expires_at: SystemTime, expires_at_boottime_ms: u64) -> ValidGrRestartMarker {
        ValidGrRestartMarker {
            version: GR_RESTART_MARKER_V3,
            expires_at,
            checkpoint_generation: None,
            clock_domain: Some(GrRestartClockDomain {
                boot_id: "12345678-1234-4abc-8def-1234567890ab".to_string(),
                time_namespace_dev: 17,
                time_namespace_ino: 23,
                boottime_offset_secs: -4,
                boottime_offset_nanos: 500_000_000,
                expires_at_boottime_ms,
            }),
            duration: None,
            storage_sha256: None,
        }
    }

    fn publish_test_marker_schedule(
        store: &GrRestartMarkerStore,
        checkpoint_generation: Option<&str>,
        faults: &[MarkerFaultPoint],
    ) -> GrRestartMarkerPublicationResult {
        let mut faults = faults.iter().copied();
        publish_gr_restart_marker_with_fallback(checkpoint_generation, |generation| {
            write_test_marker(
                store,
                Duration::from_mins(2),
                generation,
                faults.next().unwrap_or(MarkerFaultPoint::None),
                UNIX_EPOCH + Duration::from_hours(10),
                Ok(test_clock_sample(10_000)),
            )
        })
    }

    fn assert_test_v3_on_disk(store: &GrRestartMarkerStore, checkpoint_generation: Option<&str>) {
        let marker = store.read().unwrap().unwrap();
        assert_eq!(marker.version, GR_RESTART_MARKER_V3);
        assert_eq!(
            marker.checkpoint_generation.as_deref(),
            checkpoint_generation
        );
        assert_eq!(
            marker.clock_domain,
            Some(GrRestartClockDomain {
                boot_id: "12345678-1234-4abc-8def-1234567890ab".to_string(),
                time_namespace_dev: 17,
                time_namespace_ino: 23,
                boottime_offset_secs: -4,
                boottime_offset_nanos: 500_000_000,
                expires_at_boottime_ms: 130_000,
            })
        );
    }

    fn v3_marker_toml() -> String {
        [
            "version = 3",
            "expires_at_unix = 36000",
            "boot_id = \"12345678-1234-4abc-8def-1234567890ab\"",
            "time_namespace_dev = 17",
            "time_namespace_ino = 23",
            "boottime_offset_secs = -4",
            "boottime_offset_nanos = 500000000",
            "expires_at_boottime_ms = 130000",
            "",
        ]
        .join("\n")
    }

    fn load_config_from_toml(name: &str, toml: &str) -> Config {
        let path = unique_temp_path(name);
        std::fs::write(&path, toml).unwrap();
        let config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
        assert_tier_authorized_test_config(&config);
        std::fs::remove_file(&path).ok();
        config
    }

    /// Load-bearing startup truth proof: collapsing either zero-static case
    /// back to the old "dynamic-only" label makes an exact summary red, and
    /// counting ranges as peers breaks the dormant-range wording.
    #[test]
    fn startup_peer_summary_distinguishes_unconfigured_from_dynamic_only() {
        assert_eq!(
            zero_static_peer_summary(0),
            "0 configured static neighbors; 0 dynamic-neighbor acceptance ranges"
        );
        assert_eq!(
            zero_static_peer_summary(2),
            "0 configured static neighbors; 2 dynamic-neighbor acceptance ranges (dynamic-only)"
        );
    }

    #[test]
    fn startup_peer_summary_counts_ports_before_discovery() {
        let mut config: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
interface = "swp1"
remote_asn = "external"
[[neighbors]]
interface = "swp2"
remote_asn = "internal"
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
"#,
        )
        .unwrap();
        assert_eq!(startup_peer_summary(&config), "3 peers (2 eBGP, 1 iBGP)");
        // Vec methods affect only addressed neighbors. Both ports remain.
        config.neighbors.clear();
        assert_eq!(startup_peer_summary(&config), "2 peers (1 eBGP, 1 iBGP)");
    }

    #[test]
    fn panic_report_has_expected_shape_and_no_env_or_args() {
        let dir = tempfile::tempdir().unwrap();
        write_panic_report(
            dir.path(),
            "explicit panic for shape test",
            "src/main.rs:1:1",
            "main",
        )
        .unwrap();

        let report_path = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                let name = p.file_name().unwrap().to_str().unwrap();
                name.starts_with("panic-")
                    && Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
            })
            .expect("one panic report written");
        let body = std::fs::read_to_string(report_path).unwrap();
        let value: toml::Value = toml::from_str(&body).expect("report is valid TOML");

        assert_eq!(
            value.get("message").and_then(toml::Value::as_str),
            Some("explicit panic for shape test")
        );
        assert_eq!(
            value.get("location").and_then(toml::Value::as_str),
            Some("src/main.rs:1:1")
        );
        assert_eq!(
            value.get("thread").and_then(toml::Value::as_str),
            Some("main")
        );
        assert_eq!(
            value.get("version").and_then(toml::Value::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert!(
            value.get("timestamp_unix_seconds").is_some(),
            "timestamp recorded"
        );
        // Human-panic pattern: never environment or argv material.
        assert!(value.get("env").is_none());
        assert!(value.get("args").is_none());
    }

    #[test]
    fn panic_report_stays_in_the_pinned_directory_after_a_chained_symlink_swap() {
        let state = crate::test_support::RuntimeStateRedirect::new();
        let pinned = PinnedRuntimeStateDirectory::prepare(&state.path).unwrap();
        let crash = state.path.join("crash");
        std::fs::create_dir(&crash).unwrap();
        state.redirect();
        let directory =
            open_state_child_directory(&pinned.file, std::ffi::OsStr::new("crash"), true).unwrap();
        write_panic_report_in(
            &directory,
            &crash,
            Duration::from_secs(1),
            "test panic",
            "test location",
            "test thread",
        )
        .unwrap();
        assert_eq!(read_panic_reports(&state.original.join("crash")).len(), 1);
        assert_eq!(std::fs::read_dir(&state.replacement).unwrap().count(), 0);
    }

    /// Every `panic-*.toml` report in `dir`, parsed.
    fn read_panic_reports(dir: &Path) -> Vec<(String, toml::Value)> {
        let mut reports: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| {
                name.starts_with("panic-")
                    && Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
            })
            .map(|name| {
                let body = std::fs::read_to_string(dir.join(&name)).unwrap();
                let value = toml::from_str(&body)
                    .unwrap_or_else(|e| panic!("{name} is not a complete report: {e}"));
                (name, value)
            })
            .collect();
        reports.sort_by(|a, b| a.0.cmp(&b.0));
        reports
    }

    #[test]
    fn panic_reports_in_the_same_millisecond_both_survive() {
        // Load-bearing break: the name carried only the millisecond, so the
        // second report replaced the first, or a truncating open raced the
        // other writer's content.
        let dir = tempfile::tempdir().unwrap();
        let now = Duration::from_millis(1_700_000_000_123);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let writers: Vec<_> = ["first", "second"]
            .into_iter()
            .map(|message| {
                let dir = dir.path().to_path_buf();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    write_panic_report_at(&dir, now, message, "src/main.rs:1:1", message)
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().unwrap();
        }

        let mut messages: Vec<_> = read_panic_reports(dir.path())
            .into_iter()
            .map(|(_, report)| report["message"].as_str().unwrap().to_string())
            .collect();
        messages.sort();
        assert_eq!(messages, ["first", "second"]);
    }

    /// Set in the child process of
    /// [`interrupted_panic_report_leaves_no_partial_report`].
    const PANIC_REPORT_CHILD_DIR: &str = "RUSTBGPD_TEST_PANIC_REPORT_CHILD_DIR";

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_panic_report_leaves_no_partial_report() {
        use std::os::unix::process::ExitStatusExt as _;

        // The child writes one report under a file-size limit smaller than
        // the report, so the kernel kills it (SIGXFSZ) mid-write.
        if let Some(dir) = std::env::var_os(PANIC_REPORT_CHILD_DIR) {
            let message = "x".repeat(64 * 1024);
            let _ = write_panic_report(Path::new(&dir), &message, "src/main.rs:1:1", "main");
            return;
        }
        // Load-bearing break: the report was written in place, so the
        // interrupted write left a truncated `panic-*.toml`.
        if std::process::Command::new("prlimit")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: prlimit is not installed");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("prlimit")
            .args(["--fsize=4096", "--core=0", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::interrupted_panic_report_leaves_no_partial_report",
                "--nocapture",
            ])
            .env(PANIC_REPORT_CHILD_DIR, dir.path())
            .status()
            .unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGXFSZ),
            "the child must die mid-write, got {status}"
        );
        assert!(
            read_panic_reports(dir.path()).is_empty(),
            "an interrupted write must not publish a report"
        );
    }

    /// Set in the child processes of
    /// [`the_last_log_lines_precede_an_exit_and_a_panic`].
    const LAST_LINES_CHILD: &str = "RUSTBGPD_TEST_LAST_LINES_CHILD";

    /// The last log lines reach a healthy reader before `exit_after_logs`
    /// ends the process and before a panic unwinds out of `main`, and the
    /// panic message reaches stderr with the backtrace `RUST_BACKTRACE` asks
    /// for. The process must own stdout and end, so each case runs in a child.
    #[test]
    fn the_last_log_lines_precede_an_exit_and_a_panic() {
        use std::io::{BufRead as _, Read as _};
        use std::os::unix::fs::PermissionsExt as _;

        // More than a pipe holds.
        const LINES: usize = 5_000;
        const LAST_LINES_LOGGED: &str = "every line is logged";
        if let Ok(end) = std::env::var(LAST_LINES_CHILD) {
            init_logging(&[], true).unwrap();
            let state = std::env::current_dir().unwrap();
            install_panic_hook(Arc::new(
                PinnedRuntimeStateDirectory::prepare(&state).unwrap(),
            ));
            let panicked = std::panic::catch_unwind(|| {
                let _flush_logs = FlushLogsOnDrop;
                for line in 0..LINES {
                    info!(line, "last lines");
                }
                eprintln!("{LAST_LINES_LOGGED}");
                if end == "exit" {
                    exit_after_logs(7);
                }
                panic!("the injected panic");
            });
            assert!(panicked.is_err());
            // As when a panic leaves `main`: nothing runs in between.
            process::exit(101);
        }
        for (end, code) in [("exit", 7), ("panic", 101)] {
            let state = tempfile::tempdir().unwrap();
            // The daemon refuses a directory that others can write to.
            std::fs::set_permissions(state.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::the_last_log_lines_precede_an_exit_and_a_panic",
                    "--nocapture",
                ])
                .env(LAST_LINES_CHILD, end)
                .env("RUST_BACKTRACE", "full")
                .env("RUST_LIB_BACKTRACE", "0")
                .env_remove("RUST_LOG")
                .current_dir(state.path())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // Read nothing until the child is about to end, so most lines are
            // still queued and only the wait at the exit can save them.
            let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
            let logged = stderr
                .by_ref()
                .lines()
                .any(|line| line.unwrap() == LAST_LINES_LOGGED);
            let mut stdout = String::new();
            let mut pipe = child.stdout.take().unwrap();
            pipe.read_to_string(&mut stdout).unwrap();
            assert_eq!(child.wait().unwrap().code(), Some(code), "{end}");
            assert!(logged, "{end}: {stdout}");
            assert_eq!(stdout.matches("\"last lines\"").count(), LINES, "{end}");
            let last = format!("\"line\":{}", LINES - 1);
            assert!(stdout.lines().last().unwrap().contains(&last), "{end}");
            let mut panic = String::new();
            stderr.read_to_string(&mut panic).unwrap();
            let backtrace = panic.split_once("the injected panic\nstack backtrace:\n");
            // Only the full format has addresses.
            let full = backtrace.is_some_and(|(_, frames)| frames.contains(" 0x"));
            assert_eq!(full, end == "panic", "{panic}");
        }
    }

    /// Set in the child process of
    /// [`startup_raises_soft_nofile_to_the_hard_limit`].
    const NOFILE_CHILD: &str = "RUSTBGPD_TEST_NOFILE_CHILD";

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_raises_soft_nofile_to_the_hard_limit() {
        use nix::sys::resource::{Resource, getrlimit};

        if std::env::var_os(NOFILE_CHILD).is_some() {
            assert_eq!(raise_nofile_soft_limit().unwrap(), (1024, 2048));
            assert_eq!(getrlimit(Resource::RLIMIT_NOFILE).unwrap(), (2048, 2048));
            assert_eq!(raise_nofile_soft_limit().unwrap(), (2048, 2048));
            return;
        }
        if std::process::Command::new("prlimit")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: prlimit is not installed");
            return;
        }
        let output = std::process::Command::new("prlimit")
            .args(["--nofile=1024:2048", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::startup_raises_soft_nofile_to_the_hard_limit",
                "--nocapture",
            ])
            .env(NOFILE_CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child under soft 1024 / hard 2048 failed: {output:?}"
        );
    }

    #[test]
    fn panic_reports_are_pruned_to_retention_keeping_newest() {
        let dir = tempfile::tempdir().unwrap();
        // Seed 12 pre-existing reports older than anything written now.
        for i in 0..12 {
            std::fs::write(
                dir.path().join(format!("panic-{i:010}-000.toml")),
                "message = \"old\"\n",
            )
            .unwrap();
        }
        write_panic_report(dir.path(), "newest", "src/main.rs:1:1", "main").unwrap();

        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        assert_eq!(names.len(), PANIC_REPORTS_KEPT, "pruned to retention");
        // The newest report (largest timestamp) survives the prune.
        let newest = std::fs::read_to_string(dir.path().join(names.last().unwrap())).unwrap();
        assert!(newest.contains("newest"));
        // The oldest seeded reports were removed first.
        assert!(!names.contains(&"panic-0000000000-000.toml".to_string()));
        assert!(!names.contains(&"panic-0000000001-000.toml".to_string()));
    }

    #[test]
    fn panic_report_survives_a_backward_clock_step_with_full_retention() {
        let dir = tempfile::tempdir().unwrap();
        for seconds in 1..=PANIC_REPORTS_KEPT {
            write_panic_report_at(
                dir.path(),
                Duration::from_secs(seconds as u64),
                "before",
                "a",
                "main",
            )
            .unwrap();
        }
        write_panic_report_at(dir.path(), Duration::ZERO, "after", "b", "main").unwrap();

        let reports = read_panic_reports(dir.path());
        assert_eq!(reports.len(), PANIC_REPORTS_KEPT);
        assert_eq!(reports[0].1["message"].as_str(), Some("after"));
        assert_eq!(reports[1].1["timestamp_unix_seconds"].as_integer(), Some(2));
    }

    /// The panic hook's report decision: a panic repeating at the location
    /// of the previous one writes no second report, a panic elsewhere does,
    /// and so does a return to the first location afterwards.
    #[test]
    fn repeated_panic_location_writes_one_report() {
        let dir = tempfile::tempdir().unwrap();
        let last = Mutex::new(String::new());
        let reports = || std::fs::read_dir(dir.path()).unwrap().count();
        let panic_at = |location: &str| {
            report_panic_once_per_location(&last, location, || {
                write_panic_report(dir.path(), "boom", location, "main")
            })
            .unwrap();
        };
        panic_at("src/a.rs:1:1");
        panic_at("src/a.rs:1:1");
        assert_eq!(reports(), 1);
        panic_at("src/b.rs:2:2");
        assert_eq!(reports(), 2);
        panic_at("src/a.rs:1:1");
        assert_eq!(reports(), 3);
        // A panic with no location is never taken for a repeat.
        panic_at("");
        panic_at("");
        assert_eq!(reports(), 5);
    }

    /// A report that could not be written is not remembered: the next panic
    /// at that location writes its report once the directory is usable.
    #[test]
    fn failed_panic_report_does_not_suppress_the_next_one_at_that_location() {
        let dir = tempfile::tempdir().unwrap();
        // A regular file where the crash directory should be: the write fails.
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, "").unwrap();
        let crash = dir.path().join("crash");
        let last = Mutex::new(String::new());
        let panic_into = |crash_dir: &Path| {
            report_panic_once_per_location(&last, "src/a.rs:1:1", || {
                write_panic_report(crash_dir, "boom", "src/a.rs:1:1", "main")
            })
        };
        assert!(panic_into(&blocked).is_err());
        panic_into(&crash).unwrap();
        assert_eq!(std::fs::read_dir(&crash).unwrap().count(), 1);
        // Now that one was written, a repeat is skipped.
        panic_into(&crash).unwrap();
        assert_eq!(std::fs::read_dir(&crash).unwrap().count(), 1);
    }

    #[test]
    fn man_page_is_roff_and_documents_the_flags() {
        let man = man_page();
        assert!(man.starts_with(".TH RUSTBGPD 8"), "missing roff .TH header");
        for flag in [
            r"\-\-check",
            r"\-\-strict",
            r"\-\-diff",
            r"\-\-check\-mrt",
            r"\-\-json",
            r"\-\-init\-config",
            r"\-\-stdout",
            r"\-\-dump\-config\-schema",
            r"\-\-man",
            r"\-\-version",
            r"\-\-help",
        ] {
            assert!(man.contains(flag), "man page missing {flag}");
        }
        assert!(man.contains("SIGHUP"));
        assert!(
            man.contains("listen_port") && !man.contains("179 by default"),
            "man page must not call 179 a listen_port default"
        );
        // `--strict` is only useful if the codes it selects between are
        // written down where an operator writing a gate will look.
        assert!(
            man.contains(".SH EXIT STATUS"),
            "man page missing the EXIT STATUS section"
        );
        assert!(man.contains("legacy BGP listen mode could bind\nneither family"));
        assert!(man.contains("mode could not bind every configured endpoint"));
    }

    fn tcp_ao_neighbor_toml(address: &str) -> String {
        tier_authorized_uds_test_config(&format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "{address}"
remote_asn = 65002
tcp_ao = {{ key = "secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }}
"#
        ))
    }

    #[test]
    fn worker_thread_resolution_precedence() {
        // env (positive) wins over config and default.
        assert_eq!(
            resolve_worker_threads_from(Some("4".to_string()), Some(2)),
            4
        );
        // config wins when env is absent; an explicit value is NOT capped.
        assert_eq!(resolve_worker_threads_from(None, Some(16)), 16);
        // zero / unparseable env is ignored, falling through to config.
        assert_eq!(
            resolve_worker_threads_from(Some("0".to_string()), Some(3)),
            3
        );
        assert_eq!(
            resolve_worker_threads_from(Some("nope".to_string()), Some(3)),
            3
        );
        // zero config is ignored, falling through to the capped default.
        let default_zero = resolve_worker_threads_from(None, Some(0));
        assert!((1..=DEFAULT_WORKER_THREAD_CAP).contains(&default_zero));
        // no env, no config → capped default in [1, 8].
        let default = resolve_worker_threads_from(None, None);
        assert!((1..=DEFAULT_WORKER_THREAD_CAP).contains(&default));
    }

    #[test]
    fn rib_channel_capacity_override_parse_rules() {
        // Unset → production default.
        assert_eq!(
            resolve_rib_channel_capacity_from(None),
            RIB_CHANNEL_CAPACITY
        );
        // Valid positive integer → override, whitespace tolerated.
        assert_eq!(resolve_rib_channel_capacity_from(Some("2")), 2);
        assert_eq!(resolve_rib_channel_capacity_from(Some(" 16 ")), 16);
        // Zero, garbage, and empty values keep the production default.
        assert_eq!(
            resolve_rib_channel_capacity_from(Some("0")),
            RIB_CHANNEL_CAPACITY
        );
        assert_eq!(
            resolve_rib_channel_capacity_from(Some("")),
            RIB_CHANNEL_CAPACITY
        );
        assert_eq!(
            resolve_rib_channel_capacity_from(Some("tiny")),
            RIB_CHANNEL_CAPACITY
        );
        assert_eq!(
            resolve_rib_channel_capacity_from(Some("-1")),
            RIB_CHANNEL_CAPACITY
        );
    }

    #[test]
    fn gr_restart_marker_v3_round_trips_with_and_without_generation() {
        let (_dir, store) = marker_store();
        for generation in [None, Some("checkpoint-0007")] {
            let outcome = write_test_v3(&store, generation).unwrap();
            assert_eq!(outcome.version, GR_RESTART_MARKER_V3);
            assert_eq!(outcome.checkpoint_generation.as_deref(), generation);
            assert_eq!(outcome.degraded_reason, None);

            let read_back = store.read().unwrap().unwrap();
            assert_eq!(read_back.version, GR_RESTART_MARKER_V3);
            assert_eq!(read_back.checkpoint_generation.as_deref(), generation);
            assert_eq!(
                read_back.clock_domain,
                Some(GrRestartClockDomain {
                    boot_id: "12345678-1234-4abc-8def-1234567890ab".to_string(),
                    time_namespace_dev: 17,
                    time_namespace_ino: 23,
                    boottime_offset_secs: -4,
                    boottime_offset_nanos: 500_000_000,
                    expires_at_boottime_ms: 130_000,
                })
            );
        }
        store.remove().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_signal_stop_honors_a_live_preparation() {
        for signal in [false, true] {
            let gate = DaemonGate::new();
            assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::from_secs(60)));
            gate.begin_shutdown();
            assert_eq!(take_shutdown_preparation(&gate, signal), signal);
            assert!(!gate.take_prepared_restart());
        }
    }

    #[test]
    fn a_shutdown_warns_when_it_discards_a_live_preparation() {
        let (log, _guard) = capture_json_log();
        let gate = DaemonGate::new();
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::from_secs(60)));
        gate.begin_shutdown();
        assert!(!take_shutdown_preparation(&gate, false));
        shutdown_log(
            &log,
            "WARN",
            "the prepared restart is not used because no signal stopped the daemon, so every neighbor is sent the ordinary Cease",
        );
    }

    #[test]
    fn only_a_signal_stop_warns_about_an_expired_preparation() {
        let (log, _guard) = capture_json_log();
        let gate = DaemonGate::new();
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::ZERO));
        assert!(!take_shutdown_preparation(&gate, false));
        let message =
            "the prepared restart had run out, so every neighbor is sent the ordinary Cease";
        assert!(
            json_log_rows(&log)
                .iter()
                .all(|row| row["fields"]["message"] != message)
        );
        assert!(gate.prepare_restart(gate.begin_prepare_restart(), Duration::ZERO));
        gate.begin_shutdown();
        assert!(!take_shutdown_preparation(&gate, true));
        shutdown_log(&log, "WARN", message);
    }

    #[test]
    fn gr_restart_marker_v1_and_v2_remain_compatible() {
        let (_dir, store) = marker_store();
        let wall_now = UNIX_EPOCH + Duration::from_hours(10);
        for (generation, version) in [
            (None, GR_RESTART_MARKER_V1),
            (Some("checkpoint-0007"), GR_RESTART_MARKER_V2),
        ] {
            let outcome =
                write_test_legacy(&store, Duration::from_mins(2), generation, wall_now).unwrap();
            assert_eq!(outcome.version, version);
            let (log, _guard) = capture_json_log();
            outcome.warn_on_clock_fallback(&store.display_path());
            let fields = shutdown_log(
                &log,
                "WARN",
                "published GR restart marker with wall-clock fallback because boottime protection was unavailable",
            );
            assert_eq!(fields["marker_version"], version);
            assert_eq!(fields["marker"], store.display_path().to_str().unwrap());
            assert_eq!(fields["reason"], outcome.degraded_reason.unwrap());
            let read_back = store.read().unwrap().unwrap();
            assert_eq!(read_back.version, version);
            assert_eq!(read_back.checkpoint_generation.as_deref(), generation);
            assert_eq!(read_back.clock_domain, None);
            assert_eq!(read_back.expires_at, wall_now + Duration::from_mins(2));
        }

        // Literal legacy shapes, independent of the current writer's output.
        for (version, contents, generation, expires_at) in [
            (
                GR_RESTART_MARKER_V1,
                "version = 1\nexpires_at_unix = 36000\n",
                None,
                UNIX_EPOCH + Duration::from_secs(36_000),
            ),
            (
                GR_RESTART_MARKER_V2,
                "version = 2\nexpires_at_unix = 39000\ncheckpoint_generation = \"legacy-generation\"\n",
                Some("legacy-generation"),
                UNIX_EPOCH + Duration::from_mins(650),
            ),
        ] {
            std::fs::write(store.display_path(), contents).unwrap();
            std::fs::set_permissions(store.display_path(), std::fs::Permissions::from_mode(0o600))
                .unwrap();
            let read_back = store.read().unwrap().unwrap();
            assert_eq!(read_back.version, version);
            assert_eq!(read_back.checkpoint_generation.as_deref(), generation);
            assert_eq!(read_back.clock_domain, None);
            assert_eq!(read_back.expires_at, expires_at);
            assert_eq!(
                std::fs::read_to_string(store.display_path()).unwrap(),
                contents
            );
        }
        store.remove().unwrap();
    }

    #[test]
    fn marker_builder_downgrades_sampling_overflow_and_serializer_range_failures_atomically() {
        let (_dir, store) = marker_store();
        let wall_now = UNIX_EPOCH + Duration::from_hours(10);
        let cases = [
            Err("sample unavailable".to_string()),
            Ok(GrRestartClockSample {
                boottime_ms: u64::MAX,
                ..test_clock_sample(0)
            }),
            Ok(GrRestartClockSample {
                time_namespace_dev: u64::MAX,
                ..test_clock_sample(0)
            }),
            Ok(GrRestartClockSample {
                time_namespace_ino: u64::MAX,
                ..test_clock_sample(0)
            }),
            Ok(GrRestartClockSample {
                boottime_ms: i64::MAX.unsigned_abs(),
                ..test_clock_sample(0)
            }),
        ];

        for (generation, expected_version) in [
            (None, GR_RESTART_MARKER_V1),
            (Some("generation"), GR_RESTART_MARKER_V2),
        ] {
            for sample in cases.clone() {
                let outcome = write_test_marker(
                    &store,
                    Duration::from_millis(1),
                    generation,
                    MarkerFaultPoint::None,
                    wall_now,
                    sample,
                )
                .unwrap();
                assert_eq!(outcome.version, expected_version);
                assert_eq!(outcome.checkpoint_generation.as_deref(), generation);
                assert!(outcome.degraded_reason.is_some());

                let encoded = std::fs::read_to_string(store.display_path()).unwrap();
                for field in [
                    "boot_id",
                    "time_namespace_dev",
                    "time_namespace_ino",
                    "boottime_offset_secs",
                    "boottime_offset_nanos",
                    "expires_at_boottime_ms",
                ] {
                    assert!(!encoded.contains(field), "unexpected {field} in {encoded}");
                }
                let marker = store.read().unwrap().unwrap();
                assert_eq!(marker.version, expected_version);
                assert_eq!(marker.clock_domain, None);
            }
        }
        store.remove().unwrap();
    }

    #[test]
    fn legacy_decoder_rejects_v3_unknown_clock_fields() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LegacyMarker {
            #[expect(dead_code, reason = "deserialize legacy marker shape")]
            version: u8,
            #[expect(dead_code, reason = "deserialize legacy marker shape")]
            expires_at_unix: u64,
            #[expect(dead_code, reason = "deserialize legacy marker shape")]
            #[serde(default)]
            checkpoint_generation: Option<String>,
        }

        let (_dir, store) = marker_store();
        write_test_v3(&store, Some("generation")).unwrap();
        let encoded = std::fs::read_to_string(store.display_path()).unwrap();
        assert!(toml::from_str::<LegacyMarker>(&encoded).is_err());

        // The older process treats the unknown v3 shape as one cold start and
        // removes it; subsequent starts see no marker to reject again.
        store.remove().unwrap();
        assert!(store.read().unwrap().is_none());
    }

    #[test]
    fn gr_restart_marker_invalid_shapes_are_rejected() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_dir, store) = marker_store();
        let path = store.display_path();
        std::fs::write(&path, "version = 3\nexpires_at_unix = 1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = store.read().unwrap_err();
        assert!(err.contains("requires all clock-domain fields"));
        std::fs::write(&path, "version = 2\nexpires_at_unix = 1\n").unwrap();
        let err = store.read().unwrap_err();
        assert!(err.contains("missing checkpoint_generation"));
        std::fs::write(
            &path,
            "version = 1\nexpires_at_unix = 1\ncheckpoint_generation = \"unexpected\"\n",
        )
        .unwrap();
        let err = store.read().unwrap_err();
        assert!(err.contains("v1 must not carry"));
        store.remove().unwrap();
    }

    #[test]
    fn gr_restart_marker_v3_requires_exact_clock_field_set() {
        let complete = v3_marker_toml();
        let parsed: GrRestartMarker = toml::from_str(&complete).unwrap();
        assert!(validate_gr_restart_marker(parsed).is_ok());

        for field in [
            "boot_id",
            "time_namespace_dev",
            "time_namespace_ino",
            "boottime_offset_secs",
            "boottime_offset_nanos",
            "expires_at_boottime_ms",
        ] {
            let partial = complete
                .lines()
                .filter(|line| !line.starts_with(&format!("{field} =")))
                .collect::<Vec<_>>()
                .join("\n");
            let marker: GrRestartMarker = toml::from_str(&partial).unwrap();
            let error = validate_gr_restart_marker(marker).unwrap_err();
            assert!(
                error.contains("requires all clock-domain fields"),
                "missing {field}: {error}"
            );
        }

        for version in [GR_RESTART_MARKER_V1, GR_RESTART_MARKER_V2] {
            let generation = if version == GR_RESTART_MARKER_V2 {
                "checkpoint_generation = \"legacy\"\n"
            } else {
                ""
            };
            let encoded = format!(
                "version = {version}\nexpires_at_unix = 1\n{generation}boot_id = \"12345678-1234-4abc-8def-1234567890ab\"\n"
            );
            let marker: GrRestartMarker = toml::from_str(&encoded).unwrap();
            assert!(validate_gr_restart_marker(marker).is_err());
        }
        let unknown = format!("{complete}unexpected_clock_field = 1\n");
        assert!(toml::from_str::<GrRestartMarker>(&unknown).is_err());
    }

    #[test]
    fn gr_restart_marker_v3_validates_uuid_offsets_and_signed_integer_domain() {
        let uppercase = v3_marker_toml().replace(
            "12345678-1234-4abc-8def-1234567890ab",
            "12345678-1234-4ABC-8DEF-1234567890AB",
        );
        let marker: GrRestartMarker = toml::from_str(&uppercase).unwrap();
        assert!(
            validate_gr_restart_marker(marker)
                .unwrap_err()
                .contains("canonical")
        );

        let bad_nanos = v3_marker_toml().replace("500000000", "1000000000");
        let marker: GrRestartMarker = toml::from_str(&bad_nanos).unwrap();
        assert!(
            validate_gr_restart_marker(marker)
                .unwrap_err()
                .contains("nanoseconds")
        );

        let negative_offset: GrRestartMarker = toml::from_str(&v3_marker_toml()).unwrap();
        assert_eq!(
            validate_gr_restart_marker(negative_offset)
                .unwrap()
                .clock_domain
                .unwrap()
                .boottime_offset_secs,
            -4
        );

        let out_of_range = v3_marker_toml().replace(
            "time_namespace_dev = 17",
            "time_namespace_dev = 9223372036854775808",
        );
        assert!(toml::from_str::<GrRestartMarker>(&out_of_range).is_err());

        let negative_device =
            v3_marker_toml().replace("time_namespace_dev = 17", "time_namespace_dev = -1");
        let marker: GrRestartMarker = toml::from_str(&negative_device).unwrap();
        assert!(
            validate_gr_restart_marker(marker)
                .unwrap_err()
                .contains("nonnegative")
        );
    }

    #[test]
    fn boottime_offset_parser_is_strict_and_accepts_negative_seconds() {
        assert_eq!(
            parse_boottime_offset("monotonic 0 0\nboottime -9 42\n").unwrap(),
            (-9, 42)
        );
        for invalid in [
            "monotonic 0 0\n",
            "boottime 0\n",
            "boottime 0 0 extra\n",
            "boottime 0 1000000000\n",
            "boottime 0 0\nboottime 0 0\n",
        ] {
            assert!(parse_boottime_offset(invalid).is_err(), "{invalid:?}");
        }
    }

    /// A marker with impossible values must cost one cold start, not a wrong
    /// restart window.
    #[test]
    fn gr_restart_marker_refuses_impossible_and_oversized_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_dir, store) = marker_store();
        let path = store.display_path();
        let v2 = "version = 2\nexpires_at_unix = 36000\ncheckpoint_generation = \"\"\n";
        let v3 = v3_marker_toml();
        for (bytes, expected) in [
            (
                v2.as_bytes().to_vec(),
                "v2 has an invalid checkpoint_generation",
            ),
            (
                format!("{v3}checkpoint_generation = \"\"\n").into_bytes(),
                "v3 has an invalid checkpoint_generation",
            ),
            (
                v3.replace("time_namespace_ino = 23", "time_namespace_ino = -1")
                    .into_bytes(),
                "time namespace inode must be nonnegative",
            ),
            (
                v3.replace(
                    "expires_at_boottime_ms = 130000",
                    "expires_at_boottime_ms = -1",
                )
                .into_bytes(),
                "boottime expiry must be nonnegative",
            ),
            (vec![b'#'; 4097], "exceeds the 4096-byte cap"),
            (vec![0xff, 0xfe], "UTF-8"),
        ] {
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let error = store.read().expect_err(expected);
            assert!(
                error.to_lowercase().contains(&expected.to_lowercase()),
                "{expected}: {error}"
            );
        }
    }

    #[test]
    fn gr_restart_marker_write_refuses_an_unusable_expiry_or_generation() {
        let (_dir, store) = marker_store();
        let wall_now = UNIX_EPOCH + Duration::from_hours(10);
        for (duration, generation, now, expected) in [
            (
                Duration::from_mins(2),
                Some("generation\n2"),
                wall_now,
                "invalid checkpoint generation",
            ),
            (
                Duration::from_secs(u64::MAX),
                None,
                wall_now,
                "overflows system clock",
            ),
            (
                Duration::from_secs(1),
                None,
                UNIX_EPOCH - Duration::from_secs(2),
                "later than self",
            ),
        ] {
            let error = write_test_marker(
                &store,
                duration,
                generation,
                MarkerFaultPoint::None,
                now,
                Ok(test_clock_sample(10_000)),
            )
            .expect_err(expected);
            assert!(error.to_string().contains(expected), "{expected}: {error}");
            assert!(error.visible_outcome.is_none(), "{expected}");
            assert!(store.read().unwrap().is_none(), "{expected}");
        }
    }

    #[test]
    fn gr_restart_marker_precommit_failures_preserve_previous_generation() {
        let (_dir, store) = marker_store();
        write_test_v3(&store, Some("committed")).unwrap();

        for fault in [
            MarkerFaultPoint::Write,
            MarkerFaultPoint::FileSync,
            MarkerFaultPoint::Rename,
        ] {
            let result = write_test_marker(
                &store,
                Duration::from_mins(2),
                Some("uncommitted"),
                fault,
                UNIX_EPOCH + Duration::from_hours(10),
                Ok(test_clock_sample(10_000)),
            );
            assert!(result.is_err(), "fault {fault:?} must fail");
            let marker = store.read().unwrap().unwrap();
            assert_eq!(marker.version, GR_RESTART_MARKER_V3);
            assert!(marker.clock_domain.is_some());
            assert_eq!(
                marker.checkpoint_generation.as_deref(),
                Some("committed"),
                "fault {fault:?} must preserve the prior committed marker"
            );
        }
        store.remove().unwrap();
    }

    #[test]
    fn generationless_retry_reports_the_marker_it_actually_committed() {
        let (_dir, store) = marker_store();
        let failed = write_test_marker(
            &store,
            Duration::from_mins(2),
            Some("uncommitted"),
            MarkerFaultPoint::Write,
            UNIX_EPOCH + Duration::from_hours(10),
            Ok(test_clock_sample(10_000)),
        );
        assert!(failed.is_err());

        let outcome = write_test_v3(&store, None).unwrap();
        assert_eq!(outcome.version, GR_RESTART_MARKER_V3);
        assert_eq!(outcome.checkpoint_generation, None);
        assert_eq!(outcome.degraded_reason, None);
        let marker = store.read().unwrap().unwrap();
        assert_eq!(marker.version, GR_RESTART_MARKER_V3);
        assert_eq!(marker.checkpoint_generation, None);
        store.remove().unwrap();
    }

    #[test]
    fn gr_restart_marker_postrename_failure_exposes_only_complete_v3() {
        let (_dir, store) = marker_store();
        write_test_v3(&store, Some("old")).unwrap();

        let result = write_test_marker(
            &store,
            Duration::from_mins(2),
            Some("new"),
            MarkerFaultPoint::DirectorySync,
            UNIX_EPOCH + Duration::from_hours(10),
            Ok(test_clock_sample(10_000)),
        );
        assert!(result.is_err());
        let marker = store.read().unwrap().unwrap();
        assert_eq!(marker.version, GR_RESTART_MARKER_V3);
        assert!(marker.clock_domain.is_some());
        assert_eq!(marker.checkpoint_generation.as_deref(), Some("new"));
        store.remove().unwrap();
    }

    #[test]
    fn generationless_postrename_failure_reports_visible_uncertain_marker() {
        let (_dir, store) = marker_store();
        let publication =
            publish_test_marker_schedule(&store, None, &[MarkerFaultPoint::DirectorySync]);

        assert!(
            publication
                .initial_error
                .as_ref()
                .is_some_and(|error| error.visible_outcome.is_some())
        );
        assert!(publication.fallback_error.is_none());
        let visible = publication.visible.unwrap();
        assert_eq!(
            visible.durability,
            GrRestartMarkerDurability::VisibleDirectorySyncUncertain
        );
        assert_eq!(visible.outcome.version, GR_RESTART_MARKER_V3);
        assert_eq!(visible.outcome.checkpoint_generation, None);
        assert_test_v3_on_disk(&store, None);
    }

    #[test]
    fn generation_bound_postrename_failure_then_fallback_success_reports_synced_generationless() {
        let (_dir, store) = marker_store();
        let publication = publish_test_marker_schedule(
            &store,
            Some("generation"),
            &[MarkerFaultPoint::DirectorySync, MarkerFaultPoint::None],
        );

        assert!(publication.initial_error.is_some());
        assert!(publication.fallback_error.is_none());
        let visible = publication.visible.unwrap();
        assert_eq!(
            visible.durability,
            GrRestartMarkerDurability::DirectorySynced
        );
        assert_eq!(visible.outcome.version, GR_RESTART_MARKER_V3);
        assert_eq!(visible.outcome.checkpoint_generation, None);
        assert_test_v3_on_disk(&store, None);
    }

    #[test]
    fn fallback_precommit_failure_retains_visible_generation_bound_marker() {
        let (_dir, store) = marker_store();
        let publication = publish_test_marker_schedule(
            &store,
            Some("generation"),
            &[MarkerFaultPoint::DirectorySync, MarkerFaultPoint::Write],
        );

        assert!(publication.initial_error.is_some());
        assert!(
            publication
                .fallback_error
                .as_ref()
                .is_some_and(|error| error.visible_outcome.is_none())
        );
        let visible = publication.visible.unwrap();
        assert_eq!(
            visible.durability,
            GrRestartMarkerDurability::VisibleDirectorySyncUncertain
        );
        assert_eq!(visible.outcome.version, GR_RESTART_MARKER_V3);
        assert_eq!(
            visible.outcome.checkpoint_generation.as_deref(),
            Some("generation")
        );
        assert_test_v3_on_disk(&store, Some("generation"));
    }

    #[test]
    fn fallback_postrename_failure_reports_visible_generationless_marker() {
        let (_dir, store) = marker_store();
        let publication = publish_test_marker_schedule(
            &store,
            Some("generation"),
            &[
                MarkerFaultPoint::DirectorySync,
                MarkerFaultPoint::DirectorySync,
            ],
        );

        assert!(publication.initial_error.is_some());
        assert!(
            publication
                .fallback_error
                .as_ref()
                .is_some_and(|error| error.visible_outcome.is_some())
        );
        let visible = publication.visible.unwrap();
        assert_eq!(
            visible.durability,
            GrRestartMarkerDurability::VisibleDirectorySyncUncertain
        );
        assert_eq!(visible.outcome.version, GR_RESTART_MARKER_V3);
        assert_eq!(visible.outcome.checkpoint_generation, None);
        assert_test_v3_on_disk(&store, None);
    }

    #[test]
    fn inherited_marker_expiry_cannot_remove_replacement_generation() {
        let (_dir, store) = marker_store();
        write_test_v3(&store, Some("old")).unwrap();
        let inherited = store.read().unwrap().unwrap();

        write_test_v3(&store, Some("new")).unwrap();
        assert!(!store.remove_if_matches(&inherited).unwrap());
        let replacement = store.read().unwrap().unwrap();
        assert_eq!(replacement.checkpoint_generation.as_deref(), Some("new"));
        assert!(store.remove_if_matches(&replacement).unwrap());
        assert!(store.read().unwrap().is_none());
    }

    #[test]
    fn inherited_marker_expiry_compares_exact_bytes_not_parsed_semantics() {
        let (_dir, store) = marker_store();
        write_test_legacy(
            &store,
            Duration::from_hours(500_000),
            Some("same"),
            UNIX_EPOCH,
        )
        .unwrap();
        let inherited = store.read().unwrap().unwrap();

        // Same parsed marker, different exact stored bytes and therefore a
        // distinct publisher identity.
        std::fs::write(
            store.display_path(),
            "# replacement\ncheckpoint_generation = \"same\"\nexpires_at_unix = 1800000000\nversion = 2\n",
        )
        .unwrap();
        assert!(!store.remove_if_matches(&inherited).unwrap());
        assert!(store.display_path().exists());
        assert_eq!(
            store
                .read()
                .unwrap()
                .unwrap()
                .checkpoint_generation
                .as_deref(),
            Some("same")
        );
    }

    #[test]
    fn pinned_marker_and_bundle_ignore_runtime_path_replacement() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let parent = tempfile::tempdir().unwrap();
        let runtime = parent.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(&runtime).unwrap());
        let store = GrRestartMarkerStore::new(Arc::clone(&pinned));

        let original = parent.path().join("original");
        std::fs::rename(&runtime, &original).unwrap();
        let attacker = parent.path().join("attacker");
        std::fs::create_dir(&attacker).unwrap();
        symlink(&attacker, &runtime).unwrap();

        store
            .write_selected(Duration::from_mins(2), Some("pinned"))
            .unwrap();
        pinned.prepare_warm_bundle().unwrap();
        assert!(original.join(GR_RESTART_MARKER_FILE).is_file());
        assert!(original.join(WARM_BUNDLE_DIRECTORY).is_dir());
        assert!(!attacker.join(GR_RESTART_MARKER_FILE).exists());
        assert!(!attacker.join(WARM_BUNDLE_DIRECTORY).exists());
    }

    #[test]
    fn marker_storage_rejects_symlinks_and_unsafe_modes() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "version = 1\nexpires_at_unix = 1\n").unwrap();
        symlink(&target, dir.path().join(GR_RESTART_MARKER_FILE)).unwrap();
        let store = GrRestartMarkerStore::new(Arc::new(
            PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap(),
        ));
        assert!(
            store.read().is_err(),
            "final marker symlink must be rejected"
        );

        std::fs::remove_file(dir.path().join(GR_RESTART_MARKER_FILE)).unwrap();
        std::fs::write(
            dir.path().join(GR_RESTART_MARKER_FILE),
            "version = 1\nexpires_at_unix = 1\n",
        )
        .unwrap();
        std::fs::set_permissions(
            dir.path().join(GR_RESTART_MARKER_FILE),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert!(
            store
                .read()
                .unwrap_err()
                .contains("unsafe type, owner, or mode")
        );

        let unsafe_dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(unsafe_dir.path(), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let error = PinnedRuntimeStateDirectory::prepare(unsafe_dir.path()).unwrap_err();
        assert!(error.contains("chmod go-w"), "{error}");
    }

    #[test]
    fn gr_restart_marker_missing_empty_truncated_future_and_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, store) = marker_store();
        let path = store.display_path();
        assert_eq!(
            store.read().unwrap(),
            None,
            "missing marker is a cold start"
        );

        let valid = v3_marker_toml();
        for (name, bytes, expected) in [
            ("empty", Vec::new(), "missing field"),
            (
                "truncated",
                valid.as_bytes()[..valid.len() / 2].to_vec(),
                "",
            ),
            (
                "future version",
                b"version = 4\nexpires_at_unix = 1\n".to_vec(),
                "unsupported marker version 4",
            ),
        ] {
            std::fs::write(&path, &bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let error = store.read().expect_err(name);
            assert!(error.contains(expected), "{name}: {error}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
            store.remove().unwrap();
        }

        std::fs::create_dir(&path).unwrap();
        assert!(
            store
                .read()
                .unwrap_err()
                .contains("unsafe type, owner, or mode")
        );
        assert!(path.is_dir());
        std::fs::remove_dir(&path).unwrap();
        assert_eq!(store.read().unwrap(), None);
        // Pinned store still writes after the damaged path is cleared.
        store.write_selected(Duration::from_mins(2), None).unwrap();
        assert!(store.read().unwrap().is_some());
        assert!(dir.path().join(GR_RESTART_MARKER_FILE).is_file());
    }

    #[test]
    fn gr_restart_marker_write_refuses_read_only_runtime_directory_untouched() {
        use std::os::unix::fs::PermissionsExt as _;

        if nix::unistd::geteuid().as_raw() == 0 {
            return;
        }
        let (dir, store) = marker_store();
        let names = || {
            let mut names: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = names();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = store.write_selected(Duration::from_mins(2), None);
        let after = names();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert_eq!(after, before, "a refused marker write left residue");
        assert!(!dir.path().join(GR_RESTART_MARKER_FILE).exists());
        store.write_selected(Duration::from_mins(2), None).unwrap();
        assert!(store.read().unwrap().is_some());
    }

    #[test]
    fn restart_marker_check_finds_a_bad_disk_and_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, store) = marker_store();
        write_test_v3(&store, Some("in force")).unwrap();
        let files = || {
            std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .map(|path| (std::fs::read(&path).unwrap(), path))
                .collect::<Vec<_>>()
        };
        let before = files();
        assert_eq!(before.len(), 1);

        // After the rename the stop, too, counts the marker as written.
        for fault in [MarkerFaultPoint::None, MarkerFaultPoint::DirectorySync] {
            assert_eq!(store.check_writable(fault), Ok(()));
            assert_eq!(files(), before, "{fault:?}");
        }
        for fault in [
            MarkerFaultPoint::Write,
            MarkerFaultPoint::FileSync,
            MarkerFaultPoint::Rename,
        ] {
            let error = store.check_writable(fault).unwrap_err();
            let marker = store.display_path();
            assert!(error.starts_with(marker.to_str().unwrap()), "{error}");
            assert!(error.contains("injected"), "{error}");
            assert_eq!(files(), before, "{fault:?}");
        }

        // A check that was killed can leave its file. It is no marker.
        store.remove().unwrap();
        std::fs::write(dir.path().join(GR_RESTART_CHECK_FILE), &before[0].0).unwrap();
        assert!(store.read().unwrap().is_none());
        assert_eq!(store.check_writable(MarkerFaultPoint::None), Ok(()));
        assert_eq!(files().len(), 0);

        // A directory at the marker name fails shutdown's rename after both
        // spare writes succeeded, so preparation refuses it without touching it.
        let marker = dir.path().join(GR_RESTART_MARKER_FILE);
        std::fs::create_dir(&marker).unwrap();
        let error = store.check_writable(MarkerFaultPoint::None).unwrap_err();
        assert!(error.contains("is a directory"), "{error}");
        assert!(marker.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        std::fs::remove_dir(&marker).unwrap();

        if nix::unistd::geteuid().as_raw() != 0 {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            let result = store.check_writable(MarkerFaultPoint::None);
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(result.unwrap_err().contains("Permission denied"));
        }
    }

    /// Load-bearing: a directory above the runtime-state directory that
    /// another user could rewrite is refused, along the path as written and
    /// along its canonical form; a sticky shared directory such as `/tmp`
    /// is accepted.
    #[test]
    fn runtime_state_directory_with_a_replaceable_ancestor_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let private = |path: &Path| {
            std::fs::create_dir(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let state = shared.join("state");
        private(&state);
        let error = PinnedRuntimeStateDirectory::prepare(&state).err().unwrap();
        assert!(error.contains("reachable through"), "{error}");
        assert!(error.contains(&shared.display().to_string()), "{error}");
        assert!(error.contains("chmod go-w"), "{error}");

        // Reached through a symlink planted in the writable directory: the
        // canonical target is private, but the path as written is not.
        let real = base.path().join("real");
        private(&real);
        let link = shared.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = PinnedRuntimeStateDirectory::prepare(&link.join("state"))
            .err()
            .unwrap();
        assert!(error.contains("reachable through"), "{error}");

        // Writable by a group other than the daemon's, when this user has one.
        let other_group = nix::unistd::getgroups()
            .unwrap()
            .into_iter()
            .find(|gid| *gid != nix::unistd::getegid());
        if let Some(gid) = other_group {
            nix::unistd::chown(&shared, None, Some(gid)).unwrap();
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770)).unwrap();
            let error = PinnedRuntimeStateDirectory::prepare(&state).err().unwrap();
            assert!(error.contains("reachable through"), "{error}");
            // The daemon's own group may write.
            nix::unistd::chown(&shared, None, Some(nix::unistd::getegid())).unwrap();
            PinnedRuntimeStateDirectory::prepare(&state).unwrap();
        }

        // Sticky shared directories are accepted, as `/tmp` is.
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        PinnedRuntimeStateDirectory::prepare(&state).unwrap();
        // The tempdir base itself sits under sticky /tmp.
        let direct = base.path().join("direct");
        private(&direct);
        PinnedRuntimeStateDirectory::prepare(&direct).unwrap();
    }

    /// Load-bearing: the MRT writer refuses an output directory that a user
    /// other than root or the daemon user could rename and replace, such as
    /// one under a non-sticky world-writable parent, because retention would
    /// then delete from whatever directory took its place.
    #[test]
    fn mrt_output_dir_with_a_replaceable_ancestor_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let output_dir = shared.join("mrt");
        let config = rustbgpd_mrt::MrtWriterConfig {
            output_dir: output_dir.clone(),
            dump_interval: 3600,
            compress: false,
            file_prefix: "rib".to_string(),
            max_files: std::num::NonZeroU32::new(1),
            ancestor_check: Some(verify_mrt_output_dir_ancestors),
        };
        let error = rustbgpd_mrt::writer::write_dump(&config, b"refused").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("reachable through"), "{error}");
        assert_eq!(std::fs::read_dir(&output_dir).unwrap().count(), 0);

        // The same directory is accepted once only its owner can replace it.
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
        rustbgpd_mrt::writer::write_dump(&config, b"accepted").unwrap();
        assert_eq!(std::fs::read_dir(&output_dir).unwrap().count(), 1);
    }

    /// Load-bearing: the ancestor proof covers the directory the dump is
    /// written into, not whatever the path names by the time of the check.
    /// Here `link` resolves into a world-writable directory when the output
    /// directory is opened, and is repointed at a private one before the
    /// check runs; a pathname check would approve the private chain while
    /// the dump landed under the writable one.
    #[test]
    fn mrt_ancestor_proof_covers_the_opened_directory_after_a_symlink_swap() {
        /// Swap `<base>/link` to `<base>/safe` after the open, then run the
        /// daemon's check.
        fn swap_then_check(path: &Path, pinned: &File) -> std::io::Result<()> {
            let link = path.parent().unwrap();
            std::fs::remove_file(link)?;
            std::os::unix::fs::symlink(link.with_file_name("safe"), link)?;
            verify_mrt_output_dir_ancestors(path, pinned)
        }
        let base = tempfile::tempdir().unwrap();
        let private = |path: &Path| {
            std::fs::create_dir(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        private(&shared.join("mrt"));
        private(&base.path().join("safe"));
        private(&base.path().join("safe/mrt"));
        std::os::unix::fs::symlink(&shared, base.path().join("link")).unwrap();
        let config = rustbgpd_mrt::MrtWriterConfig {
            output_dir: base.path().join("link/mrt"),
            dump_interval: 3600,
            compress: false,
            file_prefix: "rib".to_string(),
            max_files: std::num::NonZeroU32::new(1),
            ancestor_check: Some(swap_then_check),
        };
        let error = rustbgpd_mrt::writer::write_dump(&config, b"refused").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("reachable through"), "{error}");
        assert_eq!(std::fs::read_dir(shared.join("mrt")).unwrap().count(), 0);
        assert_eq!(
            std::fs::read_dir(base.path().join("safe/mrt"))
                .unwrap()
                .count(),
            0
        );
    }

    /// Load-bearing: a trailing `/` or `/.` must not let a symlinked
    /// runtime-state directory through `O_NOFOLLOW`, and a final `..` is
    /// refused. The real directory still prepares under any spelling.
    #[test]
    fn runtime_state_directory_symlink_is_refused_under_every_spelling() {
        let base = tempfile::tempdir().unwrap();
        let real = base.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let spell =
            |path: &Path, suffix: &str| PathBuf::from(format!("{}{suffix}", path.display()));
        for suffix in ["", "/", "/.", "/./", "//", "/./."] {
            let spelled = spell(&link, suffix);
            let error = PinnedRuntimeStateDirectory::prepare(&spelled)
                .err()
                .unwrap_or_else(|| panic!("{} was accepted", spelled.display()));
            assert!(error.contains("failed to pin"), "{suffix:?}: {error}");
            let directory = PinnedRuntimeStateDirectory::prepare(&spell(&real, suffix))
                .unwrap_or_else(|error| panic!("{suffix:?}: {error}"));
            assert_eq!(directory.display_path, real);
        }
        let error = PinnedRuntimeStateDirectory::prepare(&spell(&link, "/.."))
            .err()
            .unwrap();
        assert!(error.contains("not end in `..`"), "{error}");
    }

    #[test]
    fn gr_restart_marker_remaining_time_clamps_backward_clock_step() {
        let marker_written_at = UNIX_EPOCH + Duration::from_hours(2);
        let expires_at = marker_written_at + Duration::from_mins(2);
        let clock_after_backward_step = marker_written_at - Duration::from_hours(1);

        assert_eq!(
            gr_restart_marker_remaining_time(expires_at, clock_after_backward_step, Some(120))
                .unwrap(),
            Duration::from_mins(2)
        );
    }

    #[test]
    fn gr_restart_marker_remaining_time_preserves_normal_and_expired_cases() {
        let now = UNIX_EPOCH + Duration::from_hours(2);

        assert_eq!(
            gr_restart_marker_remaining_time(now + Duration::from_secs(30), now, Some(120))
                .unwrap(),
            Duration::from_secs(30)
        );
        assert!(
            gr_restart_marker_remaining_time(
                now + Duration::from_mins(2),
                now + Duration::from_hours(1),
                Some(120),
            )
            .is_none()
        );
    }

    #[test]
    fn gr_restart_marker_remaining_time_rejects_missing_and_zero_maximum() {
        let now = UNIX_EPOCH + Duration::from_hours(2);
        let expires_at = now + Duration::from_mins(2);

        assert_eq!(
            gr_restart_marker_remaining_time(expires_at, now, None),
            None
        );
        assert_eq!(
            gr_restart_marker_remaining_time(expires_at, now, Some(0)),
            None
        );
    }

    #[test]
    fn v3_same_domain_uses_boottime_across_wall_clock_steps() {
        let wall_written = UNIX_EPOCH + Duration::from_hours(10);
        let marker = valid_test_v3(wall_written + Duration::from_mins(2), 130_000);

        for wall_now in [
            wall_written - Duration::from_hours(1),
            wall_written + Duration::from_hours(1),
        ] {
            let resolution = resolve_gr_restart_marker(
                &marker,
                wall_now,
                Ok(test_clock_sample(40_000)),
                Some(120),
            )
            .unwrap();
            assert_eq!(resolution.remaining, Duration::from_secs(90));
            assert_eq!(resolution.authority, GrRestartExpiryAuthority::Boottime);
            assert_eq!(resolution.fallback_reason, None);
        }
    }

    #[test]
    fn v1_and_v2_resolution_use_bounded_wall_fallback() {
        let (_dir, store) = marker_store();
        let wall_now = UNIX_EPOCH + Duration::from_hours(10);
        for generation in [None, Some("generation")] {
            write_test_legacy(&store, Duration::from_secs(30), generation, wall_now).unwrap();
            let marker = store.read().unwrap().unwrap();
            let resolution = resolve_gr_restart_marker(
                &marker,
                wall_now,
                Ok(test_clock_sample(100_000)),
                Some(20),
            )
            .unwrap();
            assert_eq!(resolution.remaining, Duration::from_secs(20));
            assert_eq!(resolution.authority, GrRestartExpiryAuthority::Wall);
            assert!(
                resolution
                    .fallback_reason
                    .unwrap()
                    .contains("legacy marker")
            );
        }
        store.remove().unwrap();
    }

    #[test]
    fn v3_boottime_resolution_handles_normal_equal_expired_and_clamped_deadlines() {
        let wall_now = UNIX_EPOCH + Duration::from_hours(10);
        let marker = valid_test_v3(wall_now + Duration::from_hours(1), 130_000);
        let resolution =
            resolve_gr_restart_marker(&marker, wall_now, Ok(test_clock_sample(100_000)), Some(120))
                .unwrap();
        assert_eq!(resolution.remaining, Duration::from_secs(30));

        for current_ms in [130_000, 130_001] {
            assert_eq!(
                resolve_gr_restart_marker(
                    &marker,
                    wall_now,
                    Ok(test_clock_sample(current_ms)),
                    Some(120),
                ),
                None
            );
        }

        let far = valid_test_v3(wall_now + Duration::from_hours(1), 1_000_000);
        assert_eq!(
            resolve_gr_restart_marker(&far, wall_now, Ok(test_clock_sample(100_000)), Some(120),)
                .unwrap()
                .remaining,
            Duration::from_mins(2)
        );
    }

    #[test]
    fn v3_domain_mismatches_and_sample_failure_use_bounded_wall_fallback() {
        let wall_now = UNIX_EPOCH + Duration::from_hours(10);
        let marker = valid_test_v3(wall_now + Duration::from_secs(30), 130_000);
        let mut mismatches = Vec::new();

        let mut sample = test_clock_sample(100_000);
        sample.boot_id = "87654321-4321-4abc-8def-ba0987654321".to_string();
        mismatches.push(sample);
        let mut sample = test_clock_sample(100_000);
        sample.time_namespace_dev += 1;
        mismatches.push(sample);
        let mut sample = test_clock_sample(100_000);
        sample.time_namespace_ino += 1;
        mismatches.push(sample);
        let mut sample = test_clock_sample(100_000);
        sample.boottime_offset_secs += 1;
        mismatches.push(sample);
        let mut sample = test_clock_sample(100_000);
        sample.boottime_offset_nanos += 1;
        mismatches.push(sample);

        for sample in mismatches {
            let resolution =
                resolve_gr_restart_marker(&marker, wall_now, Ok(sample), Some(20)).unwrap();
            assert_eq!(resolution.remaining, Duration::from_secs(20));
            assert_eq!(resolution.authority, GrRestartExpiryAuthority::Wall);
            assert!(resolution.fallback_reason.is_some());
        }

        let unavailable =
            resolve_gr_restart_marker(&marker, wall_now, Err("injected".to_string()), Some(20))
                .unwrap();
        assert_eq!(unavailable.remaining, Duration::from_secs(20));
        assert_eq!(unavailable.authority, GrRestartExpiryAuthority::Wall);
        assert!(unavailable.fallback_reason.unwrap().contains("unavailable"));
    }

    #[test]
    fn gr_restart_marker_remaining_time_rejects_or_clamps_valid_far_future_v2_marker() {
        let (_dir, store) = marker_store();
        let far_future_secs = i64::MAX.unsigned_abs();
        write_test_legacy(
            &store,
            Duration::from_secs(far_future_secs),
            Some("far-future-generation"),
            UNIX_EPOCH,
        )
        .unwrap();
        let marker = store.read().unwrap().unwrap();
        assert_eq!(
            marker.checkpoint_generation.as_deref(),
            Some("far-future-generation")
        );

        assert_eq!(
            gr_restart_marker_remaining_time(marker.expires_at, UNIX_EPOCH, None),
            None
        );
        assert_eq!(
            gr_restart_marker_remaining_time(marker.expires_at, UNIX_EPOCH, Some(120)).unwrap(),
            Duration::from_mins(2)
        );
        store.remove().unwrap();
    }

    #[test]
    fn authoritative_capture_restart_window_controls_marker_expiry() {
        let (_dir, store) = marker_store();
        // Represents a live runtime-config capture that advanced from a stale
        // startup value to 17 seconds. Production overwrites the fallback with
        // `capture.restart_time_secs` before publishing the restart marker.
        let captured_restart_time_secs = 17;
        let before = SystemTime::now();
        write_test_legacy(
            &store,
            Duration::from_secs(captured_restart_time_secs),
            Some("captured-generation"),
            before,
        )
        .unwrap();

        let marker = store.read().unwrap().unwrap();
        assert_eq!(
            marker.checkpoint_generation.as_deref(),
            Some("captured-generation")
        );
        let retention = marker.expires_at.duration_since(before).unwrap();
        assert!(retention >= Duration::from_secs(16));
        assert!(retention <= Duration::from_secs(17));
        store.remove().unwrap();
    }

    /// The first marker of a slow stop can run out before the sessions close.
    #[tokio::test]
    async fn renewed_restart_marker_counts_from_the_second_write() {
        let restart = Duration::from_mins(2);
        let generation = Some("captured-generation".to_owned());
        let (dir, store) = marker_store();
        let now = SystemTime::now();
        write_test_legacy(&store, restart, generation.as_deref(), now - restart).unwrap();
        assert!(store.read().unwrap().unwrap().expires_at <= now);

        renew_gr_restart_marker(&store, restart, generation.clone())
            .await
            .unwrap();
        let renewed = store.read().unwrap().unwrap();
        assert!(renewed.expires_at > now + restart - Duration::from_secs(2));
        assert_eq!(renewed.checkpoint_generation, generation);

        // A directory in its place makes the write fail.
        store.remove().unwrap();
        std::fs::create_dir(dir.path().join(GR_RESTART_MARKER_FILE)).unwrap();
        let (log, _guard) = capture_json_log();
        let marker = store.display_path();
        let error = renew_gr_restart_marker(&store, restart, None)
            .await
            .unwrap_err();
        let fields = shutdown_log(
            &log,
            "WARN",
            "the GR restart marker could not be written again before the sessions close; it runs out earlier",
        );
        assert_eq!(fields["marker"], marker.to_str().unwrap());
        assert_eq!(fields["error"], error);
    }

    #[test]
    fn failed_or_timed_out_writer_selects_v1_without_generation_reference() {
        let (_dir, store) = marker_store();
        write_test_legacy(&store, Duration::from_mins(2), None, SystemTime::now()).unwrap();

        let marker = store.read().unwrap().unwrap();
        assert_eq!(marker.checkpoint_generation, None);
        store.remove().unwrap();
    }

    #[tokio::test]
    async fn bounded_marker_io_returns_completed_results() {
        let result = bounded_gr_marker_io(GR_MARKER_IO_DEADLINE, || 7_u32).await;
        assert_eq!(result, Some(7));
    }

    #[tokio::test]
    async fn bounded_marker_io_detaches_a_stalled_operation() {
        // The stall far exceeds any plausible scheduler delay of the timeout,
        // and the detached thread dies with the test process.
        let result = bounded_gr_marker_io(Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_mins(1));
            7_u32
        })
        .await;
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn oversized_checkpoint_publishes_no_bundle_or_v2_marker() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(temp.path()).unwrap());
        let directory = Arc::new(pinned.prepare_warm_bundle().unwrap());
        let marker_store = GrRestartMarkerStore::new(pinned);
        let session = checkpoint_plan_session();
        let capture = WarmCheckpointCapture {
            local_asn: 65_001,
            local_router_id: Ipv4Addr::new(192, 0, 2, 1),
            effective_config_toml: "[global]\nasn = 65001\n".to_string(),
            restart_time_secs: Some(120),
            sessions: vec![session.clone()],
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let responder = tokio::spawn(async move {
            let update = rib_rx.recv().await.expect("warm query sent");
            let RibUpdate::QueryWarmMrtSnapshot { budget, reply, .. } = update else {
                panic!("unexpected RIB query");
            };
            assert_eq!(budget.max_materialized_bytes, 32);
            reply
                .send(Ok(rustbgpd_rib::MrtSnapshotData {
                    peers: vec![rustbgpd_rib::MrtPeerEntry {
                        peer: PeerId::from_addr(session.peer.address),
                        peer_addr: session.peer.address,
                        interface: None,
                        peer_bgp_id: session.peer_router_id,
                        peer_asn: session.peer_asn,
                    }],
                    routes: vec![],
                    evpn_routes: vec![],
                }))
                .expect("coordinator still waiting");
        });

        let result = publish_warm_checkpoint_bounded(
            capture,
            &rib_tx,
            Arc::clone(&directory),
            StdInstant::now() + Duration::from_mins(1),
            32,
        )
        .await;
        responder.await.unwrap();
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.contains("32-byte cap"))
        );
        assert_eq!(
            std::fs::read_dir(temp.path().join(WARM_BUNDLE_DIRECTORY))
                .unwrap()
                .count(),
            0,
            "oversized encoding must not publish an artifact, manifest, or temp file"
        );

        marker_store
            .write_selected(Duration::from_mins(2), result.ok().as_deref())
            .unwrap();
        let marker = marker_store.read().unwrap().unwrap();
        assert_eq!(
            marker.checkpoint_generation, None,
            "failed publication must retain a generationless marker"
        );
        marker_store.remove().unwrap();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise the real warm coordinator through snapshot query, durable publication, and typed load"
    )]
    async fn smet_warm_checkpoint_publication_preserves_typed_payload() {
        use rustbgpd_mrt::{
            SnapshotNlri, SnapshotReader, WarmBundleExpectedV1, WarmBundleFreshnessV1,
        };
        use rustbgpd_wire::{EthernetTagId, EvpnRoute, EvpnSmet, Origin, PathAttribute};
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = PinnedRuntimeStateDirectory::prepare(temp.path()).unwrap();
        let directory = Arc::new(pinned.prepare_warm_bundle().unwrap());
        let mut session = checkpoint_plan_session();
        session.negotiated_families = vec![(Afi::L2Vpn, Safi::Evpn)];
        session.peer_gr_families = session.negotiated_families.clone();
        session.add_path_receive_families.clear();
        let capture = WarmCheckpointCapture {
            local_asn: 65001,
            local_router_id: Ipv4Addr::new(192, 0, 2, 1),
            effective_config_toml: "[global]\nasn = 65001\n".into(),
            restart_time_secs: Some(120),
            sessions: vec![session.clone()],
        };
        let plan = build_warm_checkpoint_plan(&capture.sessions).unwrap();
        let mut expected = WarmBundleExpectedV1 {
            checkpoint_generation: String::new(),
            local_asn: capture.local_asn,
            local_router_id: capture.local_router_id,
            config_sha256: effective_config_sha256(&capture.effective_config_toml),
            resolved_import_policy: resolved_import_policy_digest_v1(&plan.policy_inputs).unwrap(),
            views: plan.views,
        };
        let route = EvpnRoute::Smet(EvpnSmet {
            rd: "65000:100".parse().unwrap(),
            ethernet_tag: EthernetTagId(100),
            source_ip: Some("2001:db8::1".parse().unwrap()),
            group_ip: Some("ff3e::2".parse().unwrap()),
            originator_ip: "192.0.2.9".parse().unwrap(),
            flags: 0xfa,
        });
        let expected_route = route.clone();
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let responder = tokio::spawn(async move {
            let RibUpdate::QueryWarmMrtSnapshot { views, reply, .. } = rib_rx.recv().await.unwrap()
            else {
                panic!("warm snapshot query")
            };
            assert_eq!(views.len(), 1);
            reply
                .send(Ok(rustbgpd_rib::MrtSnapshotData {
                    peers: vec![rustbgpd_rib::MrtPeerEntry {
                        peer: PeerId::from_addr(session.peer.address),
                        peer_addr: session.peer.address,
                        interface: None,
                        peer_bgp_id: session.peer_router_id,
                        peer_asn: session.peer_asn,
                    }],
                    routes: vec![],
                    evpn_routes: vec![rustbgpd_rib::EvpnRibRoute {
                        route,
                        next_hop: "192.0.2.9".parse().unwrap(),
                        link_local_next_hop: None,
                        peer: PeerId::from_addr(session.peer.address),
                        attributes: rustbgpd_rib::AttrSet::new(vec![PathAttribute::Origin(
                            Origin::Igp,
                        )]),
                        received_at: StdInstant::now(),
                        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
                        peer_router_id: session.peer_router_id,
                        is_stale: false,
                        is_llgr_stale: false,
                    }],
                }))
                .unwrap();
        });
        expected.checkpoint_generation = publish_warm_checkpoint_bounded(
            capture,
            &rib_tx,
            Arc::clone(&directory),
            StdInstant::now() + Duration::from_mins(1),
            usize::try_from(MAX_WARM_BUNDLE_SNAPSHOT_BYTES).unwrap(),
        )
        .await
        .unwrap();
        responder.await.unwrap();
        let loaded = rustbgpd_mrt::load_warm_bundle(
            &directory,
            &expected,
            WarmBundleFreshnessV1 {
                now_utc_seconds: i64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs(),
                )
                .unwrap(),
                max_age_seconds: 120,
                max_future_skew_seconds: 1,
            },
        )
        .unwrap();
        assert_eq!(loaded.manifest.view_route_counts, vec![1]);
        let mut reader = SnapshotReader::new(&loaded.snapshot).unwrap();
        let entry = reader.next().unwrap().unwrap();
        let SnapshotNlri::Generic {
            afi: 25,
            safi: 70,
            nlri,
        } = entry.nlri
        else {
            panic!("EVPN RIB_GENERIC")
        };
        assert_eq!(
            rustbgpd_wire::decode_evpn_nlri(&nlri).unwrap(),
            vec![expected_route]
        );
        assert!(reader.next().is_none());
    }

    fn checkpoint_plan_session() -> WarmCheckpointSession {
        WarmCheckpointSession {
            peer: rustbgpd_api::peer_types::PeerKey::new("10.0.0.2".parse().unwrap(), None, None),
            rib_peer: PeerId::from_addr("10.0.0.2".parse().unwrap()),
            session_id: 41,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            negotiated_families: vec![(Afi::Ipv4, Safi::Unicast)],
            peer_gr_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
            add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
            canonical_import_policy: b"canonical-policy-v1".to_vec(),
        }
    }

    #[test]
    fn warm_checkpoint_plan_intersects_gr_with_negotiated_family() {
        let plan = build_warm_checkpoint_plan(&[checkpoint_plan_session()]).unwrap();
        assert_eq!(plan.views.len(), 1);
        assert_eq!(
            plan.views[0].kind,
            WarmBundleViewKindV1::AdjRibInPostImportPolicy
        );
        assert_eq!(plan.views[0].family, WarmBundleFamilyV1::Ipv4Unicast);
        assert!(plan.views[0].add_path_receive);
        assert_eq!(plan.rib_views[0].session_id, 41);
        assert_eq!(plan.policy_inputs[0].view, plan.views[0]);
        assert_eq!(
            plan.policy_inputs[0].canonical_policy,
            b"canonical-policy-v1"
        );
        assert_eq!(plan.add_path_receive.len(), 1);
    }

    /// Add-Path EVPN has no unambiguous dump format, and a scoped or repeated
    /// peer would mix two sessions' routes in one view.
    #[test]
    fn warm_checkpoint_plan_leaves_out_what_a_dump_cannot_represent() {
        let mut session = checkpoint_plan_session();
        let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
        session.negotiated_families.clone_from(&families);
        session.peer_gr_families.clone_from(&families);
        let views = |session: &WarmCheckpointSession| {
            let plan = build_warm_checkpoint_plan(std::slice::from_ref(session)).unwrap();
            assert_eq!(plan.rib_views.len(), plan.views.len());
            plan.views
                .iter()
                .map(|view| view.family)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            views(&session),
            [
                WarmBundleFamilyV1::Ipv4Unicast,
                WarmBundleFamilyV1::L2vpnEvpn
            ]
        );
        session.add_path_receive_families = families;
        assert_eq!(views(&session), [WarmBundleFamilyV1::Ipv4Unicast]);

        let mut scoped = checkpoint_plan_session();
        scoped.peer = rustbgpd_api::peer_types::PeerKey::new(
            "fe80::2".parse().unwrap(),
            Some("eth0".to_string()),
            None,
        );
        for (sessions, expected) in [
            (vec![scoped], "scoped peer"),
            (
                vec![checkpoint_plan_session(), checkpoint_plan_session()],
                "not unique",
            ),
        ] {
            let error = build_warm_checkpoint_plan(&sessions).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }

    #[test]
    fn no_eligible_checkpoint_plan_retains_v1_fallback() {
        let (_dir, store) = marker_store();
        let mut session = checkpoint_plan_session();
        session.peer_gr_families.clear();
        assert!(build_warm_checkpoint_plan(&[session]).is_err());

        store.write_selected(Duration::from_mins(2), None).unwrap();
        let marker = store.read().unwrap().unwrap();
        assert_eq!(marker.checkpoint_generation, None);
        store.remove().unwrap();
    }

    #[test]
    fn warm_checkpoint_digest_tracks_inline_asn_set_content() {
        use rustbgpd_policy::{NamedPolicy, PolicyChain, rpol::RpolFile, sets::SetStore};

        let digest = |asn: u32| {
            let source = format!(
                "asn-set customers {{ {asn} }}
                 policy p {{ term t {{ if route.origin-as in customers {{ accept }} }} }}"
            );
            let compiled = RpolFile::parse(&source)
                .unwrap()
                .compile_policy("p", &[], &mut SetStore::new())
                .unwrap();
            let member = NamedPolicy::from_rpol("p".into(), Arc::new(compiled));
            let chain = PolicyChain::from_named(vec![member]);
            let mut session = checkpoint_plan_session();
            session.canonical_import_policy = chain.warm_checkpoint_identity_v1().unwrap();
            let plan = build_warm_checkpoint_plan(&[session]).unwrap();
            resolved_import_policy_digest_v1(&plan.policy_inputs)
                .unwrap()
                .sha256
        };
        assert_ne!(digest(64500), digest(64501));
    }

    #[test]
    fn effective_config_digest_rejects_runtime_config_mismatch() {
        let before = effective_config_sha256("asn = 65001\n");
        let after = effective_config_sha256("asn = 65001\nhonor_blackhole = true\n");
        assert_eq!(before.len(), 64);
        assert_ne!(before, after);
    }

    #[test]
    fn tcp_ao_listener_key_covers_both_peer_families() {
        // LAN-907: the inventory is family-complete; the transport layer
        // routes each key to the family socket it protects. No peer is
        // silently dropped for being outside a single listener's family.
        let v4 = load_config_from_toml("listener-tcp-ao-v4", &tcp_ao_neighbor_toml("10.0.0.2"));
        let peer = v4.resolved_neighbors().unwrap().pop().unwrap();
        let key = tcp_ao_listener_key_for_neighbor(&peer).unwrap();
        assert_eq!(key.peer.to_string(), "10.0.0.2");

        let v6 = load_config_from_toml("listener-tcp-ao-v6", &tcp_ao_neighbor_toml("2001:db8::2"));
        let peer = v6.resolved_neighbors().unwrap().pop().unwrap();
        let key = tcp_ao_listener_key_for_neighbor(&peer).unwrap();
        assert_eq!(key.peer.to_string(), "2001:db8::2");
        assert_eq!(key.prefix_len, 128);
    }

    #[test]
    fn ipv6_neighbor_auth_reaches_listener_inventory() {
        // LAN-907 regression: these keys were silently dropped by the
        // v4-only listener-family filter, leaving IPv6 peers' inbound MD5
        // and GTSM enforcement fully open.
        let config = load_config_from_toml(
            "listener-v6-auth",
            &tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "2001:db8::2"
remote_asn = 65002
md5_password = "v6-secret"
ttl_security = true
"#,
            ),
        );
        let neighbor = config.resolved_neighbors().unwrap().pop().unwrap();

        assert!(
            md5_listener_key_for_neighbor(&neighbor).is_some(),
            "an IPv6 neighbor's md5_password must reach the listener inventory"
        );
        assert!(
            ttl_security_listener_policy_for_neighbor(&neighbor)
                .hops
                .is_some(),
            "an IPv6 neighbor's ttl_security must reach the listener inventory"
        );
    }

    #[test]
    fn tcp_ao_listener_key_preserves_dynamic_v4_and_v6_prefix_lengths() {
        let range = |prefix: &str| config::DynamicNeighborConfig {
            prefix: prefix.to_string(),
            peer_group: "dynamic".to_string(),
            remote_asn: 0,
            description: None,
            tcp_ao: Some(
                config::TcpAoConfig {
                    key: "secret".to_string(),
                    send_id: 7,
                    recv_id: 9,
                    algorithm: "hmac(sha256)".to_string(),
                    preferred: false,
                    deprecated: false,
                }
                .into(),
            ),
            bfd: None,
        };

        let v4 = tcp_ao_listener_key_for_dynamic_range(&range("192.0.2.0/24")).unwrap();
        let v6 = tcp_ao_listener_key_for_dynamic_range(&range("2001:db8::/48")).unwrap();
        assert_eq!(
            (v4.peer.to_string(), v4.prefix_len),
            ("192.0.2.0".to_string(), 24)
        );
        assert_eq!(
            (v6.peer.to_string(), v6.prefix_len),
            ("2001:db8::".to_string(), 48)
        );
    }

    #[test]
    fn md5_listener_key_covers_resolved_static_password_and_group_dynamic_range() {
        let config = load_config_from_toml(
            "listener-md5-inventory",
            &tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.members]
md5_password = "group-secret"
ttl_security = true

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "members"

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "members"
"#,
            ),
        );
        let neighbor = config.resolved_neighbors().unwrap().pop().unwrap();

        // Static: password inherited from the peer group, keyed host-length.
        let static_key = md5_listener_key_for_neighbor(&neighbor).unwrap();
        assert_eq!(static_key.peer.to_string(), "10.0.0.2");
        assert_eq!(static_key.prefix_len, 32);

        // Dynamic: the group's password becomes a prefix-scoped listener key
        // even though dynamic members never active-open.
        let dynamic_key =
            md5_listener_key_for_dynamic_range(&config.dynamic_neighbors[0], &config.peer_groups)
                .unwrap();
        assert_eq!(dynamic_key.peer.to_string(), "192.0.2.0");
        assert_eq!(dynamic_key.prefix_len, 24);

        // GTSM selectors resolve from the same sources.
        let static_ttl = ttl_security_listener_policy_for_neighbor(&neighbor);
        assert_eq!(static_ttl.owner, TcpAoListenerOwnerKind::Static);
        assert_eq!(static_ttl.hops, std::num::NonZeroU8::new(1));
        let dynamic_ttl = ttl_security_listener_policy_for_dynamic_range(
            &config.dynamic_neighbors[0],
            &config.peer_groups,
        )
        .unwrap();
        assert_eq!(dynamic_ttl.owner, TcpAoListenerOwnerKind::Dynamic);
        assert_eq!(dynamic_ttl.prefix_len, 24);
        assert_eq!(dynamic_ttl.hops, std::num::NonZeroU8::new(1));
    }

    #[test]
    fn md5_listener_key_skips_unprotected_entries() {
        let config = load_config_from_toml(
            "listener-md5-skips",
            &tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[peer_groups.plain]
hold_time = 90

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "plain"

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "plain"
"#,
            ),
        );
        let neighbor = config.resolved_neighbors().unwrap().pop().unwrap();

        assert!(md5_listener_key_for_neighbor(&neighbor).is_none());
        assert!(
            md5_listener_key_for_dynamic_range(&config.dynamic_neighbors[0], &config.peer_groups)
                .is_none()
        );
        // Unprotected entries still emit non-enforcing GTSM selectors so a
        // static exception inside an enforcing range resolves correctly.
        let static_ttl = ttl_security_listener_policy_for_neighbor(&neighbor);
        assert!(static_ttl.hops.is_none());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression inventory keeps all restart-time combinations in one oracle"
    )]
    fn max_gr_restart_time_uses_largest_enabled_peer() {
        let config = crate::config::Config {
            config_epoch: None,
            global: crate::config::Global {
                asn: 65001,
                router_id: "10.0.0.1".to_string(),
                listen_port: 179,
                listen_addresses: None,
                cluster_id: None,
                runtime_state_dir: "/tmp".to_string(),
                unnumbered: None,
                next_hop_tracking: crate::config::NextHopTrackingConfig::default(),
                telemetry: crate::config::TelemetryConfig {
                    prometheus_addr: Some("127.0.0.1:9179".to_string()),
                    dataplane_readiness: false,
                    log_format: crate::config::LogFormatConfig::Json,
                    grpc_tcp: None,
                    grpc_uds: None,
                },
                dynamic_neighbor_limit: None,
                worker_threads: None,
                honor_graceful_shutdown: false,
                honor_blackhole: false,
                multipath_relax: false,
                link_bandwidth_weighted: false,
                fast_external_failover: None,
                install_blackhole_discard: false,
                allow_blackhole_broad_prefixes: false,
                blackhole_discard_max_active: None,
                blackhole_discard_install_rate_per_minute: None,
                blackhole_discard_install_burst: None,
                ebgp_requires_policy: None,
                warm_cache_checkpoint_on_shutdown: false,
                max_as_path_length: rustbgpd_transport::DEFAULT_MAX_AS_PATH_LENGTH,
                gr_eor_replay_owners: Vec::new(),
            },
            security: crate::config::SecurityConfig::default(),
            neighbors: vec![
                crate::config::Neighbor {
                    admin_down: None,
                    admin_down_reason: None,
                    tcp_mss: None,
                    min_hold_time: None,
                    address: "10.0.0.2".to_string(),
                    interface: None,
                    vrf: None,
                    remote_asn: 65002.into(),
                    description: None,
                    peer_group: None,
                    hold_time: None,
                    send_hold_time: None,
                    slow_peer_threshold_pct: None,
                    slow_peer_duration: None,
                    slow_peer_isolation: None,
                    fast_external_failover: None,
                    max_prefixes: None,
                    max_prefixes_ipv4_unicast: None,
                    max_prefixes_ipv6_unicast: None,
                    max_prefixes_received_ipv4_unicast: None,
                    max_prefixes_received_ipv6_unicast: None,
                    max_prefixes_l3vpn_ipv4_unicast: None,
                    max_prefixes_l3vpn_ipv6_unicast: None,
                    max_prefixes_ipv4_labeled_unicast: None,
                    max_prefixes_ipv6_labeled_unicast: None,
                    max_prefixes_l2vpn_evpn: None,
                    max_prefixes_ipv4_flowspec: None,
                    max_prefixes_ipv6_flowspec: None,
                    max_prefixes_rtc: None,
                    max_prefixes_linkstate: None,
                    max_prefixes_linkstate_vpn: None,
                    max_prefix_action: None,
                    max_prefix_warning_percent: None,
                    max_prefixes_out_ipv4_unicast: None,
                    max_prefixes_out_ipv6_unicast: None,
                    max_prefix_restart_seconds: None,
                    md5_password: None,
                    tcp_ao: None,
                    bfd: None,
                    ttl_security: Some(false),
                    ttl_security_hops: None,
                    families: Vec::new(),
                    required_families: Vec::new(),
                    graceful_restart: Some(true),
                    gr_restart_time: Some(90),
                    gr_peer_restart_time_max: None,
                    gr_stale_routes_time: None,
                    gr_eor_grace_time: None,
                    llgr_stale_time: None,
                    local_address: None,
                    local_asn: None,
                    local_asn_mode: None,
                    allow_own_as: None,
                    as_override: None,
                    remote_port: None,
                    passive: None,
                    connect_retry_time: None,
                    local_ipv6_nexthop: None,
                    route_reflector_client: Some(false),
                    orr_vantage: None,
                    route_server_client: Some(false),
                    send_non_transitive_extended_communities: Some(false),
                    per_client_best: None,
                    next_hop_ownership: None,
                    interpret_rfc1997: None,
                    accept_origin_validation_state: None,
                    retain_pre_policy: None,
                    rs_control_communities: None,
                    role: None,
                    strict_role: None,
                    prefix_orf_receive: None,
                    disable_ipv4_unicast: None,
                    link_local_next_hop: None,
                    remove_private_as: None,
                    discard_path_attributes: None,
                    add_path: None,
                    import_policy: Vec::new(),
                    export_policy: Vec::new(),
                    import_policy_chain: Vec::new(),
                    export_policy_chain: Vec::new(),
                    conditional_advertisements: Vec::new(),
                    route_flap_dampening: None,
                    log_level: None,
                },
                crate::config::Neighbor {
                    admin_down: None,
                    admin_down_reason: None,
                    tcp_mss: None,
                    min_hold_time: None,
                    address: "10.0.0.3".to_string(),
                    interface: None,
                    vrf: None,
                    remote_asn: 65003.into(),
                    description: None,
                    peer_group: None,
                    hold_time: None,
                    send_hold_time: None,
                    slow_peer_threshold_pct: None,
                    slow_peer_duration: None,
                    slow_peer_isolation: None,
                    fast_external_failover: None,
                    max_prefixes: None,
                    max_prefixes_ipv4_unicast: None,
                    max_prefixes_ipv6_unicast: None,
                    max_prefixes_received_ipv4_unicast: None,
                    max_prefixes_received_ipv6_unicast: None,
                    max_prefixes_l3vpn_ipv4_unicast: None,
                    max_prefixes_l3vpn_ipv6_unicast: None,
                    max_prefixes_ipv4_labeled_unicast: None,
                    max_prefixes_ipv6_labeled_unicast: None,
                    max_prefixes_l2vpn_evpn: None,
                    max_prefixes_ipv4_flowspec: None,
                    max_prefixes_ipv6_flowspec: None,
                    max_prefixes_rtc: None,
                    max_prefixes_linkstate: None,
                    max_prefixes_linkstate_vpn: None,
                    max_prefix_action: None,
                    max_prefix_warning_percent: None,
                    max_prefixes_out_ipv4_unicast: None,
                    max_prefixes_out_ipv6_unicast: None,
                    max_prefix_restart_seconds: None,
                    md5_password: None,
                    tcp_ao: None,
                    bfd: None,
                    ttl_security: Some(false),
                    ttl_security_hops: None,
                    families: Vec::new(),
                    required_families: Vec::new(),
                    graceful_restart: Some(true),
                    gr_restart_time: Some(180),
                    gr_peer_restart_time_max: None,
                    gr_stale_routes_time: None,
                    gr_eor_grace_time: None,
                    llgr_stale_time: None,
                    local_address: None,
                    local_asn: None,
                    local_asn_mode: None,
                    allow_own_as: None,
                    as_override: None,
                    remote_port: None,
                    passive: None,
                    connect_retry_time: None,
                    local_ipv6_nexthop: None,
                    route_reflector_client: Some(false),
                    orr_vantage: None,
                    route_server_client: Some(false),
                    send_non_transitive_extended_communities: Some(false),
                    per_client_best: None,
                    next_hop_ownership: None,
                    interpret_rfc1997: None,
                    accept_origin_validation_state: None,
                    retain_pre_policy: None,
                    rs_control_communities: None,
                    role: None,
                    strict_role: None,
                    prefix_orf_receive: None,
                    disable_ipv4_unicast: None,
                    link_local_next_hop: None,
                    remove_private_as: None,
                    discard_path_attributes: None,
                    add_path: None,
                    import_policy: Vec::new(),
                    export_policy: Vec::new(),
                    import_policy_chain: Vec::new(),
                    export_policy_chain: Vec::new(),
                    conditional_advertisements: Vec::new(),
                    route_flap_dampening: None,
                    log_level: None,
                },
                crate::config::Neighbor {
                    admin_down: None,
                    admin_down_reason: None,
                    tcp_mss: None,
                    min_hold_time: None,
                    address: "10.0.0.4".to_string(),
                    interface: None,
                    vrf: None,
                    remote_asn: 65004.into(),
                    description: None,
                    peer_group: None,
                    hold_time: None,
                    send_hold_time: None,
                    slow_peer_threshold_pct: None,
                    slow_peer_duration: None,
                    slow_peer_isolation: None,
                    fast_external_failover: None,
                    max_prefixes: None,
                    max_prefixes_ipv4_unicast: None,
                    max_prefixes_ipv6_unicast: None,
                    max_prefixes_received_ipv4_unicast: None,
                    max_prefixes_received_ipv6_unicast: None,
                    max_prefixes_l3vpn_ipv4_unicast: None,
                    max_prefixes_l3vpn_ipv6_unicast: None,
                    max_prefixes_ipv4_labeled_unicast: None,
                    max_prefixes_ipv6_labeled_unicast: None,
                    max_prefixes_l2vpn_evpn: None,
                    max_prefixes_ipv4_flowspec: None,
                    max_prefixes_ipv6_flowspec: None,
                    max_prefixes_rtc: None,
                    max_prefixes_linkstate: None,
                    max_prefixes_linkstate_vpn: None,
                    max_prefix_action: None,
                    max_prefix_warning_percent: None,
                    max_prefixes_out_ipv4_unicast: None,
                    max_prefixes_out_ipv6_unicast: None,
                    max_prefix_restart_seconds: None,
                    md5_password: None,
                    tcp_ao: None,
                    bfd: None,
                    ttl_security: Some(false),
                    ttl_security_hops: None,
                    families: Vec::new(),
                    required_families: Vec::new(),
                    graceful_restart: Some(false),
                    gr_restart_time: Some(300),
                    gr_peer_restart_time_max: None,
                    gr_stale_routes_time: None,
                    gr_eor_grace_time: None,
                    llgr_stale_time: None,
                    local_address: None,
                    local_asn: None,
                    local_asn_mode: None,
                    allow_own_as: None,
                    as_override: None,
                    remote_port: None,
                    passive: None,
                    connect_retry_time: None,
                    local_ipv6_nexthop: None,
                    route_reflector_client: Some(false),
                    orr_vantage: None,
                    route_server_client: Some(false),
                    send_non_transitive_extended_communities: Some(false),
                    per_client_best: None,
                    next_hop_ownership: None,
                    interpret_rfc1997: None,
                    accept_origin_validation_state: None,
                    retain_pre_policy: None,
                    rs_control_communities: None,
                    role: None,
                    strict_role: None,
                    prefix_orf_receive: None,
                    disable_ipv4_unicast: None,
                    link_local_next_hop: None,
                    remove_private_as: None,
                    discard_path_attributes: None,
                    add_path: None,
                    import_policy: Vec::new(),
                    export_policy: Vec::new(),
                    import_policy_chain: Vec::new(),
                    export_policy_chain: Vec::new(),
                    conditional_advertisements: Vec::new(),
                    route_flap_dampening: None,
                    log_level: None,
                },
            ]
            .into(),
            peer_groups: std::collections::HashMap::new(),
            policy: crate::config::PolicyConfig::default(),
            flowspec: crate::config::FlowSpecConfig::default(),
            rpki: None,
            bmp: None,
            gnmi_dialout: None,
            mrt: None,
            file_path: None,
            source_file_target: None,
            dynamic_neighbors: Vec::new(),
            evpn_instances: Vec::new(),
            ethernet_segments: Vec::new(),
            evpn_core_isolation: None,
            evpn_ip_vrfs: Vec::new(),
            managed_netdevs: crate::config::ManagedNetdevsConfig::default(),
            fib_tables: Vec::new(),
            vrfs: Vec::new(),
            srv6: None,
            srv6_locators: Vec::new(),
            networks: Vec::new(),
            bfd_profiles: Vec::new(),
            apply_bum_enforcement: false,
            inbound_admission: crate::config::InboundAdmissionConfig::default(),
        };

        assert_eq!(max_gr_seconds(&config, gr_retention_secs), Some(180));

        let mut unresolved = config.clone();
        unresolved.neighbors[0].address = "fe80::1".to_string();
        unresolved.neighbors[0].interface = Some("rbgp-definitely-missing0".to_string());
        assert!(unresolved.resolved_neighbors().is_err());
        assert_eq!(
            max_gr_seconds(&unresolved, gr_retention_secs),
            Some(180),
            "resolution failure must retain the previous raw-config marker fallback"
        );
    }

    /// The marker lasts as long as a neighbor may keep our routes. The window
    /// after the start stays short; both equal the restart time without LLGR.
    #[test]
    fn marker_lifetime_counts_llgr_and_the_restart_window_does_not() {
        let config = |neighbors: &str| -> Config {
            toml::from_str(&format!(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                 [global.telemetry]\nlog_format = \"json\"\n\
                 [peer_groups.long]\ngr_restart_time = 10\nllgr_stale_time = 3600\n{neighbors}"
            ))
            .unwrap()
        };
        let numbered = |address: u8, settings: &str| {
            format!(
                "[[neighbors]]\naddress = \"10.0.0.{address}\"\nremote_asn = 65002\n{settings}\n"
            )
        };
        for (neighbors, lifetime, window) in [
            (numbered(2, ""), Some(120), Some(120)),
            (numbered(2, "gr_restart_time = 10"), Some(10), Some(10)),
            (
                numbered(2, "gr_restart_time = 10\nllgr_stale_time = 0"),
                Some(10),
                Some(10),
            ),
            (
                numbered(2, "gr_restart_time = 10\nllgr_stale_time = 120"),
                Some(130),
                Some(30),
            ),
            (numbered(2, "llgr_stale_time = 7200"), Some(7320), Some(120)),
            // The largest format values, 194 days.
            (
                numbered(2, "gr_restart_time = 4095\nllgr_stale_time = 16777215"),
                Some(16_781_310),
                Some(4095),
            ),
            // One neighbor's sum, not the two largest values of two neighbors.
            (
                numbered(2, "gr_restart_time = 300")
                    + &numbered(3, "gr_restart_time = 10\nllgr_stale_time = 400"),
                Some(410),
                Some(300),
            ),
            (numbered(2, "peer_group = \"long\""), Some(3610), Some(30)),
            (
                numbered(2, "peer_group = \"long\"\nllgr_stale_time = 0"),
                Some(10),
                Some(10),
            ),
            (
                "[[neighbors]]\ninterface = \"rbgp-absent0\"\nremote_asn = \"external\"\n\
                 peer_group = \"long\"\n"
                    .to_string(),
                Some(3610),
                Some(30),
            ),
            // LLGR is not advertised without Graceful Restart.
            (
                numbered(2, "graceful_restart = false\nllgr_stale_time = 3600"),
                None,
                None,
            ),
            // Unresolvable: the neighbor's own settings.
            (
                numbered(
                    2,
                    "peer_group = \"gone\"\ngr_restart_time = 10\nllgr_stale_time = 120",
                ),
                Some(130),
                Some(30),
            ),
        ] {
            let config = config(&neighbors);
            assert_eq!(
                (
                    max_gr_seconds(&config, gr_retention_secs),
                    max_gr_seconds(&config, gr_restart_window_secs),
                ),
                (lifetime, window),
                "{neighbors}"
            );
        }
    }

    #[test]
    fn rfc_rule_plain_gr_defers_both_peers_for_remaining_marker_time() {
        let (_dir, store) = marker_store();
        let written = UNIX_EPOCH + Duration::from_hours(10);
        write_test_marker(
            &store,
            Duration::from_secs(gr_retention_secs(120, 0)),
            None,
            MarkerFaultPoint::None,
            written,
            Ok(test_clock_sample(100_000)),
        )
        .unwrap();
        let marker = store.read().unwrap().unwrap();
        let resolution = resolve_gr_restart_marker(
            &marker,
            written + Duration::from_secs(20),
            Ok(test_clock_sample(120_000)),
            Some(gr_restart_window_secs(120, 0)),
        )
        .unwrap();
        assert_eq!(resolution.remaining, Duration::from_secs(100));
        let neighbors = ["10.0.0.1:179", "10.0.0.2:179"].map(|address| {
            let mut neighbor = resolved_neighbor_with_mss(address, None);
            neighbor.transport_config.peer.graceful_restart = true;
            neighbor
        });
        let start = StdInstant::now();
        let deadline = start + resolution.remaining;
        let plan = planned_restart(&neighbors, &[], start.into(), deadline, &[]);
        assert_eq!(plan.deferral.waiters.len(), 2);
        assert!(
            (deadline.saturating_duration_since(StdInstant::now())..=resolution.remaining)
                .contains(&plan.deferral.timeout)
        );
    }

    /// `gr_restart_time = 10`, `llgr_stale_time = 120`: any stop under 130 s
    /// opens a window of at most 30 s, by either clock.
    #[test]
    fn a_long_lived_marker_opens_a_short_window_until_it_expires() {
        let (_dir, store) = marker_store();
        let written = UNIX_EPOCH + Duration::from_hours(10);
        let lifetime = Duration::from_secs(gr_retention_secs(10, 120));
        let window = Some(gr_restart_window_secs(10, 120));
        write_test_marker(
            &store,
            lifetime,
            None,
            MarkerFaultPoint::None,
            written,
            Ok(test_clock_sample(100_000)),
        )
        .unwrap();
        let marker = store.read().unwrap().unwrap();
        for (stopped, remaining) in [
            (0, Some(30)),
            (15, Some(30)),
            (100, Some(30)),
            (125, Some(5)),
            (130, None),
            (3600, None),
        ] {
            let wall_now = written + Duration::from_secs(stopped);
            let sample = test_clock_sample(100_000 + stopped * 1000);
            let mut rebooted = sample.clone();
            rebooted.boot_id = "87654321-4321-4abc-8def-ba0987654321".to_string();
            for sample in [sample, rebooted] {
                assert_eq!(
                    resolve_gr_restart_marker(&marker, wall_now, Ok(sample), window)
                        .map(|resolution| resolution.remaining),
                    remaining.map(Duration::from_secs),
                    "stopped for {stopped} s"
                );
            }
        }
        store.remove().unwrap();
    }

    /// A scoped neighbor whose interface is gone at shutdown keeps its
    /// peer-group restart time in the marker window: the window needs no
    /// live interface index, and the raw fallback would read 120.
    #[test]
    fn marker_window_keeps_peer_group_restart_time_for_a_missing_interface() {
        let config: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.slow]
gr_restart_time = 300
[[neighbors]]
address = "fe80::1"
interface = "rbgp-definitely-missing0"
remote_asn = 65002
peer_group = "slow"
"#,
        )
        .unwrap();
        assert!(config.resolved_neighbors().is_err());
        assert_eq!(max_gr_seconds(&config, gr_retention_secs), Some(300));
    }

    /// Startup resolution defers a missing link-local interface (`peer_scope_id
    /// = None`, scope 0 on `remote_addr`) so numbered peers still come up,
    /// while strict `resolved_neighbors()` continues to reject it.
    #[test]
    fn resolved_neighbors_for_startup_defers_missing_link_local_interface() {
        use crate::config::DIAL_PORT;
        use std::net::SocketAddr;

        let config: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
address = "127.0.0.2"
remote_asn = 65002
[[neighbors]]
address = "fe80::1"
interface = "rbgp-definitely-missing0"
remote_asn = 65003
link_local_next_hop = true
"#,
        )
        .unwrap();
        assert!(config.resolved_neighbors().is_err());
        let startup = config
            .resolved_neighbors_for_startup()
            .expect("startup resolution must defer missing link-local interface");
        assert_eq!(startup.len(), 2);
        assert_eq!(
            startup[0].transport_config.remote_addr,
            SocketAddr::new("127.0.0.2".parse().unwrap(), DIAL_PORT)
        );
        assert_eq!(
            startup[1].transport_config.peer_interface.as_deref(),
            Some("rbgp-definitely-missing0")
        );
        assert_eq!(startup[1].transport_config.peer_scope_id, None);
        assert_eq!(
            startup[1].transport_config.remote_addr,
            SocketAddr::new("fe80::1".parse().unwrap(), DIAL_PORT)
        );
        assert!(startup[1].transport_config.peer.link_local_next_hop);
    }

    /// The IPv6 listener sends Hop Limit 255 from startup exactly when an
    /// interface-only neighbor runs GTSM, directly or from its peer group.
    #[test]
    fn interface_only_gtsm_sets_the_listener_outbound_hop_limit() {
        let config = |neighbor: &str| -> Config {
            toml::from_str(&format!(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                 [global.telemetry]\nlog_format = \"json\"\n\
                 [peer_groups.fabric]\nttl_security = true\n\
                 [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
                 families = [\"ipv6_unicast\"]\n{neighbor}"
            ))
            .unwrap()
        };
        assert!(!interface_only_gtsm(&config("")));
        assert!(interface_only_gtsm(&config("ttl_security = true\n")));
        assert!(interface_only_gtsm(&config("peer_group = \"fabric\"\n")));
    }

    /// An interface-only neighbor whose port is absent (allowed at load)
    /// still counts toward the startup inventories: the GR restart window and
    /// the listener MSS clamp. The warm checkpoint uses the same resolution.
    #[test]
    fn interface_only_neighbors_count_toward_startup_inventories_with_their_port_absent() {
        let config: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"

[peer_groups.fabric]
gr_restart_time = 300

[[neighbors]]
interface = "rbgp-absent0"
remote_asn = "external"
peer_group = "fabric"
tcp_mss = 1200
"#,
        )
        .unwrap();
        // Mutation-red: a placeholder that is not link-local looks the absent
        // interface up and fails every one of these.
        assert_eq!(
            config
                .interface_only_resolved_for_comparison()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            max_gr_seconds(&config, gr_retention_secs),
            Some(300),
            "the group's restart time, not the raw-config fallback"
        );
        assert_eq!(listener_mss_clamps(&config, &[]), (None, Some(1200)));
    }

    /// Helper: build a `ResolvedNeighbor` with the given remote address and
    /// `tcp_mss` clamp, all other fields at defaults.
    fn resolved_neighbor_with_mss(addr: &str, tcp_mss: Option<u16>) -> config::ResolvedNeighbor {
        let remote_addr: std::net::SocketAddr = addr.parse().unwrap();
        let mut transport = rustbgpd_transport::TransportConfig::new(
            rustbgpd_fsm::PeerConfig::default(),
            remote_addr,
        );
        transport.tcp_mss = tcp_mss;
        config::ResolvedNeighbor {
            admin_down: None,
            transport_config: transport,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            max_prefix_restart_seconds: None,
            label: format!("peer-{addr}"),
            import_policy: None,
            export_policy: None,
            peer_group: None,
            rfc8212_external: false,
        }
    }

    /// Only GR neighbors that set the window get one. Each deadline counts
    /// from daemon start, even when startup work ran past it, and none
    /// outlives the remaining restart-marker window.
    #[test]
    fn eor_grace_config_selects_and_clamps_windows() {
        let mut long = resolved_neighbor_with_mss("10.0.0.2:179", None);
        long.transport_config.gr_eor_grace_time = 60;
        let mut short = resolved_neighbor_with_mss("10.0.0.3:179", None);
        short.transport_config.gr_eor_grace_time = 5;
        let mut unset = resolved_neighbor_with_mss("10.0.0.4:179", None);
        unset.transport_config.peer.graceful_restart = true;
        let mut no_gr = resolved_neighbor_with_mss("10.0.0.5:179", None);
        no_gr.transport_config.gr_eor_grace_time = 5;
        no_gr.transport_config.peer.graceful_restart = false;
        for neighbor in [&mut long, &mut short] {
            neighbor.transport_config.peer.graceful_restart = true;
        }
        let now = StdInstant::now();
        // Startup took 30 s: the 5 s window is already over.
        let start_time = tokio::time::Instant::from_std(now)
            .checked_sub(Duration::from_secs(30))
            .unwrap();
        let restart_deadline = now + Duration::from_secs(20);
        let config = eor_grace_config(
            &[long, short, unset, no_gr],
            start_time,
            restart_deadline,
            &[],
        );
        let deadlines: Vec<_> = config
            .peers
            .iter()
            .map(|peer| (peer.peer.to_string(), peer.deadline))
            .collect();
        assert_eq!(
            deadlines,
            vec![
                (
                    "10.0.0.2".to_string(),
                    tokio::time::Instant::from_std(restart_deadline)
                ),
                ("10.0.0.3".to_string(), start_time + Duration::from_secs(5)),
            ]
        );
    }

    #[test]
    fn interface_only_eor_grace_uses_startup_deadlines_and_effective_families() {
        let config: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.fabric]
gr_restart_time = 120
gr_eor_grace_time = 60
[[neighbors]]
interface = "rbgp-absent0"
remote_asn = "external"
peer_group = "fabric"
families = ["ipv6_unicast"]
[[neighbors]]
interface = "rbgp-absent1"
remote_asn = "external"
gr_eor_grace_time = 0
"#,
        )
        .unwrap();
        let addressed = config.resolved_neighbors().unwrap();
        let interfaces = config.interface_only_resolved_for_comparison().unwrap();
        let now = StdInstant::now();
        let start = tokio::time::Instant::from_std(now) - Duration::from_secs(30);
        let deadline = now + Duration::from_secs(10);
        let grace = eor_grace_config(addressed.iter().chain(&interfaces), start, deadline, &[]);
        assert_eq!(grace.peers.len(), 1);
        assert_eq!(
            grace.peers[0].peer,
            rustbgpd_rib::EorGraceTarget::Interface("rbgp-absent0".into())
        );
        assert_eq!(
            grace.peers[0].deadline,
            tokio::time::Instant::from_std(deadline)
        );
        assert_eq!(grace.peers[0].families, [(Afi::Ipv6, Safi::Unicast)]);
    }

    /// A planned restart whose only Graceful Restart neighbors are
    /// interface-only still defers selection (RFC 4724 §4.1): each is a
    /// waiter by interface, and the grace windows and the Restart State
    /// bindings come from that same roster.
    #[test]
    fn interface_only_planned_restart_derives_every_list_from_one_roster() {
        let config: Config = toml::from_str(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
interface = "rbgp-absent0"
remote_asn = "external"
families = ["ipv6_unicast"]
gr_eor_grace_time = 60
[[neighbors]]
interface = "rbgp-absent1"
remote_asn = "external"
graceful_restart = false
"#,
        )
        .unwrap();
        assert!(config.resolved_neighbors().unwrap().is_empty());
        let interfaces = config.interface_only_resolved_for_comparison().unwrap();
        let now = StdInstant::now();
        let restart = planned_restart(
            &[],
            &interfaces,
            tokio::time::Instant::from_std(now),
            now + Duration::from_secs(120),
            &[],
        );
        let target = rustbgpd_rib::EorGraceTarget::Interface("rbgp-absent0".into());
        assert_eq!(
            restart.deferral.waiters,
            [rustbgpd_rib::SelectionDeferralWaiterConfig {
                peer: target.clone(),
                families: vec![(Afi::Ipv6, Safi::Unicast)],
            }],
            "an interface-only GR neighbor is a selection-deferral waiter"
        );
        let grace: Vec<_> = restart
            .eor_grace
            .peers
            .iter()
            .map(|peer| &peer.peer)
            .collect();
        assert_eq!(grace, [&target]);
    }

    /// End-of-RIB waits for the Graceful Restart neighbors that may connect:
    /// not for one that is shut down in the configuration, which selection
    /// deferral ignores anyway while it has no session.
    #[test]
    fn planned_restart_waits_for_every_neighbor_that_is_not_shut_down() {
        let neighbor = |address: &str, graceful_restart: bool| {
            let mut neighbor = resolved_neighbor_with_mss(address, None);
            neighbor.transport_config.peer.graceful_restart = graceful_restart;
            neighbor
        };
        let mut shut_down = neighbor("10.0.0.3:179", true);
        shut_down.admin_down = Some("maintenance".into());
        let now = StdInstant::now();
        let restart = planned_restart(
            &[
                neighbor("10.0.0.2:179", true),
                shut_down,
                neighbor("10.0.0.4:179", false),
            ],
            &[],
            tokio::time::Instant::from_std(now),
            now + Duration::from_secs(120),
            &[],
        );
        let names = |waiters: &[rustbgpd_rib::SelectionDeferralWaiterConfig]| -> Vec<String> {
            waiters
                .iter()
                .map(|waiter| waiter.peer.to_string())
                .collect()
        };
        assert_eq!(names(&restart.eor_sources), ["10.0.0.2"]);
        assert_eq!(names(&restart.deferral.waiters), ["10.0.0.2", "10.0.0.3"]);
    }

    /// When only an IPv4 neighbor has `tcp_mss = 536`, the IPv4 listener gets
    /// 536 and the IPv6 listener is unclamped.
    #[test]
    fn family_partitioned_listener_mss_ipv4_only_clamp() {
        let neighbors = vec![
            resolved_neighbor_with_mss("10.0.0.2:179", Some(536)),
            resolved_neighbor_with_mss("[2001:db8::2]:179", None),
        ];
        let (v4, v6) = family_partitioned_listener_mss(&neighbors);
        assert_eq!(v4, Some(536), "IPv4 listener must get the IPv4 clamp");
        assert_eq!(v6, None, "IPv6 listener must be unclamped");
    }

    /// When both families have neighbors with different `tcp_mss` values,
    /// each listener gets its own family's minimum — an IPv4 tunnel
    /// constraint does not down-clamp the IPv6 listener.
    #[test]
    fn family_partitioned_listener_mss_both_families_independent() {
        let neighbors = vec![
            resolved_neighbor_with_mss("10.0.0.2:179", Some(536)),
            resolved_neighbor_with_mss("10.0.0.3:179", Some(1300)),
            resolved_neighbor_with_mss("[2001:db8::2]:179", Some(1220)),
            resolved_neighbor_with_mss("[2001:db8::3]:179", Some(1400)),
        ];
        let (v4, v6) = family_partitioned_listener_mss(&neighbors);
        assert_eq!(
            v4,
            Some(536),
            "IPv4 listener must get the smallest IPv4 clamp"
        );
        assert_eq!(
            v6,
            Some(1220),
            "IPv6 listener must get the smallest IPv6 clamp, not the IPv4 minimum"
        );
    }

    /// When no neighbor sets `tcp_mss`, both listeners are unclamped.
    #[test]
    fn family_partitioned_listener_mss_no_clamps() {
        let neighbors = vec![
            resolved_neighbor_with_mss("10.0.0.2:179", None),
            resolved_neighbor_with_mss("[2001:db8::2]:179", None),
        ];
        let (v4, v6) = family_partitioned_listener_mss(&neighbors);
        assert_eq!(v4, None);
        assert_eq!(v6, None);
    }

    #[test]
    fn non_loopback_grpc_tcp_warning_covers_all_combinations() {
        for tls in [false, true] {
            for bearer in [false, true] {
                for mtls in [false, true] {
                    assert_eq!(
                        non_loopback_grpc_tcp_warning(true, tls, bearer, mtls),
                        None,
                        "loopback listener must not warn (tls={tls}, bearer={bearer}, mtls={mtls})"
                    );
                }
            }
        }

        let unauth_plain = non_loopback_grpc_tcp_warning(false, false, false, false)
            .expect("non-loopback unauthenticated plaintext must warn");
        assert!(unauth_plain.contains("without authentication"));

        let unauth_tls = non_loopback_grpc_tcp_warning(false, true, false, false)
            .expect("non-loopback TLS without client auth must warn");
        assert!(unauth_tls.contains("without client authentication"));

        let bearer_plain = non_loopback_grpc_tcp_warning(false, false, true, false)
            .expect("non-loopback plaintext bearer must warn");
        assert!(bearer_plain.contains("bearer authentication"));
        assert!(bearer_plain.contains("no transport encryption"));

        for bearer in [false, true] {
            let unencrypted_mtls = non_loopback_grpc_tcp_warning(false, false, bearer, true)
                .expect("non-loopback unencrypted posture must warn");
            assert!(unencrypted_mtls.contains("without transport encryption"));
        }

        let tls_bearer = non_loopback_grpc_tcp_warning(false, true, true, false)
            .expect("non-loopback TLS + bearer emits exposure reminder");
        assert!(tls_bearer.contains("TLS and bearer authentication"));
        assert!(!tls_bearer.contains("without authentication"));
        assert!(!tls_bearer.contains("no transport encryption"));

        let mtls_only = non_loopback_grpc_tcp_warning(false, true, false, true)
            .expect("non-loopback mTLS emits exposure reminder");
        assert!(mtls_only.contains("with mTLS;"));
        assert!(!mtls_only.contains("without authentication"));
        assert!(!mtls_only.contains("no transport encryption"));

        let mtls_and_bearer = non_loopback_grpc_tcp_warning(false, true, true, true)
            .expect("non-loopback mTLS + bearer emits exposure reminder");
        assert!(mtls_and_bearer.contains("with mTLS and bearer authentication"));
        assert!(!mtls_and_bearer.contains("without authentication"));
        assert!(!mtls_and_bearer.contains("no transport encryption"));
    }

    #[test]
    fn grpc_listener_auth_label_covers_all_combinations() {
        assert_eq!(grpc_listener_auth_label(false, false), "");
        assert_eq!(grpc_listener_auth_label(true, false), " (token auth)");
        assert_eq!(grpc_listener_auth_label(false, true), " (mTLS)");
        assert_eq!(grpc_listener_auth_label(true, true), " (mTLS + token auth)");
    }

    #[test]
    fn bmp_initiation_with_empty_sys_name_emits_required_tlvs_with_default() {
        let bmp_config: config::BmpConfig = toml::from_str(
            r#"
sys_name = ""
sys_descr = ""
"#,
        )
        .expect("parse BMP config with explicit empty sys_name");
        assert_eq!(bmp_config.sys_name, "");

        let (sys_name, sys_descr) = effective_bmp_initiation_strings(&bmp_config);
        assert_eq!(sys_name, config::DEFAULT_BMP_SYS_NAME);
        assert_eq!(sys_descr, format!("rustbgpd {}", env!("CARGO_PKG_VERSION")));

        let msg = rustbgpd_bmp::codec::encode_initiation(
            &sys_name,
            &sys_descr,
            rustbgpd_bmp::BmpVersion::V3,
        );
        // Walk Information TLVs after the 6-byte BMP common header and verify
        // both mandatory RFC 7854 §4.3 TLVs (type 1 sysDescr, type 2 sysName)
        // are present with their defaulted values.
        let mut cursor = &msg[6..];
        let mut tlvs = Vec::new();
        while cursor.len() >= 4 {
            let tlv_type = u16::from_be_bytes([cursor[0], cursor[1]]);
            let tlv_len = u16::from_be_bytes([cursor[2], cursor[3]]) as usize;
            let value = std::str::from_utf8(&cursor[4..4 + tlv_len])
                .expect("TLV string is UTF-8")
                .to_string();
            tlvs.push((tlv_type, value));
            cursor = &cursor[4 + tlv_len..];
        }
        assert!(cursor.is_empty(), "trailing bytes in Initiation message");
        assert_eq!(
            tlvs,
            vec![
                (1, format!("rustbgpd {}", env!("CARGO_PKG_VERSION"))),
                (2, config::DEFAULT_BMP_SYS_NAME.to_string()),
            ]
        );
    }

    fn fib_restart_test_config(peer_group: &str, prefix: &str, table: &str) -> Config {
        toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [peer_groups.edge]\n{peer_group}\n\
             [peer_groups.other]\n\
             [[dynamic_neighbors]]\nprefix = \"{prefix}\"\npeer_group = \"edge\"\n\
             [[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n{table}\n"
        ))
        .unwrap()
    }

    #[test]
    fn fib_restart_matches_dynamic_sources_and_effective_families() {
        let eligible = |group: &str, prefix: &str, table: &str| {
            dynamic_fib_restart(&fib_restart_test_config(group, prefix, table))
        };
        let v4 = "192.0.2.0/24";
        let v6 = "2001:db8::/48";
        let other = "allowed_peer_groups = [\"other\"]";
        assert_eq!(eligible("", v4, ""), ([true, false], 120));
        assert_eq!(
            eligible("gr_restart_time = 300", v4, other),
            ([false; 2], 0)
        );
        assert_eq!(
            eligible(
                "gr_restart_time = 300",
                v4,
                "allowed_peer_groups = [\"edge\"]"
            ),
            ([true, false], 300)
        );
        assert_eq!(
            eligible(
                "",
                v4,
                &format!("{other}\nallowed_neighbors = [\"192.0.2.7\"]")
            ),
            ([true, false], 120)
        );
        assert_eq!(
            eligible(
                "",
                v4,
                "allowed_neighbors = [\"198.51.100.7\",\"2001:db8::7\"]"
            ),
            ([false; 2], 0)
        );
        assert_eq!(
            eligible("", v4, "families = [\"ipv6_unicast\"]"),
            ([false; 2], 0)
        );
        assert_eq!(eligible("", v6, ""), ([true; 2], 120));
        assert_eq!(
            eligible("disable_ipv4_unicast = true", v6, ""),
            ([false, true], 120)
        );
        assert_eq!(
            eligible("families = [\"ipv6_unicast\"]", v4, ""),
            ([false, true], 120)
        );
        assert_eq!(
            eligible("graceful_restart = false", v4, ""),
            ([true, false], 0)
        );
        // A range feeds the global table, never the one of a VRF.
        let mut vrf_only = fib_restart_test_config("", v4, "");
        vrf_only.fib_tables[0].vrf = Some("blue".into());
        assert_eq!(dynamic_fib_restart(&vrf_only), ([false; 2], 0));
    }
}
