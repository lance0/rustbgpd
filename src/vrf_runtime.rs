//! The pieces a plain `[[vrfs]]` entry runs beside the global table: its own
//! RIB, its listener on the VRF device and its kernel route writer.
//!
//! Each entry without `SRv6` settings gets them when the daemon starts, or
//! when a new configuration adds it. One that a configuration removes loses its
//! listener; its RIB and route writer stay, empty, in case it comes back.
//! With no such entry none of this runs. A VRF whose device is missing is not
//! ready; the rest of the daemon runs on.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rustbgpd_api::proto::VrfState;
use rustbgpd_api::rib_service::{FibRouteSnapshotReader, VrfRibLanes, VrfRibs};
use rustbgpd_rib::{RibManager, RibReadinessQuery, RibSummaryQuery, RibUpdate};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::{AcceptedConnection, VrfListeners};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::{FibTableConfig, VrfConfig};
use crate::forwarding_state::ForwardingState;
use crate::peer_manager::InternalCommand;

/// How often a VRF device is checked without a link event: a lost event
/// delays a VRF, it does not keep it down.
const DEVICE_CHECK_INTERVAL: Duration = Duration::from_secs(10);

const ROUTE_RECEIPT: (&str, &str) = ("fib-owned-vrf-", ".json");

/// File in the state directory that records the kernel routes of `vrf`.
pub(crate) fn route_receipt(vrf: &str) -> String {
    let (start, end) = ROUTE_RECEIPT;
    format!("{start}{vrf}{end}")
}

/// Withdraw the kernel routes that a prepared stop kept for a VRF that is not
/// in `config` any more. Call this before a route writer starts: the kernel
/// table can belong to another VRF or to the global table now. `losses` reads
/// the lost routes recorded for a VRF, and deletes a record that ran out.
#[cfg(target_os = "linux")]
pub(crate) async fn withdraw_removed(
    config: &crate::config::Config,
    state_directory: Option<&Arc<crate::PinnedRuntimeStateDirectory>>,
    rib: (&mpsc::Sender<RibUpdate>, &mpsc::Sender<RibUpdate>),
    losses: impl Fn(&str) -> crate::forwarding_state::RestartLoss,
) {
    let directory = config.runtime_state_dir();
    let Ok(files) = std::fs::read_dir(&directory) else {
        return;
    };
    let (start, end) = ROUTE_RECEIPT;
    for file in files.flatten() {
        let file = file.file_name();
        let vrf = (file.to_str())
            .and_then(|name| name.strip_prefix(start))
            .and_then(|name| name.strip_suffix(end));
        let Some(vrf) = vrf.filter(|vrf| config.plain_vrf(vrf).is_none()) else {
            continue;
        };
        let startup = crate::fib_runtime::prepare(
            crate::fib_runtime::FibRuntimeConfig {
                tables: Vec::new(),
                policies: crate::fib_runtime::Policies::default(),
                accepted: None,
                owned_state_path: Some(directory.join(&file)),
                owned_state_directory: state_directory.cloned(),
                multipath_relax: false,
                link_bandwidth_weighted: false,
            },
            Some(Arc::new(
                ForwardingState::for_vrf(&[]).with_restart_loss(losses(vrf)),
            )),
            None,
        );
        let writer = crate::fib_runtime::spawn(
            startup,
            rib.0.clone(),
            rib.1.clone(),
            BgpMetrics::new(),
            watch::channel(Arc::default()).0,
            tokio::sync::broadcast::channel(1).0,
            CancellationToken::new(),
        );
        if let Some(writer) = writer {
            info!(
                vrf,
                "removing the kernel routes of a VRF that is not configured any more"
            );
            writer
                .shutdown_with_budget(tokio::time::Instant::now())
                .await;
        }
    }
}

/// What the peer manager needs of one VRF.
#[derive(Clone)]
pub(crate) struct VrfTable {
    pub(crate) rib_tx: mpsc::Sender<RibUpdate>,
    pub(crate) forwarding_state: Arc<ForwardingState>,
}

/// Opens a VRF while the daemon runs: the configuration and its `[[vrfs]]`
/// entry. It never waits. The error says why the VRF cannot be opened.
pub(crate) type VrfOpener =
    Box<dyn Fn(&crate::config::Config, &VrfConfig) -> Result<VrfTable, String> + Send + Sync>;

/// The senders of one VRF's RIB.
pub(crate) struct VrfRibSenders {
    pub(crate) updates: mpsc::Sender<RibUpdate>,
    pub(crate) queries: mpsc::Sender<RibUpdate>,
    pub(crate) summaries: mpsc::Sender<RibSummaryQuery>,
    pub(crate) readiness: mpsc::Sender<RibReadinessQuery>,
    fib_reader: Arc<OnceLock<FibRouteSnapshotReader>>,
}

impl VrfRibSenders {
    /// The lanes API reads use.
    fn lanes(&self) -> VrfRibLanes {
        VrfRibLanes {
            queries: self.queries.clone(),
            summaries: self.summaries.clone(),
            readiness: self.readiness.clone(),
            fib: self.fib_reader.clone(),
        }
    }
}

/// The receiving ends of [`VrfRibSenders`], for the RIB.
pub(crate) struct VrfRibReceivers {
    pub(crate) updates: mpsc::Receiver<RibUpdate>,
    pub(crate) queries: mpsc::Receiver<RibUpdate>,
    pub(crate) summaries: mpsc::Receiver<RibSummaryQuery>,
    pub(crate) readiness: mpsc::Receiver<RibReadinessQuery>,
}

pub(crate) fn rib_channels(capacity: usize) -> (VrfRibSenders, VrfRibReceivers) {
    let (updates, updates_rx) = mpsc::channel(capacity);
    let (queries, queries_rx) = mpsc::channel(256);
    let (summaries, summaries_rx) = mpsc::channel(256);
    let (readiness, readiness_rx) = mpsc::channel(64);
    (
        VrfRibSenders {
            fib_reader: Arc::default(),
            updates,
            queries,
            summaries,
            readiness,
        },
        VrfRibReceivers {
            updates: updates_rx,
            queries: queries_rx,
            summaries: summaries_rx,
            readiness: readiness_rx,
        },
    )
}

struct Vrf {
    config: VrfConfig,
    /// The kernel tables of its route writer.
    tables: Vec<FibTableConfig>,
    /// The task that listens, while the VRF is configured.
    follower: Option<tokio::task::AbortHandle>,
    rib: VrfRibSenders,
    forwarding_state: Arc<ForwardingState>,
    #[cfg(target_os = "linux")]
    fib: Option<crate::fib_runtime::FibRuntimeHandle>,
}

/// Every running VRF. Cloned into the peer manager, which opens the VRFs a new
/// configuration adds, while the daemon's main loop keeps the rest.
#[derive(Clone)]
pub(crate) struct VrfRuntimes(Arc<Mutex<Vrfs>>);

struct Vrfs {
    running: BTreeMap<Arc<str>, Vrf>,
    /// The daemon's registry, which shows the neighbors of `own_metrics`.
    metrics: BgpMetrics,
    /// The RIBs' own registry, from the first VRF on. They set the daemon-wide
    /// series of a RIB as if they were alone, so a scrape shows only their
    /// per-neighbor series.
    own_metrics: Option<BgpMetrics>,
    served: VrfRibs,
    ended: mpsc::UnboundedSender<String>,
    /// Listener, device and validation tasks.
    helpers: JoinSet<()>,
    status: watch::Sender<BTreeMap<Arc<str>, Status>>,
    validation: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
    #[cfg(target_os = "linux")]
    listening: Option<Listening>,
    /// Shutdown has begun: nothing is opened any more.
    closed: bool,
}

/// What `rbgp vrf` shows of one VRF.
#[derive(Clone)]
struct Status {
    fib: Arc<OnceLock<FibRouteSnapshotReader>>,
    table_id: u32,
    device: String,
    state: Result<(), String>,
}

impl VrfRuntimes {
    /// No VRF yet. Each one opened later follows `validation`, the validation
    /// tables. The receiver hears of a RIB that ends by itself.
    pub(crate) fn new(
        metrics: BgpMetrics,
        validation: Option<watch::Receiver<rustbgpd_rpki::ValidationSnapshot>>,
    ) -> (Self, mpsc::UnboundedReceiver<String>) {
        let (ended, ended_rx) = mpsc::unbounded_channel();
        let vrfs = Vrfs {
            running: BTreeMap::new(),
            metrics,
            own_metrics: None,
            served: VrfRibs::default(),
            ended,
            helpers: JoinSet::new(),
            status: watch::channel(BTreeMap::new()).0,
            validation,
            #[cfg(target_os = "linux")]
            listening: None,
            closed: false,
        };
        (Self(Arc::new(Mutex::new(vrfs))), ended_rx)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vrfs> {
        (self.0.lock()).unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The registry for a VRF's RIB and route writer.
    pub(crate) fn metrics(&self) -> BgpMetrics {
        let mut vrfs = self.lock();
        let Vrfs {
            metrics,
            own_metrics,
            ..
        } = &mut *vrfs;
        (own_metrics.get_or_insert_with(|| {
            let own = BgpMetrics::new();
            metrics.show_vrf_neighbors_of(&own);
            own
        }))
        .clone()
    }

    /// The RIBs for the API: a VRF opened later joins them.
    pub(crate) fn served(&self) -> VrfRibs {
        self.lock().served.clone()
    }

    /// Start the RIB of `config`. `None` once shutdown has begun.
    pub(crate) fn open(
        &self,
        config: VrfConfig,
        tables: Vec<FibTableConfig>,
        rib: VrfRibSenders,
        manager: RibManager,
        forwarding_state: Arc<ForwardingState>,
    ) -> Option<VrfTable> {
        let mut vrfs = self.lock();
        if vrfs.closed {
            return None;
        }
        let name: Arc<str> = config.name.as_str().into();
        let run = tokio::spawn(Box::pin(manager.run()));
        let (ended, vrf) = (vrfs.ended.clone(), name.clone());
        tokio::spawn(async move {
            let _ = ended.send(match run.await {
                Ok(()) => format!("the RIB of VRF {vrf} ended"),
                Err(error) => format!("the RIB of VRF {vrf} failed: {error}"),
            });
        });
        vrfs.show(&name, &config, rib.lanes());
        if let Some(tables) = vrfs.validation.clone() {
            (vrfs.helpers).spawn(follow_validation(rib.updates.clone(), tables));
        }
        vrfs.running.insert(
            name.clone(),
            Vrf {
                config,
                tables,
                follower: None,
                rib,
                forwarding_state,
                #[cfg(target_os = "linux")]
                fib: None,
            },
        );
        vrfs.running.get(&name).map(Vrf::table)
    }

    /// The configuration no longer has `vrf`, and its neighbors are gone: stop
    /// listening and hide it.
    pub(crate) fn park(&self, vrf: &str) {
        let mut vrfs = self.lock();
        let Some(entry) = vrfs.running.get_mut(vrf) else {
            return;
        };
        if let Some(follower) = entry.follower.take() {
            follower.abort();
        }
        vrfs.served.remove(vrf);
        vrfs.status.send_modify(|status| {
            status.remove(vrf);
        });
        info!(vrf, "VRF removed");
    }

    /// Bring a parked VRF back. `None` if `config` names none. It has to be
    /// the same as before: its route writer knows the old tables. For the same
    /// reason no other VRF gets the device or table of a parked one.
    pub(crate) fn resume(
        &self,
        config: &VrfConfig,
        tables: &[FibTableConfig],
    ) -> Option<Result<VrfTable, String>> {
        let mut vrfs = self.lock();
        let parked = |vrf: &str| !vrfs.status.borrow().contains_key(vrf);
        if let Some(name) = vrfs.running.iter().find_map(|(name, vrf)| {
            let (old, same_name) = (&vrf.config, **name == *config.name);
            let shared = old.device == config.device || old.table_id == config.table_id;
            (!same_name && shared && parked(name)).then_some(name)
        }) {
            return Some(Err(format!(
                "the removed VRF {name:?} had this device or table; restart to reuse it"
            )));
        }
        let (name, entry) = vrfs.running.get_key_value(config.name.as_str())?;
        if entry.config != *config || entry.tables != tables {
            return Some(Err(
                "it ran before with another device, table or [[fib_tables]] entry; restart to change it".to_string(),
            ));
        }
        let (name, table, lanes) = (name.clone(), entry.table(), entry.rib.lanes());
        vrfs.show(&name, config, lanes);
        #[cfg(target_os = "linux")]
        vrfs.listen_in(&name);
        Some(Ok(table))
    }

    /// Start the kernel route writer of the open VRF `vrf`.
    #[cfg(target_os = "linux")]
    pub(crate) fn write_kernel_routes(&self, vrf: &str, startup: crate::fib_runtime::Startup) {
        let metrics = self.metrics();
        let mut vrfs = self.lock();
        let Some(entry) = vrfs.running.get_mut(vrf) else {
            return;
        };
        let (publish, rows) = watch::channel(Arc::default());
        entry.fib = crate::fib_runtime::spawn_in_vrf(
            &entry.config.device,
            startup,
            entry.rib.updates.clone(),
            entry.rib.queries.clone(),
            metrics,
            publish,
            // Route events name no VRF: a watcher of the global table must not
            // take these for its own.
            tokio::sync::broadcast::channel(1).0,
            CancellationToken::new(),
        );
        if entry.fib.is_some() && !entry.tables.is_empty() {
            // Subscribe before starting the writer, so even an immediate
            // first reconciliation reaches the off-actor projector.
            let (tx, rx) = watch::channel(rustbgpd_api::rib_service::FibRouteSnapshot::default());
            entry
                .rib
                .fib_reader
                .set(FibRouteSnapshotReader::new(rx))
                .expect("one writer per VRF");
            vrfs.helpers.spawn(crate::refresh_fib_route_snapshots(
                rows,
                tx,
                crate::project_fib_route_snapshot,
            ));
        }
    }

    /// The VRFs of the configuration. A parked one has recorded its lost
    /// routes already.
    pub(crate) fn tables(&self) -> Vec<(Arc<str>, VrfTable)> {
        let vrfs = self.lock();
        let shown = vrfs.status.borrow();
        (vrfs.running.iter())
            .filter(|(name, _)| shown.contains_key(*name))
            .map(|(name, vrf)| (name.clone(), vrf.table()))
            .collect()
    }

    /// Listen in every VRF and follow its device, also in those opened later.
    /// Called once the configured neighbors exist.
    #[cfg(target_os = "linux")]
    pub(crate) fn listen(&self, listening: Listening) {
        let mut vrfs = self.lock();
        vrfs.listening = Some(listening);
        let names: Vec<_> = vrfs.running.keys().cloned().collect();
        for name in names {
            vrfs.listen_in(&name);
        }
    }

    /// Listen in `vrf`, if [`Self::listen`] was called already.
    #[cfg(target_os = "linux")]
    pub(crate) fn listen_in(&self, vrf: &str) {
        self.lock().listen_in(vrf);
    }

    /// The status rows of `rbgp vrf`.
    pub(crate) fn state_reader(&self) -> impl Fn() -> Vec<VrfState> + Send + Sync + 'static {
        let status = self.lock().status.subscribe();
        move || {
            (status.borrow().iter())
                .map(|(name, status)| VrfState {
                    name: name.to_string(),
                    table_id: status.table_id,
                    fib_installed_routes: status.fib.get().map(|reader| {
                        reader.with_snapshot(
                            rustbgpd_api::rib_service::FibRouteSnapshot::installed_routes,
                        )
                    }),
                    device: status.device.clone(),
                    ready: status.state.is_ok(),
                    reason: status.state.clone().err().unwrap_or_default(),
                    ..VrfState::default()
                })
                .collect()
        }
    }

    fn rib_updates(&self) -> Vec<mpsc::Sender<RibUpdate>> {
        (self.lock().running.values())
            .map(|vrf| vrf.rib.updates.clone())
            .collect()
    }

    /// Shutdown has begun: no new VRFs or connections, and each RIB admits its
    /// last withdrawals without the neighbors' credit.
    pub(crate) async fn begin_close(&self) {
        {
            let mut vrfs = self.lock();
            vrfs.closed = true;
            vrfs.helpers.abort_all();
        }
        let replies = self.rib_updates().into_iter().map(|rib| async move {
            let (reply, done) = oneshot::channel();
            rib.send(RibUpdate::BeginClose { reply }).await.is_ok() && done.await.is_ok()
        });
        futures::future::join_all(replies).await;
    }

    /// From here on the RIBs send nothing more.
    pub(crate) async fn close_outbound(&self) {
        let ribs = self.rib_updates();
        let sends = ribs.iter().map(|rib| rib.send(RibUpdate::CloseOutbound));
        futures::future::join_all(sends).await;
    }

    /// Leave the kernel routes in place for a planned restart.
    #[cfg(target_os = "linux")]
    pub(crate) fn keep_routes(&self) {
        for fib in (self.lock().running.values()).filter_map(|vrf| vrf.fib.as_ref()) {
            fib.keep_routes();
        }
    }

    /// Remove the kernel routes, every VRF at the same time.
    #[cfg(target_os = "linux")]
    pub(crate) async fn shut_down_writers(&self, stopping: tokio::time::Instant) {
        let writers: Vec<_> = (self.lock().running.values_mut())
            .filter_map(|vrf| vrf.fib.take())
            .collect();
        let writers = (writers.into_iter()).map(|fib| fib.shutdown_with_budget(stopping));
        futures::future::join_all(writers).await;
    }
}

impl Vrf {
    fn table(&self) -> VrfTable {
        VrfTable {
            rib_tx: self.rib.updates.clone(),
            forwarding_state: self.forwarding_state.clone(),
        }
    }
}

impl Vrfs {
    /// Show `vrf` in the status and serve its routes.
    fn show(&self, vrf: &Arc<str>, config: &VrfConfig, lanes: VrfRibLanes) {
        self.status.send_modify(|status| {
            let row = Status {
                fib: lanes.fib.clone(),
                table_id: config.table_id,
                device: config.device.clone(),
                state: Err("starting".to_string()),
            };
            status.insert(vrf.clone(), row);
        });
        self.served.insert(vrf.clone(), lanes);
    }

    #[cfg(target_os = "linux")]
    fn listen_in(&mut self, name: &str) {
        let (Some((key, vrf)), Some(listening)) =
            (self.running.get_key_value(name), &self.listening)
        else {
            return;
        };
        // Gone only while the daemon stops.
        let Some(sessions) = listening.sessions.upgrade() else {
            return;
        };
        let follower = DeviceFollower {
            vrf: key.clone(),
            device: vrf.config.device.clone(),
            table_id: vrf.config.table_id,
            listeners: listening.listeners.clone(),
            addresses: listening.addresses,
            accepted: listening.accepted.clone(),
            sessions,
            status: self.status.clone(),
        };
        let task = follow_device(follower, listening.links.clone());
        let task = self.helpers.spawn(task);
        if let Some(vrf) = self.running.get_mut(name) {
            vrf.follower = Some(task);
        }
    }
}

/// Follow the validation tables: each change judges a VRF's routes again. The
/// update carries the tables without the difference to the last one, because a
/// VRF whose RIB is busy skips the tables in between.
async fn follow_validation(
    rib: mpsc::Sender<RibUpdate>,
    mut tables: watch::Receiver<rustbgpd_rpki::ValidationSnapshot>,
) {
    let admission = Arc::new(tokio::sync::Semaphore::new(1));
    // A VRF opened later starts with the tables of that moment.
    tables.mark_changed();
    while tables.changed().await.is_ok() {
        let permit = Arc::clone(&admission).acquire_owned().await;
        let permit = permit.expect("the semaphore is never closed");
        let snapshot = tables.borrow_and_update().clone();
        if snapshot.vrp_table.is_none() && snapshot.aspa_table.is_none() {
            continue;
        }
        let update = rustbgpd_rpki::ValidationTableUpdate::new(
            (snapshot.vrp_table).map(|table| rustbgpd_rpki::RpkiTableUpdate::new(table, None)),
            (snapshot.aspa_table).map(|table| rustbgpd_rpki::AspaTableUpdate::new(table, None)),
        );
        let update = RibUpdate::ValidationTables {
            update,
            admission: Some(permit),
        };
        if rib.send(update).await.is_err() {
            return;
        }
    }
}

/// What the listeners of all VRFs share. `sessions` is weak: it must not keep
/// the peer manager's channel open while the daemon stops.
#[cfg(target_os = "linux")]
pub(crate) struct Listening {
    pub(crate) listeners: VrfListeners,
    pub(crate) addresses: (SocketAddr, SocketAddr),
    pub(crate) accepted: mpsc::Sender<AcceptedConnection>,
    pub(crate) sessions: mpsc::WeakSender<InternalCommand>,
    pub(crate) links: Option<watch::Receiver<Arc<rustbgpd_transport::LinkSnapshot>>>,
}

#[cfg(target_os = "linux")]
struct DeviceFollower {
    vrf: Arc<str>,
    device: String,
    table_id: u32,
    listeners: VrfListeners,
    addresses: (SocketAddr, SocketAddr),
    accepted: mpsc::Sender<AcceptedConnection>,
    sessions: mpsc::Sender<InternalCommand>,
    status: watch::Sender<BTreeMap<Arc<str>, Status>>,
}

#[cfg(target_os = "linux")]
impl DeviceFollower {
    fn publish(&self, state: Result<(), String>) {
        self.status.send_if_modified(|status| {
            let Some(row) = status.get_mut(&self.vrf) else {
                return false;
            };
            if row.state == state {
                return false;
            }
            match &state {
                Ok(()) => info!(vrf = %self.vrf, device = self.device, "VRF ready"),
                Err(reason) => warn!(vrf = %self.vrf, %reason, "VRF not ready"),
            }
            row.state = state;
            true
        });
    }
}

/// Keep one listener on the VRF device as it comes, goes and is created
/// again. A socket stays tied to the device it was bound to, so a new device
/// under the same name gets a new listener and the VRF's sessions start over.
#[cfg(target_os = "linux")]
async fn follow_device(
    listening: DeviceFollower,
    mut links: Option<watch::Receiver<Arc<rustbgpd_transport::LinkSnapshot>>>,
) {
    let mut listener: Option<(u32, tokio_util::task::AbortOnDropHandle<()>)> = None;
    let mut seen = None;
    let mut kernel = None;
    loop {
        let device = check_device(&mut kernel, &listening.device, listening.table_id).await;
        if let Ok(ifindex) = device {
            if seen.is_some_and(|known| known != ifindex) {
                info!(
                    vrf = %listening.vrf,
                    device = listening.device,
                    "the VRF device was created again; its sessions start over"
                );
                let command = InternalCommand::ResetVrf {
                    vrf: listening.vrf.clone(),
                };
                if listening.sessions.send(command).await.is_err() {
                    return;
                }
            }
            seen = Some(ifindex);
        }
        let state = match device {
            // Not proof that the listener is gone: a failed query says
            // nothing about the device.
            Err(reason) => Err(reason),
            Ok(ifindex)
                if (listener.as_ref())
                    .is_some_and(|(bound, task)| *bound == ifindex && !task.is_finished()) =>
            {
                Ok(())
            }
            Ok(ifindex) => {
                listener = None;
                let (v4, v6) = listening.addresses;
                let bound = (listening.listeners)
                    .bind(&listening.vrf, v4, v6, listening.accepted.clone())
                    .await;
                match bound {
                    Ok(bound) => {
                        let task = tokio::spawn(bound.run());
                        let task = tokio_util::task::AbortOnDropHandle::new(task);
                        listener = Some((ifindex, task));
                        Ok(())
                    }
                    Err(error) => Err(listen_error(&error)),
                }
            }
        };
        listening.publish(state);
        let changed = async {
            let alive = match &mut links {
                Some(links) => links.changed().await.is_ok(),
                None => false,
            };
            if !alive {
                // The link monitor ended or never ran.
                std::future::pending::<()>().await;
            }
        };
        let _ = tokio::time::timeout(DEVICE_CHECK_INTERVAL, changed).await;
    }
}

/// Name the kernel setting that gives every VRF's connections to the global
/// listener and leaves no room for another.
#[cfg(target_os = "linux")]
fn listen_error(error: &std::io::Error) -> String {
    let shared = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_l3mdev_accept")
        .is_ok_and(|value| value.trim() == "1");
    if error.kind() == std::io::ErrorKind::AddrInUse && shared {
        return "the kernel setting net.ipv4.tcp_l3mdev_accept is 1, so the global listener \
                takes the connections of every VRF; set it to 0"
            .to_string();
    }
    error.to_string()
}

/// Why `candidate` must not open a VRF that `current` does not have: its device
/// uses another table. The VRF could not work, and would keep the wrong table
/// until a restart. A missing device or a failed query is no reason.
#[cfg(target_os = "linux")]
pub(crate) async fn wrong_device_table(
    current: &crate::config::Config,
    candidate: &crate::config::Config,
) -> Option<String> {
    let mut kernel = None;
    for vrf in candidate.plain_vrfs() {
        if current.plain_vrf(&vrf.name).is_some() {
            continue;
        }
        if kernel.is_none() {
            kernel = rustbgpd_evpn_linux::linux::srv6::Routes::connect().ok();
        }
        let found = kernel.as_mut()?.vrf_device_table(&vrf.device).await;
        if let Ok(Some(table)) = found
            && table != vrf.table_id
        {
            return Some(format!(
                "VRF {:?}: device {} uses table {table}, not {}",
                vrf.name, vrf.device, vrf.table_id
            ));
        }
    }
    None
}

#[cfg(target_os = "linux")]
async fn check_device(
    kernel: &mut Option<rustbgpd_evpn_linux::linux::srv6::Routes>,
    device: &str,
    table_id: u32,
) -> Result<u32, String> {
    let routes = match kernel {
        Some(routes) => routes,
        None => kernel.insert(
            rustbgpd_evpn_linux::linux::srv6::Routes::connect()
                .map_err(|error| error.to_string())?,
        ),
    };
    let found = routes.check_vrf_device(device, table_id).await;
    found.map_err(|error| {
        *kernel = None;
        error.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_status_row_names_the_device_and_the_table() {
        let metrics = BgpMetrics::new();
        let (vrfs, _ended) = VrfRuntimes::new(metrics.clone(), None);
        let (senders, receivers) = rib_channels(1);
        let rib = RibManager::new(receivers.updates, receivers.queries, None, None, metrics);
        let config: VrfConfig =
            toml::from_str("name = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = 1001").unwrap();
        let forwarding = Arc::new(ForwardingState::for_vrf(&[]));
        let fib = senders.fib_reader.clone();
        vrfs.open(config.clone(), Vec::new(), senders, rib, forwarding);
        let read = vrfs.state_reader();
        let rows = read();
        assert_eq!(rows[0].fib_installed_routes, None);
        fib.set(FibRouteSnapshotReader::default()).unwrap();
        assert_eq!(read()[0].fib_installed_routes, Some(0));
        vrfs.park("blue");
        assert_eq!(read(), Vec::<VrfState>::new());
        vrfs.resume(&config, &[]).unwrap().unwrap();
        assert_eq!(read()[0].fib_installed_routes, Some(0));
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].device.as_str(), rows[0].table_id),
            ("vrf-blue", 1001)
        );
        assert!(!rows[0].ready, "nothing listens in the VRF yet");
    }

    /// The validation tables changed before this VRF opened, and may not
    /// change again for hours.
    #[tokio::test]
    async fn a_vrf_opened_later_gets_the_current_validation_tables() {
        let (_tables, mut current) = watch::channel(rustbgpd_rpki::ValidationSnapshot::new(
            Some(Arc::new(rustbgpd_rpki::VrpTable::new(Vec::new()))),
            None,
        ));
        current.borrow_and_update();
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let follower = tokio::spawn(follow_validation(rib_tx, current));
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), rib_rx.recv()).await;
        follower.abort();
        assert!(matches!(
            first,
            Ok(Some(RibUpdate::ValidationTables { .. }))
        ));
    }
}
