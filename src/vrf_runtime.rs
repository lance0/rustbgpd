//! The pieces a plain `[[vrfs]]` entry runs beside the global table: its own
//! RIB, its listener on the VRF device and its kernel route writer.
//!
//! Each entry without `SRv6` settings gets them when the daemon starts and
//! keeps them until it stops. With no such entry nothing here exists. A VRF
//! whose device is missing is not ready; the rest of the daemon runs on.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_api::proto::VrfState;
use rustbgpd_rib::{RibManager, RibReadinessQuery, RibSummaryQuery, RibUpdate};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::{AcceptedConnection, VrfListeners};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::VrfConfig;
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
/// table can belong to another VRF or to the global table now.
#[cfg(target_os = "linux")]
pub(crate) async fn withdraw_removed(
    config: &crate::config::Config,
    state_directory: Option<&Arc<crate::PinnedRuntimeStateDirectory>>,
    rib: (&mpsc::Sender<RibUpdate>, &mpsc::Sender<RibUpdate>),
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
            None,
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

/// The senders of one VRF's RIB.
pub(crate) struct VrfRibSenders {
    pub(crate) updates: mpsc::Sender<RibUpdate>,
    pub(crate) queries: mpsc::Sender<RibUpdate>,
    pub(crate) summaries: mpsc::Sender<RibSummaryQuery>,
    pub(crate) readiness: mpsc::Sender<RibReadinessQuery>,
}

impl VrfRibSenders {
    /// The lanes API reads use.
    pub(crate) fn lanes(&self) -> rustbgpd_api::rib_service::VrfRibLanes {
        rustbgpd_api::rib_service::VrfRibLanes {
            queries: self.queries.clone(),
            summaries: self.summaries.clone(),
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
    rib: VrfRibSenders,
    forwarding_state: Arc<ForwardingState>,
    /// What the kernel route writer holds.
    routes: Option<watch::Receiver<Arc<rustbgpd_api::fib_status::FibStatusRows>>>,
    #[cfg(target_os = "linux")]
    fib: Option<crate::fib_runtime::FibRuntimeHandle>,
}

/// Every running VRF, by name.
pub(crate) struct VrfRuntimes {
    vrfs: BTreeMap<Arc<str>, Vrf>,
    /// The RIBs' own registry. They set the daemon-wide series of a RIB as if
    /// they were alone, so a scrape shows only their per-neighbor series.
    metrics: BgpMetrics,
    ribs: JoinSet<Arc<str>>,
    /// Listener, device and validation tasks.
    helpers: JoinSet<()>,
    status: watch::Sender<BTreeMap<Arc<str>, Result<(), String>>>,
}

impl VrfRuntimes {
    pub(crate) fn new(metrics: &BgpMetrics) -> Self {
        let own = BgpMetrics::new();
        metrics.show_vrf_neighbors_of(&own);
        Self {
            vrfs: BTreeMap::new(),
            metrics: own,
            ribs: JoinSet::new(),
            helpers: JoinSet::new(),
            status: watch::channel(BTreeMap::new()).0,
        }
    }

    pub(crate) fn metrics(&self) -> &BgpMetrics {
        &self.metrics
    }

    /// Start the RIB of `config`.
    pub(crate) fn open(
        &mut self,
        config: VrfConfig,
        rib: VrfRibSenders,
        manager: RibManager,
        forwarding_state: Arc<ForwardingState>,
    ) {
        let name: Arc<str> = config.name.as_str().into();
        self.ribs.spawn({
            let name = name.clone();
            async move {
                Box::pin(manager.run()).await;
                name
            }
        });
        self.status.send_modify(|status| {
            status.insert(name.clone(), Err("starting".to_string()));
        });
        self.vrfs.insert(
            name,
            Vrf {
                config,
                rib,
                forwarding_state,
                routes: None,
                #[cfg(target_os = "linux")]
                fib: None,
            },
        );
    }

    /// Start the kernel route writer of `vrf`.
    #[cfg(target_os = "linux")]
    pub(crate) fn write_kernel_routes(&mut self, vrf: &str, startup: crate::fib_runtime::Startup) {
        let entry = self.vrfs.get_mut(vrf).expect("an open VRF");
        let (status, routes) = watch::channel(Arc::default());
        entry.routes = Some(routes);
        entry.fib = crate::fib_runtime::spawn_in_vrf(
            &entry.config.device,
            startup,
            entry.rib.updates.clone(),
            entry.rib.queries.clone(),
            self.metrics.clone(),
            status,
            // Route events name no VRF: a watcher of the global table must not
            // take these for its own.
            tokio::sync::broadcast::channel(1).0,
            CancellationToken::new(),
        );
    }

    pub(crate) fn tables(&self) -> impl Iterator<Item = (Arc<str>, VrfTable)> + '_ {
        self.vrfs.iter().map(|(name, vrf)| {
            (
                name.clone(),
                VrfTable {
                    rib_tx: vrf.rib.updates.clone(),
                    forwarding_state: vrf.forwarding_state.clone(),
                },
            )
        })
    }

    pub(crate) fn rib_senders(&self) -> impl Iterator<Item = (&Arc<str>, &VrfRibSenders)> {
        self.vrfs.iter().map(|(name, vrf)| (name, &vrf.rib))
    }

    /// Follow the validation tables: each change judges a VRF's routes again.
    /// The update carries the tables without the difference to the last one,
    /// because a VRF whose RIB is busy skips the tables in between.
    pub(crate) fn follow_validation(
        &mut self,
        tables: &watch::Receiver<rustbgpd_rpki::ValidationSnapshot>,
    ) {
        for vrf in self.vrfs.values() {
            let (rib, mut tables) = (vrf.rib.updates.clone(), tables.clone());
            self.helpers.spawn(async move {
                let admission = Arc::new(tokio::sync::Semaphore::new(1));
                while tables.changed().await.is_ok() {
                    let permit = Arc::clone(&admission).acquire_owned().await;
                    let permit = permit.expect("the semaphore is never closed");
                    let snapshot = tables.borrow_and_update().clone();
                    let update = rustbgpd_rpki::ValidationTableUpdate::new(
                        (snapshot.vrp_table)
                            .map(|table| rustbgpd_rpki::RpkiTableUpdate::new(table, None)),
                        (snapshot.aspa_table)
                            .map(|table| rustbgpd_rpki::AspaTableUpdate::new(table, None)),
                    );
                    let update = RibUpdate::ValidationTables {
                        update,
                        admission: Some(permit),
                    };
                    if rib.send(update).await.is_err() {
                        return;
                    }
                }
            });
        }
    }

    /// Listen in every VRF and follow its device. Called once the configured
    /// neighbors exist.
    #[cfg(target_os = "linux")]
    pub(crate) fn listen(
        &mut self,
        listeners: &VrfListeners,
        addresses: (SocketAddr, SocketAddr),
        accepted: &mpsc::Sender<AcceptedConnection>,
        sessions: &mpsc::Sender<InternalCommand>,
        links: Option<&watch::Receiver<Arc<rustbgpd_transport::LinkSnapshot>>>,
    ) {
        for (name, vrf) in &self.vrfs {
            self.helpers.spawn(follow_device(
                Listening {
                    vrf: name.clone(),
                    device: vrf.config.device.clone(),
                    table_id: vrf.config.table_id,
                    listeners: listeners.clone(),
                    addresses,
                    accepted: accepted.clone(),
                    sessions: sessions.clone(),
                    status: self.status.clone(),
                },
                links.cloned(),
            ));
        }
    }

    /// Resolves when the RIB of a VRF ended by itself, with its name. Never
    /// without VRFs.
    pub(crate) async fn rib_ended(&mut self) -> String {
        match self.ribs.join_next().await {
            Some(Ok(vrf)) => format!("the RIB of VRF {vrf} ended"),
            Some(Err(error)) => format!("the RIB of a VRF failed: {error}"),
            None => std::future::pending().await,
        }
    }

    /// The status rows of `rbgp vrf`.
    pub(crate) fn state_reader(&self) -> impl Fn() -> Vec<VrfState> + Send + Sync + 'static {
        let configs: BTreeMap<_, _> = (self.vrfs.iter())
            .map(|(name, vrf)| (name.clone(), vrf.config.clone()))
            .collect();
        let status = self.status.subscribe();
        move || {
            let status = status.borrow();
            (configs.iter())
                .map(|(name, config)| {
                    let state = status.get(name).cloned().unwrap_or(Ok(()));
                    VrfState {
                        name: name.to_string(),
                        table_id: config.table_id,
                        device: config.device.clone(),
                        ready: state.is_ok(),
                        reason: state.err().unwrap_or_default(),
                        ..VrfState::default()
                    }
                })
                .collect()
        }
    }

    /// Shutdown has begun: no new connections, and each RIB admits its last
    /// withdrawals without the neighbors' credit.
    pub(crate) async fn begin_close(&mut self) {
        self.helpers.abort_all();
        let replies = self.vrfs.values().map(|vrf| async {
            let (reply, done) = oneshot::channel();
            vrf.rib
                .updates
                .send(RibUpdate::BeginClose { reply })
                .await
                .is_ok()
                && done.await.is_ok()
        });
        futures::future::join_all(replies).await;
    }

    /// From here on the RIBs send nothing more.
    pub(crate) async fn close_outbound(&self) {
        let sends = (self.vrfs.values()).map(|vrf| vrf.rib.updates.send(RibUpdate::CloseOutbound));
        futures::future::join_all(sends).await;
    }

    /// Leave the kernel routes in place for a planned restart.
    #[cfg(target_os = "linux")]
    pub(crate) fn keep_routes(&self) {
        for fib in self.vrfs.values().filter_map(|vrf| vrf.fib.as_ref()) {
            fib.keep_routes();
        }
    }

    /// Remove the kernel routes, every VRF at the same time.
    #[cfg(target_os = "linux")]
    pub(crate) async fn shut_down_writers(&mut self, stopping: tokio::time::Instant) {
        let writers = (self.vrfs.values_mut())
            .filter_map(|vrf| vrf.fib.take())
            .map(|fib| fib.shutdown_with_budget(stopping));
        futures::future::join_all(writers).await;
    }
}

#[cfg(target_os = "linux")]
struct Listening {
    vrf: Arc<str>,
    device: String,
    table_id: u32,
    listeners: VrfListeners,
    addresses: (SocketAddr, SocketAddr),
    accepted: mpsc::Sender<AcceptedConnection>,
    sessions: mpsc::Sender<InternalCommand>,
    status: watch::Sender<BTreeMap<Arc<str>, Result<(), String>>>,
}

#[cfg(target_os = "linux")]
impl Listening {
    fn publish(&self, state: Result<(), String>) {
        self.status.send_if_modified(|status| {
            let row = status.entry(self.vrf.clone()).or_insert(Ok(()));
            if *row == state {
                return false;
            }
            match &state {
                Ok(()) => info!(vrf = %self.vrf, device = self.device, "VRF ready"),
                Err(reason) => warn!(vrf = %self.vrf, %reason, "VRF not ready"),
            }
            *row = state;
            true
        });
    }
}

/// Keep one listener on the VRF device as it comes, goes and is created
/// again. A socket stays tied to the device it was bound to, so a new device
/// under the same name gets a new listener and the VRF's sessions start over.
#[cfg(target_os = "linux")]
async fn follow_device(
    listening: Listening,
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
        let mut vrfs = VrfRuntimes::new(&metrics);
        let (senders, receivers) = rib_channels(1);
        let rib = RibManager::new(receivers.updates, receivers.queries, None, None, metrics);
        let config: VrfConfig =
            toml::from_str("name = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = 1001").unwrap();
        vrfs.open(
            config,
            senders,
            rib,
            Arc::new(ForwardingState::for_vrf(&[])),
        );
        let rows = vrfs.state_reader()();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].device.as_str(), rows[0].table_id),
            ("vrf-blue", 1001)
        );
        assert!(!rows[0].ready, "nothing listens in the VRF yet");
    }
}
