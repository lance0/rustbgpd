//! One owner serializes SID writes and local VPN injection. No kernel work
//! happens until a VRF is configured. The RIB owns route selection/export.

mod imports;
mod receipt;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_api::proto::VrfState;
use rustbgpd_evpn::EvpnIpPrefixValue as Prefix;
use rustbgpd_evpn_linux::linux::srv6::{Behavior, LocalState, Route, Routes};
use rustbgpd_evpn_linux::{DataplaneError, LinuxDataplane, VrfPrefixes, VrfRouteObserver};
use rustbgpd_rib::{LocalVpnRoute, RibCommandError, RibUpdate};
use rustbgpd_wire::{
    ExtendedCommunity, RouteDistinguisher, Srv6SidStructure, VpnPrefix, VpnRouteKey,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use crate::{PinnedRuntimeStateDirectory, config::ResolvedSrv6};
use receipt::{Claim, Receipts};

const SID_METRIC: u32 = 42760;
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

type Rib = mpsc::Sender<RibUpdate>;
// Measure the interval from the end of a probe, not its start. A slow
// sweep cannot leave an expired timer ahead of a queued VPN withdrawal.
// Conversely a continuous stream of pages cannot overtake a due probe.
struct ProbeClock(tokio::time::Instant);

impl ProbeClock {
    fn new() -> Self {
        Self(tokio::time::Instant::now())
    }
    fn completed(&mut self) {
        self.0 = tokio::time::Instant::now() + PROBE_INTERVAL;
    }

    async fn next<T>(
        &self,
        shutdown: &CancellationToken,
        imports: impl Future<Output = T>,
    ) -> Turn<T> {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => Turn::Stop,
            () = tokio::time::sleep_until(self.0) => Turn::Probe,
            result = imports => Turn::Imports(result),
        }
    }
}

enum Turn<T> {
    Stop,
    Probe,
    Imports(T),
}

pub(super) struct Handle {
    pub task: tokio::task::JoinHandle<Result<(), String>>,
    stop: CancellationToken,
    withdrawn: Option<oneshot::Receiver<Result<(), String>>>,
    cleanup: oneshot::Sender<bool>,
    cleanup_budget: Duration,
    pub status: watch::Receiver<Vec<VrfState>>,
}

impl Handle {
    /// Planned stop, first phase: stop reconciliation and wait for the owner
    /// to withdraw every local VPN route. SIDs stay installed until cleanup.
    pub async fn withdraw(&mut self) -> bool {
        self.stop.cancel();
        let Some(withdrawn) = self.withdrawn.take() else {
            return false;
        };
        let budget = Duration::from_secs(10);
        let started = tokio::time::Instant::now();
        match tokio::time::timeout(budget, withdrawn).await {
            Ok(Ok(Ok(()))) => {
                self.cleanup_budget = budget.saturating_sub(started.elapsed());
                true
            }
            Ok(Ok(Err(reason))) => {
                error!(%reason, "SRv6 VPN drain incomplete");
                false
            }
            Ok(Err(_)) => {
                match (&mut self.task).await {
                    Ok(Ok(())) => {}
                    Ok(Err(reason)) => error!(%reason, "SRv6 VPN owner failed"),
                    Err(error) => error!(%error, "SRv6 VPN owner failed"),
                }
                false
            }
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                error!("SRv6 VPN drain timed out; SID receipts retained for recovery");
                false
            }
        }
    }

    /// Planned stop, second phase: remove the SIDs after the peer sessions
    /// have closed. An abandoned stop keeps the SIDs and receipts for the
    /// next start.
    pub async fn cleanup(mut self, sessions_closed: bool) -> bool {
        if self.cleanup.send(sessions_closed).is_err() {
            return false;
        }
        match tokio::time::timeout(self.cleanup_budget, &mut self.task).await {
            Ok(Ok(Ok(()))) => true,
            Ok(Ok(Err(reason))) => {
                error!(%reason, "SRv6 VPN cleanup incomplete");
                false
            }
            Ok(Err(error)) => {
                error!(%error, "SRv6 VPN owner failed");
                false
            }
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                error!("SRv6 VPN cleanup timed out; SID receipts retained for recovery");
                false
            }
        }
    }
}

pub(super) fn spawn(
    config: ResolvedSrv6,
    rib: &Rib,
    directory: &Arc<PinnedRuntimeStateDirectory>,
) -> Option<Handle> {
    if config.vrfs.is_empty() {
        return None;
    }
    let underlay = config
        .underlay_device
        .clone()
        .expect("validated SRv6 underlay");
    let mut vrfs = Vrf::resolve(config.clone());
    let (publish, status) = watch::channel(vrfs.iter().map(|v| v.status.clone()).collect());
    let (withdrawn_tx, withdrawn_rx) = oneshot::channel();
    let (cleanup_tx, cleanup_rx) = oneshot::channel();
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let directory = directory.clone();
    let rib = rib.clone();
    let task = tokio::spawn(async move {
        let mut kernel = tokio::select! {
            () = shutdown.cancelled() => return stop_before_kernel(withdrawn_tx, cleanup_rx).await,
            kernel = connect_when_ready(&directory, &mut vrfs, &publish) => kernel,
        };
        let mut imports = imports::Imports::start(config, &rib, &kernel.feed).await?;
        let mut probe = ProbeClock::new();
        let mut claims = Vec::new();
        let mut monitor = SidMonitor::new(
            kernel
                .feed
                .local_sid_events(vrfs.iter().flat_map(|vrf| vrf.services.iter().map(|s| s.0))),
        );
        loop {
            match probe
                .next(&shutdown, async {
                    match imports.as_mut() {
                        Some(imports) => imports.wait().await,
                        None => std::future::pending().await,
                    }
                })
                .await
            {
                Turn::Stop => break,
                Turn::Probe => {
                    reconcile_vrfs(
                        &mut kernel,
                        &mut monitor,
                        &mut claims,
                        &mut vrfs,
                        &underlay,
                        &rib,
                        &shutdown,
                    )
                    .await;
                    if let Some(imports) = imports.as_mut() {
                        imports.tick(&mut kernel, &mut vrfs, &shutdown).await?;
                    }
                    probe.completed();
                }
                Turn::Imports(result) => {
                    imports
                        .as_mut()
                        .expect("guarded")
                        .advance(result?, &rib, &mut kernel, &mut vrfs, &shutdown)
                        .await?;
                }
            }
            publish_status(&publish, &vrfs);
        }
        planned_stop(
            &mut vrfs,
            &mut kernel,
            &rib,
            withdrawn_tx,
            cleanup_rx,
            async |kernel, _| match imports.as_mut() {
                Some(i) => i.drain(kernel).await,
                None => Ok(()),
            },
        )
        .await
    });
    Some(Handle {
        task,
        stop,
        withdrawn: Some(withdrawn_rx),
        cleanup: cleanup_tx,
        cleanup_budget: Duration::ZERO,
        status,
    })
}

/// The published VRF rows. Nothing keeps them current once the owner ended.
pub fn read_status(status: &watch::Receiver<Vec<VrfState>>) -> Vec<VrfState> {
    let mut rows = status.borrow().clone();
    if status.has_changed().is_err() {
        for row in &mut rows {
            row.ready = false;
            row.reason = "SRv6 VPN owner stopped; restart the daemon".into();
        }
    }
    rows
}

fn publish_status(publish: &watch::Sender<Vec<VrfState>>, vrfs: &[Vrf]) {
    publish.send_if_modified(|rows| {
        let mut changed = false;
        for (row, vrf) in rows.iter_mut().zip(vrfs) {
            if row != &vrf.status {
                row.clone_from(&vrf.status);
                changed = true;
            }
        }
        changed
    });
}

async fn stop_before_kernel(
    withdrawn: oneshot::Sender<Result<(), String>>,
    cleanup: oneshot::Receiver<bool>,
) -> Result<(), String> {
    let _ = withdrawn.send(Ok(()));
    let _ = cleanup.await;
    Ok(())
}

async fn planned_stop<K: Kernel>(
    vrfs: &mut [Vrf],
    kernel: &mut K,
    rib: &Rib,
    withdrawn: oneshot::Sender<Result<(), String>>,
    cleanup: oneshot::Receiver<bool>,
    drain_imports: impl AsyncFnOnce(&mut K, &[Vrf]) -> Result<(), String>,
) -> Result<(), String> {
    let mut failed = Vec::new();
    for vrf in vrfs.iter_mut() {
        if let Err(error) = vrf.withdraw_all(rib).await {
            failed.push(format!("{}: {error}", vrf.status.name));
        }
    }
    let outcome = if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    };
    let _ = withdrawn.send(outcome.clone());
    outcome?;
    if !matches!(cleanup.await, Ok(true)) {
        return Ok(());
    }
    let mut failed = Vec::new();
    drain_imports(kernel, vrfs).await?;
    for vrf in vrfs {
        if let Err(error) = vrf.drain(kernel, rib).await {
            failed.push(format!("{}: {error}", vrf.status.name));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

struct SidMonitor {
    changes: watch::Receiver<()>,
    next: tokio::time::Instant,
}
impl SidMonitor {
    fn new(changes: watch::Receiver<()>) -> Self {
        Self {
            changes,
            next: tokio::time::Instant::now(),
        }
    }
    fn refresh(&mut self) -> bool {
        let now = tokio::time::Instant::now();
        if now < self.next && matches!(self.changes.has_changed(), Ok(false)) {
            return false;
        }
        self.changes.mark_unchanged();
        self.next = now + Duration::from_secs(60);
        true
    }
}

struct Linux {
    quiet: bool,
    checked: Result<std::collections::BTreeMap<Ipv6Addr, LocalState>, String>,
    io: Routes,
    feed: LinuxDataplane,
    receipts: Receipts,
}

impl Linux {
    async fn connect(directory: &Arc<PinnedRuntimeStateDirectory>) -> Result<Self, String> {
        Ok(Self {
            quiet: false,
            checked: Ok(std::collections::BTreeMap::new()),
            io: Routes::connect().map_err(|e| e.to_string())?,
            feed: LinuxDataplane::connect().await.map_err(|e| e.to_string())?,
            receipts: Receipts::new(directory.clone())?,
        })
    }
}

trait Kernel {
    fn quiet(&self) -> bool {
        false
    }
    async fn check_claim(&mut self, route: &Route) -> Result<LocalState, String> {
        self.state(route).await.map_err(|e| e.to_string())
    }
    fn receipts(&self) -> &Receipts;
    async fn device(
        &mut self,
        name: &str,
        table: u32,
        underlay: &str,
    ) -> Result<(u32, u32), DataplaneError>;
    async fn state(&mut self, route: &Route) -> Result<LocalState, DataplaneError>;
    async fn add(&mut self, route: &Route) -> Result<(), DataplaneError>;
    async fn delete(&mut self, route: &Route) -> Result<(), DataplaneError>;
    async fn observe(&mut self, table: u32) -> Result<VrfRouteObserver, DataplaneError>;
}

impl Kernel for Linux {
    fn quiet(&self) -> bool {
        self.quiet
    }
    async fn check_claim(&mut self, route: &Route) -> Result<LocalState, String> {
        if !self.quiet
            && let Route::Local { sid, .. } = route
            && let Some(state) = self.checked.as_ref().map_err(Clone::clone)?.get(sid)
        {
            return Ok(*state);
        }
        self.state(route).await.map_err(|e| e.to_string())
    }
    fn receipts(&self) -> &Receipts {
        &self.receipts
    }
    async fn device(
        &mut self,
        name: &str,
        table: u32,
        underlay: &str,
    ) -> Result<(u32, u32), DataplaneError> {
        self.io.check_device(name, table, underlay).await
    }
    async fn state(&mut self, route: &Route) -> Result<LocalState, DataplaneError> {
        self.io.local_state(route).await
    }
    async fn add(&mut self, route: &Route) -> Result<(), DataplaneError> {
        self.io.add(route).await
    }
    async fn delete(&mut self, route: &Route) -> Result<(), DataplaneError> {
        self.io.delete(route).await
    }
    async fn observe(&mut self, table: u32) -> Result<VrfRouteObserver, DataplaneError> {
        self.feed.observe_vrf_routes(table).await
    }
}

struct Vrf {
    status: VrfState,
    device: String,
    rd: RouteDistinguisher,
    targets: Vec<ExtendedCommunity>,
    next_hop: Ipv6Addr,
    structure: Srv6SidStructure,
    services: Vec<(Ipv6Addr, Behavior)>,
    claims: Vec<Claim>,
    observer: Option<VrfRouteObserver>,
    announced: BTreeSet<Prefix>,
    local_changes: Vec<VpnPrefix>,
    importing: bool,
    // The last conclusive check found the device and every SID. Unlike
    // `status.ready`, it survives a check that could not be completed.
    verified: bool,
}

/// Why a VRF is not usable now. Only `Lost` may withdraw and clean up.
enum Fault {
    /// A completed read, or our own failed add, shows the SIDs are not usable.
    Lost(String),
    /// A read or a receipt gave no answer. It proves nothing about the SIDs.
    Pending(String),
}

impl Fault {
    fn pending(error: impl std::fmt::Display) -> Self {
        Self::Pending(error.to_string())
    }
    fn lost(error: impl std::fmt::Display) -> Self {
        Self::Lost(error.to_string())
    }
}

impl Vrf {
    fn resolve(config: ResolvedSrv6) -> Vec<Self> {
        let next_hop = config.source_address.expect("validated SRv6 source");
        config
            .vrfs
            .into_iter()
            .map(|vrf| {
                let locator = config
                    .locators
                    .iter()
                    .find(|l| Some(&l.name) == vrf.locator.as_ref())
                    .expect("validated locator");
                let rd = vrf.rd.expect("validated RD");
                let services: Vec<_> = [
                    (vrf.sids.dt46, Behavior::Dt46),
                    (vrf.sids.dt4, Behavior::Dt4),
                    (vrf.sids.dt6, Behavior::Dt6),
                ]
                .into_iter()
                .filter_map(|(addr, behavior)| addr.map(|a| (a, behavior)))
                .collect();
                Self {
                    status: VrfState {
                        name: vrf.name,
                        table_id: vrf.table_id,
                        rd: rd.to_string(),
                        sids: services.iter().map(|(sid, _)| sid.to_string()).collect(),
                        ready: false,
                        reason: "waiting for kernel readback".into(),
                        announced_routes: 0,
                        ..VrfState::default()
                    },
                    device: vrf.device,
                    rd,
                    targets: vrf
                        .export_route_targets
                        .into_iter()
                        .map(rustbgpd_evpn::RouteTarget::to_extended_community)
                        .collect(),
                    next_hop,
                    structure: Srv6SidStructure::with_transposition(
                        locator.block_len,
                        locator.node_len,
                        16,
                        0,
                        16,
                        locator.prefix.len,
                    ),
                    services,
                    claims: Vec::new(),
                    observer: None,
                    announced: BTreeSet::new(),
                    local_changes: Vec::new(),
                    importing: !vrf.import_route_targets.is_empty(),
                    verified: false,
                }
            })
            .collect()
    }

    fn report(&mut self, result: Result<(), String>) {
        let reason = result.err().unwrap_or_default();
        if !reason.is_empty() && reason != self.status.reason {
            warn!(vrf=%self.status.name,%reason,"SRv6 VPN not ready");
        }
        self.status.ready = reason.is_empty();
        self.verified |= self.status.ready;
        self.status.reason = reason;
        self.status.announced_routes = self.announced.len() as u64;
    }

    fn key(&self, prefix: Prefix) -> VpnRouteKey {
        let prefix = match prefix {
            Prefix::V4(p) => VpnPrefix::V4 {
                addr: p.addr,
                len: p.len,
            },
            Prefix::V6(p) => VpnPrefix::V6 {
                addr: p.addr,
                len: p.len,
            },
        };
        VpnRouteKey {
            route_distinguisher: self.rd,
            prefix,
        }
    }

    fn announcement(&self, prefix: Prefix) -> LocalVpnRoute {
        let &(sid, action) = self
            .services
            .iter()
            .find(|(_, action)| {
                matches!(
                    (action, prefix),
                    (Behavior::Dt46, _)
                        | (Behavior::Dt4, Prefix::V4(_))
                        | (Behavior::Dt6, Prefix::V6(_))
                )
            })
            .expect("validated service for both families");
        let behavior = match action {
            Behavior::Dt6 => 18,
            Behavior::Dt4 => 19,
            Behavior::Dt46 => 20,
        };
        LocalVpnRoute {
            key: self.key(prefix),
            next_hop: self.next_hop,
            route_targets: self.targets.clone(),
            sid,
            behavior,
            structure: self.structure,
        }
    }

    fn recover(&mut self, receipts: &Receipts) -> Result<(), String> {
        for &(sid, behavior) in &self.services {
            if !self
                .claims
                .iter()
                .any(|c| matches!(c.route,Route::Local {sid:s,..} if s==sid))
                && let Some(claim) = receipts.open(sid, behavior, self.status.table_id, None)?
            {
                self.claims.push(claim);
            }
        }
        Ok(())
    }

    async fn ensure(&mut self, kernel: &mut impl Kernel, underlay: &str) -> Result<(), Fault> {
        if self.status.ready && kernel.quiet() {
            for claim in &self.claims {
                claim.verify(kernel.receipts()).map_err(Fault::pending)?;
            }
            return Ok(());
        }
        let table = self.status.table_id;
        if self.claims.len() != self.services.len() {
            self.recover(kernel.receipts()).map_err(Fault::pending)?;
        }
        let (index, vrf_index) =
            kernel
                .device(&self.device, table, underlay)
                .await
                .map_err(|e| match e {
                    DataplaneError::InvalidArgument(_) => Fault::lost(e),
                    _ => Fault::pending(e),
                })?;
        // Look at every SID before reporting an inconclusive one, so that it
        // cannot hide the loss of another.
        let mut pending = None;
        for &(sid, behavior) in &self.services {
            let route = Route::local(sid, behavior, table, index, SID_METRIC);
            if let Some(claim) = self
                .claims
                .iter()
                .find(|c| matches!(c.route,Route::Local{sid:s,..} if s==sid))
            {
                if claim.route != route || claim.vrf_index != vrf_index {
                    return Err(Fault::Lost(format!("SID {sid} disappeared or changed")));
                }
                let receipt = claim.verify(kernel.receipts());
                match (kernel.check_claim(&route).await, receipt) {
                    (Ok(LocalState::Exact), Ok(())) => (),
                    (Err(reason), _) | (Ok(LocalState::Exact), Err(reason)) => {
                        pending = Some(reason);
                    }
                    _ => return Err(Fault::Lost(format!("SID {sid} disappeared or changed"))),
                }
                continue;
            }
            if kernel.state(&route).await.map_err(Fault::pending)? != LocalState::Missing {
                return Err(Fault::Lost(format!(
                    "SID {sid} conflicts with an existing route or address"
                )));
            }
            let claim = kernel
                .receipts()
                .open(sid, behavior, table, Some((index, vrf_index)))
                .map_err(Fault::pending)?
                .expect("created receipt");
            if let Err(error) = kernel.add(&route).await {
                if matches!(error, DataplaneError::Unconfirmed(_)) {
                    self.claims.push(claim);
                } else {
                    kernel.receipts().forget(&claim).map_err(Fault::Lost)?;
                }
                return Err(Fault::lost(error));
            }
            self.claims.push(claim);
            // Nothing uses a SID before its first readback, so remove it
            // again even if only the read failed.
            if kernel.state(&route).await.map_err(Fault::lost)? != LocalState::Exact {
                return Err(Fault::Lost(format!("SID {sid} failed readback")));
            }
        }
        pending.map_or(Ok(()), |reason| Err(Fault::Pending(reason)))
    }

    // Verify retained SIDs and withdraw announcements if a SID is gone.
    // An inconclusive check keeps them and is repeated at the next probe.
    async fn check_sids(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
        rib: &Rib,
    ) -> Result<(), String> {
        match self.ensure(kernel, underlay).await {
            Ok(()) => Ok(()),
            Err(Fault::Pending(reason)) => Err(format!("check pending: {reason}")),
            Err(Fault::Lost(reason)) => {
                self.verified = false;
                self.drain(kernel, rib)
                    .await
                    .map_err(|e| format!("{reason}; {e}"))?;
                Err(reason)
            }
        }
    }

    async fn reconcile(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
        rib: &Rib,
        stop: &CancellationToken,
    ) -> Result<(), String> {
        if let Err(reason) = self.check_sids(kernel, underlay, rib).await {
            // A pending check can last. Still withdraw what left the VRF, and
            // leave the change unseen for the next complete pass.
            let have = self.observer.as_ref().map(|o| o.borrow().clone());
            if let Some(VrfPrefixes::Known(have)) = have {
                let gone: Vec<_> = self.announced.difference(&have).copied().collect();
                for prefix in gone {
                    self.withdraw(rib, prefix).await?;
                }
            }
            return Err(reason);
        }
        if self
            .observer
            .as_ref()
            .is_some_and(|o| o.has_changed().is_err())
        {
            self.observer = None;
        }
        let fresh = self.observer.is_none();
        if fresh {
            self.observer = Some(
                kernel
                    .observe(self.status.table_id)
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }
        let observer = self.observer.as_mut().expect("subscribed");
        if !fresh && self.status.ready && matches!(observer.has_changed(), Ok(false)) {
            return Ok(());
        }
        // Release the watch borrow before awaiting the RIB. A failed dump is
        // not a withdrawal instruction, even following an event overrun.
        let VrfPrefixes::Known(want) = observer.borrow_and_update().clone() else {
            return Err("VRF prefix snapshot unknown".into());
        };
        let obsolete: Vec<_> = self.announced.difference(&want).copied().collect();
        for prefix in obsolete {
            self.withdraw(rib, prefix).await?;
        }
        for prefix in want {
            if stop.is_cancelled() {
                break;
            }
            if self.announced.contains(&prefix) {
                continue;
            }
            let (reply, answer) = oneshot::channel();
            rib.send(RibUpdate::InjectVpn {
                route: Box::new(self.announcement(prefix)),
                reply,
            })
            .await
            .map_err(|_| "RIB closed")?;
            answer
                .await
                .map_err(|_| "RIB dropped injection reply")?
                .map_err(|e| e.to_string())?;
            self.announced.insert(prefix);
            if self.importing {
                self.local_changes.push(self.key(prefix).prefix);
            }
        }
        Ok(())
    }

    async fn withdraw(&mut self, rib: &Rib, prefix: Prefix) -> Result<(), String> {
        let (reply, answer) = oneshot::channel();
        rib.send(RibUpdate::WithdrawVpn {
            key: self.key(prefix),
            reply,
        })
        .await
        .map_err(|_| "RIB closed")?;
        match answer.await.map_err(|_| "RIB dropped withdrawal reply")? {
            Ok(()) | Err(RibCommandError::NotFound(_)) => {
                self.announced.remove(&prefix);
                if self.importing {
                    self.local_changes.push(self.key(prefix).prefix);
                }
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn withdraw_all(&mut self, rib: &Rib) -> Result<(), String> {
        self.observer = None;
        while let Some(&prefix) = self.announced.first() {
            self.withdraw(rib, prefix).await?;
        }
        Ok(())
    }

    async fn drain(&mut self, kernel: &mut impl Kernel, rib: &Rib) -> Result<(), String> {
        self.withdraw_all(rib).await?;
        if self.claims.len() != self.services.len() {
            self.recover(kernel.receipts())?;
        }
        while let Some(claim) = self.claims.last() {
            claim.verify(kernel.receipts())?;
            match kernel
                .state(&claim.route)
                .await
                .map_err(|e| e.to_string())?
            {
                LocalState::Exact | LocalState::Offline => kernel
                    .delete(&claim.route)
                    .await
                    .map_err(|e| e.to_string())?,
                LocalState::Missing => (),
                LocalState::Conflict => {
                    return Err(format!("SID conflict during cleanup: {:?}", claim.route));
                }
            }
            kernel.receipts().forget(claim)?;
            self.claims.pop();
        }
        Ok(())
    }
}
async fn reconcile_vrfs(
    kernel: &mut Linux,
    monitor: &mut SidMonitor,
    claims: &mut Vec<Route>,
    vrfs: &mut [Vrf],
    underlay: &str,
    rib: &Rib,
    shutdown: &CancellationToken,
) {
    kernel.quiet = !monitor.refresh();
    if !kernel.quiet {
        claims.clear();
        claims.extend(vrfs.iter().flat_map(|v| v.claims.iter().map(|c| c.route)));
        kernel.checked = kernel
            .io
            .check_local_sids(claims.iter().copied())
            .await
            .map_err(|e| e.to_string());
    }
    for vrf in vrfs {
        if shutdown.is_cancelled() {
            break;
        }
        let result = vrf.reconcile(kernel, underlay, rib, shutdown).await;
        vrf.report(result);
    }
}

async fn connect_when_ready(
    directory: &Arc<PinnedRuntimeStateDirectory>,
    vrfs: &mut [Vrf],
    publish: &watch::Sender<Vec<VrfState>>,
) -> Linux {
    loop {
        match Linux::connect(directory).await {
            Ok(kernel) => return kernel,
            Err(reason) => {
                for vrf in &mut *vrfs {
                    vrf.report(Err(reason.clone()));
                }
                publish_status(publish, vrfs);
                tokio::time::sleep(PROBE_INTERVAL).await;
            }
        }
    }
}
