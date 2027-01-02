//! One owner serializes SID writes and local VPN injection. No kernel work
//! happens until a VRF is configured. The RIB owns route selection/export.

mod imports;
mod live;
use live::Active;
mod receipt;
mod rotation;
use rotation::Rotation;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use crate::evpn_ack::RIB_ACK_TIMEOUT;
use rustbgpd_api::proto::VrfState;
use rustbgpd_evpn::EvpnIpPrefixValue as Prefix;
use rustbgpd_evpn_linux::linux::srv6::{Behavior, LocalState, Route, Routes};
use rustbgpd_evpn_linux::{DataplaneError, LinuxDataplane, VrfPrefixes, VrfRouteObserver};
use rustbgpd_rib::{LocalVpnRoute, RibCommandError, RibUpdate};
use rustbgpd_wire::{
    ExtendedCommunity, RouteDistinguisher, Srv6SidStructure, VpnPrefix, VpnRouteKey,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

use crate::{
    PinnedRuntimeStateDirectory,
    config::{ResolvedSrv6, ResolvedVrf, VrfSidBehavior},
    forwarding_state::ForwardingState,
};
use receipt::{Claim, Receipts};

// Check names once before the first OPEN. Without records there is no
// need to read the boot ID or network namespace at activation.
pub(super) fn check_startup_receipts(
    state: &ForwardingState,
    directory: &PinnedRuntimeStateDirectory,
) -> bool {
    let recover = receipt::may_have_records(directory);
    if recover {
        state.record_recovery([false, false, false, true]);
    }
    recover
}

const SID_METRIC: u32 = 42760;
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
// For both phases of a planned stop together.
const STOP_BUDGET: Duration = Duration::from_secs(10);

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
        let budget = STOP_BUDGET;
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
    plans: watch::Receiver<Arc<ResolvedSrv6>>,
    recover: bool,
    forwarding: &Arc<ForwardingState>,
    rib: &Rib,
    directory: &Arc<PinnedRuntimeStateDirectory>,
) -> Handle {
    let (publish, status) = watch::channel(Vec::new());
    let (withdrawn_tx, withdrawn) = oneshot::channel();
    let (cleanup, cleanup_rx) = oneshot::channel();
    let stop = CancellationToken::new();
    let owner = Owner {
        plans,
        forwarding: forwarding.clone(),
        rib: rib.clone(),
        directory: directory.clone(),
        publish,
        shutdown: stop.clone(),
    };
    Handle {
        task: tokio::spawn(owner.run(recover, withdrawn_tx, cleanup_rx)),
        stop,
        withdrawn: Some(withdrawn),
        cleanup,
        cleanup_budget: Duration::ZERO,
        status,
    }
}

struct Owner {
    plans: watch::Receiver<Arc<ResolvedSrv6>>,
    forwarding: Arc<ForwardingState>,
    rib: Rib,
    directory: Arc<PinnedRuntimeStateDirectory>,
    publish: watch::Sender<Vec<VrfState>>,
    shutdown: CancellationToken,
}

impl Owner {
    async fn changed(plans: &mut watch::Receiver<Arc<ResolvedSrv6>>) {
        // Closing the publisher during shutdown is not an empty plan.
        if plans.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    async fn run(
        mut self,
        mut startup: bool,
        withdrawn: oneshot::Sender<Result<(), String>>,
        cleanup: oneshot::Receiver<bool>,
    ) -> Result<(), String> {
        let mut waiting = None;
        loop {
            let plan = self.plans.borrow_and_update().clone();
            let mut vrfs = Vrf::resolve((*plan).clone());
            let mut orphans = receipt::Orphans::default();
            let result = self.activate(&plan, startup, &mut orphans, &vrfs).await;
            if result.is_ok() {
                waiting = None;
            }
            match result {
                Ok(Some(kernel)) => {
                    startup = false;
                    let available = orphans.available(&plan);
                    if !orphans.is_empty() {
                        vrfs = Vrf::resolve((*available).clone());
                    }
                    let mut active = Active::new(kernel, vrfs, available, &self.rib).await?;
                    active.orphans = orphans;
                    if self.serve(&mut active).await? {
                        active.vrfs.append(&mut active.retired);
                        return planned_stop(
                            &mut active.vrfs,
                            &mut active.kernel,
                            &self.rib,
                            withdrawn,
                            cleanup,
                            async |k, vrfs| match active.imports.as_mut() {
                                Some(i) => i.drain(k, vrfs).await,
                                None => Ok(()),
                            },
                        )
                        .await;
                    }
                    continue;
                }
                Ok(None) => {
                    startup = false;
                    // The last VRF is gone: its routes are withdrawn and no
                    // SID or receipt is left. Record the loss before the role
                    // ends.
                    let gone = self.plans.borrow().vrfs.is_empty();
                    self.forwarding
                        .record_removal([false, false, false, gone])
                        .await;
                    let current = self.plans.borrow();
                    if current.vrfs.is_empty() {
                        self.forwarding.set_srv6(false);
                    }
                    drop(current);
                    publish_status(&self.publish, &vrfs);
                }
                Err(reason) => {
                    if waiting.as_ref() != Some(&reason) {
                        warn!(%reason, "SRv6 VPN activation pending");
                    }
                    // Nothing is announced yet, and one log line is enough.
                    for vrf in &mut vrfs {
                        vrf.status.reason.clone_from(&reason);
                    }
                    waiting = Some(reason.clone());
                    let mut rows = vrfs.iter().map(|v| v.status.clone()).collect();
                    orphans.append_status(&mut rows, &reason);
                    self.publish.send_replace(rows);
                    tokio::select! {
                        () = self.shutdown.cancelled() => break,
                        () = Self::changed(&mut self.plans) => (),
                        () = tokio::time::sleep(retry_after(&reason)) => (),
                    }
                    continue;
                }
            }
            tokio::select! {
                () = self.shutdown.cancelled() => break,
                () = Self::changed(&mut self.plans) => (),
            }
        }
        stop_before_kernel(withdrawn, cleanup).await
    }

    async fn activate(
        &self,
        plan: &ResolvedSrv6,
        startup: bool,
        orphans: &mut receipt::Orphans,
        vrfs: &[Vrf],
    ) -> Result<Option<Linux>, String> {
        if startup {
            *orphans = receipt::Orphans::discover(&Receipts::new(self.directory.clone())?, plan)?;
        }
        if plan.vrfs.is_empty() && orphans.is_empty() {
            return Ok(None);
        }
        let mut rows = vrfs.iter().map(|v| v.status.clone()).collect();
        orphans.append_status(&mut rows, "checking receipts");
        self.publish.send_replace(rows);
        Linux::connect(&self.directory).await.map(Some)
    }

    // Return true on shutdown, false on last-VRF removal. Dropping Active
    // closes the VPN feed, route monitors and request sockets together.
    async fn serve(&mut self, active: &mut Active) -> Result<bool, String> {
        let mut probe = ProbeClock::new();
        let mut pending = !active.orphans.is_empty();
        let mut backoff: Option<(tokio::time::Instant, String)> = None;
        let mut warned = String::new();
        loop {
            let action = probe.next(&self.shutdown, async {
                tokio::select! {
                    () = Self::changed(&mut self.plans) => None,
                    result = async { active.imports.as_mut().expect("guarded").wait().await }, if active.imports.is_some() => Some(result),
                }
            }).await;
            match action {
                Turn::Stop => return Ok(true),
                Turn::Probe | Turn::Imports(None) => {
                    if pending || matches!(action, Turn::Imports(None)) {
                        let plan = self.plans.borrow_and_update().clone();
                        if matches!(action, Turn::Probe)
                            && let Some((until, reason)) = &backoff
                            && tokio::time::Instant::now() < *until
                        {
                            active.probe(&self.rib, &self.shutdown, Some(&plan)).await?;
                            active.publish_failure(&self.publish, &plan, reason);
                            probe.completed();
                            continue;
                        }
                        backoff = None;
                        // The receipts are still there.
                        let gone = [false, false, false, plan.vrfs.is_empty()];
                        self.forwarding.record_removal(gone).await;
                        if let Err(reason) =
                            active.apply_plan(&plan, &self.rib, &self.shutdown).await
                        {
                            // A failed drain may leave the old bindings in place.
                            // Probe retained bindings without reviving withdrawn keys.
                            pending = true;
                            if warned != reason {
                                warn!(%reason, "SRv6 VPN plan pending");
                                warned.clone_from(&reason);
                            }
                            let wait = retry_after(&reason);
                            if wait > PROBE_INTERVAL {
                                backoff = Some((Instant::now() + wait, reason.clone()));
                            }
                            active.probe(&self.rib, &self.shutdown, Some(&plan)).await?;
                            active.publish_failure(&self.publish, &plan, &reason);
                            probe.completed();
                            continue;
                        }
                        pending = false;
                        warned.clear();
                        if active.vrfs.is_empty() {
                            publish_status(&self.publish, &active.vrfs);
                            return Ok(false);
                        }
                    }
                    active.probe(&self.rib, &self.shutdown, None).await?;
                    probe.completed();
                }
                Turn::Imports(Some(result)) => {
                    active
                        .imports
                        .as_mut()
                        .expect("guarded")
                        .advance(
                            result?,
                            &self.rib,
                            &mut active.kernel,
                            &mut active.vrfs,
                            &self.shutdown,
                        )
                        .await?;
                }
            }
            if !pending {
                publish_status(&self.publish, &active.vrfs);
            }
        }
    }
}

// Each retry of these reads whole tables and warns for every receipt. An
// unclear read rarely clears in a second, and only an operator can settle
// retained evidence. A configuration edit does not wait.
fn retry_after(reason: &str) -> Duration {
    use crate::kernel_route_notify::absence::{BACKOFF, UNCLEAR};
    if reason.contains(UNCLEAR) || reason == receipt::RETAINED {
        BACKOFF
    } else {
        PROBE_INTERVAL
    }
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
        if rows.len() != vrfs.len() {
            *rows = vrfs.iter().map(|v| v.status.clone()).collect();
            return true;
        }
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
    // No later turn retries a withdrawal here, so use the time of the stop.
    let deadline = Instant::now() + STOP_BUDGET;
    for vrf in vrfs.iter_mut() {
        if let Err(error) = vrf.withdraw_all_until(rib, deadline).await {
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
        warn!(
            "SRv6 VPN stop did not see the peer sessions close cleanly; SIDs and receipts kept for recovery"
        );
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

// A strict route dump can complete while skipping a live row. Only absence
// needs confirmation; errors and positive evidence stop the read sequence.
trait SidRead {
    async fn local_state(&mut self, route: &Route) -> Result<LocalState, String>;
}
impl<K: Kernel> SidRead for K {
    async fn local_state(&mut self, route: &Route) -> Result<LocalState, String> {
        self.state(route).await.map_err(|e| e.to_string())
    }
}

async fn confirm_absence(
    kernel: &mut impl SidRead,
    claim: &mut Claim,
) -> Result<LocalState, String> {
    claim.guard.ready()?;
    let mut state = kernel.local_state(&claim.route).await?;
    for _ in 1..crate::fib::MAX_MISSED_READS {
        if state != LocalState::Missing {
            break;
        }
        tokio::time::sleep(crate::fib::MISSED_READ_PAUSE).await;
        state = claim
            .guard
            .read(|id| id == 254, kernel.local_state(&claim.route))
            .await?;
    }
    Ok(state)
}

async fn confirm_clear(
    kernel: &mut impl Kernel,
    table: u32,
    guard: &mut crate::kernel_route_notify::absence::Retry,
) -> Result<bool, String> {
    guard.ready()?;
    if !kernel.imports_clear(table).await? {
        return Ok(false);
    }
    for _ in 1..crate::fib::MAX_MISSED_READS {
        tokio::time::sleep(crate::fib::MISSED_READ_PAUSE).await;
        if !guard
            .read(|id| id == table, kernel.imports_clear(table))
            .await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

trait Kernel {
    async fn imports_clear(&mut self, table: u32) -> Result<bool, String>;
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
    async fn imports_clear(&mut self, table: u32) -> Result<bool, String> {
        let snapshot = self
            .io
            .encap_snapshot(table)
            .await
            .map_err(|e| e.to_string())?;
        Ok(!snapshot.has_ambiguity(SID_METRIC)
            && !snapshot.rows().any(|r| {
                matches!(
                    r,
                    Route::Encap {
                        metric: SID_METRIC,
                        ..
                    }
                )
            }))
    }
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

#[derive(PartialEq, Eq)]
enum ReceiptBinding {
    Unchecked,
    Current,
    Replaced,
}

struct Vrf {
    status: VrfState,
    device: String,
    rd: RouteDistinguisher,
    targets: Vec<ExtendedCommunity>,
    next_hop: Ipv6Addr,
    structure: Srv6SidStructure,
    locator: crate::config::ResolvedSrv6Locator,
    services: Vec<(Ipv6Addr, Behavior)>,
    claims: Vec<Claim>,
    wanted: Option<Box<Self>>,
    rotation: Option<Box<Rotation>>,
    former: Vec<Self>,
    observer: Option<VrfRouteObserver>,
    announced: BTreeSet<Prefix>,
    retiring: std::collections::BTreeMap<RouteDistinguisher, BTreeSet<Prefix>>,
    republish: bool,
    // Announced prefixes that the RIB must get again: their attributes
    // changed, or an earlier command for them got no answer.
    resend: BTreeSet<Prefix>,
    // At most one: nothing else is sent before its answer.
    unanswered: Option<Unanswered>,
    local_changes: Vec<VpnPrefix>,
    importing: bool,
    receipt_binding: ReceiptBinding,
    // The last conclusive check found the device and every SID. Unlike
    // `status.ready`, it survives a check that could not be completed.
    verified: bool,
}

/// The command that the RIB has and did not answer yet. The next turn waits for
/// this answer: a RIB that is always late would otherwise get the same command
/// again and again, and never the one behind it.
struct Unanswered {
    rd: RouteDistinguisher,
    prefix: Prefix,
    action: Action,
    answer: oneshot::Receiver<Result<(), RibCommandError>>,
}

#[derive(Clone, Copy)]
enum Action {
    /// `fresh` if the prefix was not announced before.
    Inject {
        fresh: bool,
    },
    Withdraw,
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

fn fill_vrf_metadata(status: &mut VrfState, vrf: &ResolvedVrf) {
    status.device.clone_from(&vrf.device);
    status.export_route_targets = vrf
        .export_route_targets
        .iter()
        .map(ToString::to_string)
        .collect();
    status.import_route_targets = vrf
        .import_route_targets
        .iter()
        .map(ToString::to_string)
        .collect();
    status.locator = vrf.locator.clone().unwrap_or_default();
    status.functions = [vrf.functions.dt46, vrf.functions.dt4, vrf.functions.dt6]
        .into_iter()
        .flatten()
        .map(u32::from)
        .collect();
    status.sid_behavior = match vrf.sid_behavior {
        VrfSidBehavior::Dt46 => "dt46",
        VrfSidBehavior::PerFamily => "per_family",
    }
    .to_string();
}

impl Vrf {
    // RD is part of a VPN key. Keep the old acknowledgements until every
    // new key has been accepted. An RT-only edit replaces attributes on
    // the existing key: withdrawing it afterwards would delete the update.
    fn retarget(&mut self, mut next: Self) {
        if self.rd != next.rd {
            let previous = std::mem::take(&mut self.announced);
            if !previous.is_empty() {
                self.retiring.insert(self.rd, previous);
            }
            // Returning to an RD that is still announced keeps those keys in
            // place. Replace their attributes instead of withdrawing them.
            if let Some(adopted) = self.retiring.remove(&next.rd) {
                self.announced = adopted;
            }
            self.republish = true;
            self.rd = next.rd;
            std::mem::swap(&mut self.status.rd, &mut next.status.rd);
        }
        // `next` can stay as a set of SIDs, so leave it whole.
        let (shown, configured) = (&mut self.status, &mut next.status);
        std::mem::swap(&mut shown.name, &mut configured.name);
        std::mem::swap(&mut shown.device, &mut configured.device);
        std::mem::swap(
            &mut shown.export_route_targets,
            &mut configured.export_route_targets,
        );
        std::mem::swap(
            &mut shown.import_route_targets,
            &mut configured.import_route_targets,
        );
        std::mem::swap(&mut shown.locator, &mut configured.locator);
        std::mem::swap(&mut shown.functions, &mut configured.functions);
        std::mem::swap(&mut shown.sid_behavior, &mut configured.sid_behavior);
        if self.targets != next.targets {
            self.republish = true;
            std::mem::swap(&mut self.targets, &mut next.targets);
        }
        self.importing = next.importing;
        self.want_sids(next);
        if !self.importing {
            self.local_changes.clear();
            self.status.imported_routes = 0;
            self.status.installed_routes = 0;
            self.status.rejected_routes = 0;
            self.status.waiting_routes = 0;
            self.status.waiting_reasons.clear();
            self.status.rejected_reasons.clear();
        }
    }

    async fn retire_rd(
        &mut self,
        rib: &Rib,
        rd: RouteDistinguisher,
        deadline: Instant,
    ) -> Result<(), String> {
        while let Some(&prefix) = self.retiring.get(&rd).and_then(|keys| keys.first()) {
            self.withdraw(rib, rd, prefix, deadline).await?;
        }
        self.retiring.remove(&rd);
        Ok(())
    }

    async fn retire_keys(&mut self, rib: &Rib, deadline: Instant) -> Result<(), String> {
        while let Some(rd) = self.retiring.keys().next().copied() {
            self.retire_rd(rib, rd, deadline).await?;
        }
        Ok(())
    }

    async fn withdraw_conflicts(
        &mut self,
        rib: &Rib,
        claimed_by_other: impl Fn(RouteDistinguisher) -> bool,
    ) -> Result<(), String> {
        let current = claimed_by_other(self.rd);
        // Another table now owns the current RD. A rolled-back plan that
        // returns it must publish the surviving snapshot again.
        self.republish |= current;
        let conflicts: Vec<_> = self
            .retiring
            .keys()
            .copied()
            .filter(|rd| claimed_by_other(*rd))
            .collect();
        if conflicts.is_empty() && (!current || self.announced.is_empty()) {
            // Nothing to withdraw, so an open command does not hold the edit.
            return Ok(());
        }
        let deadline = Instant::now() + RIB_ACK_TIMEOUT;
        self.settle_earlier(deadline).await?;
        while current && let Some(&prefix) = self.announced.first() {
            self.withdraw(rib, self.rd, prefix, deadline).await?;
        }
        for rd in conflicts {
            self.retire_rd(rib, rd, deadline).await?;
        }
        Ok(())
    }
    fn resolve(config: ResolvedSrv6) -> Vec<Self> {
        if config.vrfs.is_empty() {
            return Vec::new();
        }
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
                let mut status = VrfState {
                    name: vrf.name.clone(),
                    table_id: vrf.table_id,
                    rd: rd.to_string(),
                    sids: services.iter().map(|(sid, _)| sid.to_string()).collect(),
                    ready: false,
                    reason: "waiting for kernel readback".into(),
                    announced_routes: 0,
                    ..VrfState::default()
                };
                fill_vrf_metadata(&mut status, &vrf);
                Self {
                    status,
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
                    locator: locator.clone(),
                    services,
                    claims: Vec::new(),
                    wanted: None,
                    rotation: None,
                    former: Vec::new(),
                    observer: None,
                    announced: BTreeSet::new(),
                    retiring: std::collections::BTreeMap::new(),
                    republish: false,
                    resend: BTreeSet::new(),
                    unanswered: None,
                    local_changes: Vec::new(),
                    importing: !vrf.import_route_targets.is_empty(),
                    receipt_binding: ReceiptBinding::Unchecked,
                    verified: false,
                }
            })
            .collect()
    }

    fn announced_count(&self) -> u64 {
        (self.announced.len() + self.retiring.values().map(BTreeSet::len).sum::<usize>()) as u64
    }

    fn report(&mut self, result: Result<(), String>) {
        let reason = result.err().unwrap_or_default();
        if !reason.is_empty() && reason != self.status.reason {
            warn!(vrf=%self.status.name,%reason,"SRv6 VPN not ready");
        }
        self.status.ready = reason.is_empty();
        self.verified |= self.status.ready;
        self.status.reason = reason;
        self.status.announced_routes = self.announced_count();
    }

    fn key(&self, prefix: Prefix) -> VpnRouteKey {
        Self::vpn_key(self.rd, prefix)
    }

    fn vpn_key(rd: RouteDistinguisher, prefix: Prefix) -> VpnRouteKey {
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
            route_distinguisher: rd,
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
        self.receipt_binding = if self.claims.iter().any(|c| {
            c.vrf_index != vrf_index
                || !matches!(c.route, Route::Local { ifindex, .. } if ifindex == index)
        }) {
            ReceiptBinding::Replaced
        } else {
            ReceiptBinding::Current
        };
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
                    // The same device can return with a retained identity
                    // and no SID. Never transfer it to a new interface.
                    (Ok(LocalState::Missing), Ok(())) if !self.verified => {
                        kernel.add(&route).await.map_err(Fault::lost)?;
                        if kernel.state(&route).await.map_err(Fault::lost)? != LocalState::Exact {
                            return Err(Fault::Lost(format!("SID {sid} failed readback")));
                        }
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

    // A pending edit must not announce anything under the old attributes,
    // but what is gone from the kernel still has to be withdrawn.
    async fn withdraw_lost(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
        rib: &Rib,
    ) -> Result<(), String> {
        let retiring = self.keep_retiring(kernel, underlay).await;
        self.check_sids(kernel, underlay, rib).await?;
        self.withdraw_missing_prefixes(kernel, rib).await?;
        retiring
    }

    async fn withdraw_missing_prefixes(
        &mut self,
        kernel: &mut impl Kernel,
        rib: &Rib,
    ) -> Result<(), String> {
        self.subscribe(kernel).await?;
        self.withdraw_absent(rib, Instant::now() + RIB_ACK_TIMEOUT)
            .await
    }

    /// Whether the newest snapshot shows that `prefix` has gone. Leave a change
    /// unseen: reconcile announces new prefixes later.
    fn absent(&self, prefix: Prefix) -> bool {
        let observer = self.observer.as_ref().expect("subscribed");
        matches!(&*observer.borrow(), VrfPrefixes::Known(have) if !have.contains(&prefix))
    }

    async fn withdraw_absent(&mut self, rib: &Rib, deadline: Instant) -> Result<(), String> {
        self.settle_earlier(deadline).await?;
        let obsolete: Vec<_> = std::iter::once((&self.rd, &self.announced))
            .chain(&self.retiring)
            .flat_map(|(&rd, keys)| keys.iter().map(move |&prefix| (rd, prefix)))
            .filter(|&(_, prefix)| self.absent(prefix))
            .collect();
        for (rd, prefix) in obsolete {
            // It can return while an earlier withdrawal waits for its answer
            // or while the mailbox is full, so check after both.
            if !self.absent(prefix) {
                continue;
            }
            let permit = Self::admit_withdrawal(rib, deadline).await?;
            if self.absent(prefix) {
                self.send_withdrawal(permit, rd, prefix, deadline).await?;
            }
        }
        Ok(())
    }

    // Return true for a new subscription, whose first value is unread.
    async fn subscribe(&mut self, kernel: &mut impl Kernel) -> Result<bool, String> {
        if self
            .observer
            .as_ref()
            .is_some_and(|o| o.has_changed().is_ok())
        {
            return Ok(false);
        }
        self.observer = None;
        self.observer = Some(
            kernel
                .observe(self.status.table_id)
                .await
                .map_err(|e| e.to_string())?,
        );
        Ok(true)
    }

    // Verify retained SIDs and withdraw announcements if a SID is gone.
    // An inconclusive check keeps them and is repeated at the next probe.
    // A pending edit keeps this safety check without new announcements.
    async fn check_sids(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
        rib: &Rib,
    ) -> Result<(), String> {
        match self.ensure(kernel, underlay).await {
            Ok(()) => Ok(()),
            Err(Fault::Pending(reason)) => {
                // The SID check is inconclusive, but an independent VRF
                // snapshot can still prove losses under current and old RDs.
                if self.announced_count() != 0 {
                    self.withdraw_missing_prefixes(kernel, rib).await?;
                }
                Err(format!("check pending: {reason}"))
            }
            Err(Fault::Lost(reason)) => {
                self.verified = false;
                self.withdraw_all(rib).await?;
                self.drain_sids(kernel, self.importing)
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
        let former = self.advance_rotation(kernel).await;
        let retiring = self.keep_retiring(kernel, underlay).await;
        let published = self.publish(kernel, underlay, rib, stop).await;
        let reasons: Vec<_> = [published, retiring, former]
            .into_iter()
            .filter_map(Result::err)
            .collect();
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(reasons.join("; "))
        }
    }

    async fn publish(
        &mut self,
        kernel: &mut impl Kernel,
        underlay: &str,
        rib: &Rib,
        stop: &CancellationToken,
    ) -> Result<(), String> {
        if matches!(self.rotation.as_deref(), Some(Rotation::Installing(_))) {
            self.install_replacement(kernel, underlay, rib).await?;
        } else {
            self.check_sids(kernel, underlay, rib).await?;
        }
        let fresh = self.subscribe(kernel).await?;
        // Kernel reads above do not use up the time of the RIB. What a timeout
        // leaves over is sent by the next turn, which does not start again.
        let deadline = Instant::now() + RIB_ACK_TIMEOUT;
        self.settle_earlier(deadline).await?;
        let observer = self.observer.as_mut().expect("subscribed");
        if !fresh
            && !self.republish
            && self.resend.is_empty()
            && self.retiring.is_empty()
            && self.status.ready
            && matches!(observer.has_changed(), Ok(false))
        {
            return self.finish_rotation();
        }
        // Release the watch borrow before awaiting the RIB. A failed dump is
        // not a withdrawal instruction, even following an event overrun.
        let VrfPrefixes::Known(want) = observer.borrow_and_update().clone() else {
            return Err("VRF prefix snapshot unknown".into());
        };
        if std::mem::take(&mut self.republish) {
            self.resend.clone_from(&self.announced);
        }
        for &prefix in &want {
            if stop.is_cancelled() {
                return Ok(());
            }
            if self.announced.contains(&prefix) && !self.resend.contains(&prefix) {
                continue;
            }
            let (reply, answer) = oneshot::channel();
            let update = RibUpdate::InjectVpn {
                route: Box::new(self.announcement(prefix)),
                reply,
            };
            match timeout_at(deadline, rib.send(update)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err("RIB closed".into()),
                Err(_) => return Err("RIB injection admission timed out".into()),
            }
            // The RIB has the command. Keep the prefix tracked until its
            // answer arrives so cleanup withdraws a possibly applied route.
            let fresh = self.announced.insert(prefix);
            if fresh && self.importing {
                self.local_changes.push(self.key(prefix).prefix);
            }
            self.unanswered = Some(Unanswered {
                rd: self.rd,
                prefix,
                action: Action::Inject { fresh },
                answer,
            });
            self.settle(deadline).await?;
        }
        self.withdraw_absent(rib, deadline).await?;
        self.retire_keys(rib, deadline).await?;
        self.finish_rotation()
    }

    /// Withdraw a key under the current RD or one that retires. The caller has
    /// settled the command before.
    async fn withdraw(
        &mut self,
        rib: &Rib,
        rd: RouteDistinguisher,
        prefix: Prefix,
        deadline: Instant,
    ) -> Result<(), String> {
        let permit = Self::admit_withdrawal(rib, deadline).await?;
        self.send_withdrawal(permit, rd, prefix, deadline).await
    }

    async fn admit_withdrawal(
        rib: &Rib,
        deadline: Instant,
    ) -> Result<mpsc::Permit<'_, RibUpdate>, String> {
        match timeout_at(deadline, rib.reserve()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err("RIB closed".into()),
            Err(_) => Err("RIB withdrawal admission timed out".into()),
        }
    }

    async fn send_withdrawal(
        &mut self,
        permit: mpsc::Permit<'_, RibUpdate>,
        rd: RouteDistinguisher,
        prefix: Prefix,
        deadline: Instant,
    ) -> Result<(), String> {
        let (reply, answer) = oneshot::channel();
        let key = Self::vpn_key(rd, prefix);
        permit.send(RibUpdate::WithdrawVpn { key, reply });
        self.unanswered = Some(Unanswered {
            rd,
            prefix,
            action: Action::Withdraw,
            answer,
        });
        self.settle(deadline).await
    }

    /// Wait for the answer that an earlier turn left open. If the RIB refused
    /// or dropped that command, this turn repeats it where it is still wanted.
    async fn settle_earlier(&mut self, deadline: Instant) -> Result<(), String> {
        let result = self.settle(deadline).await;
        if self.unanswered.is_some() {
            return result;
        }
        Ok(())
    }

    /// Wait for the answer to the last command. The RD can have changed since
    /// then, which moved its keys to `retiring`.
    async fn settle(&mut self, deadline: Instant) -> Result<(), String> {
        let Some(sent) = &mut self.unanswered else {
            return Ok(());
        };
        let answer = timeout_at(deadline, &mut sent.answer).await;
        let (rd, prefix, action) = (sent.rd, sent.prefix, sent.action);
        let what = match action {
            Action::Inject { .. } => "injection",
            Action::Withdraw => "withdrawal",
        };
        let current = rd == self.rd;
        let Ok(answer) = answer else {
            if current {
                self.resend.insert(prefix);
            }
            return Err(format!("RIB {what} reply timed out"));
        };
        self.unanswered = None;
        let Ok(answer) = answer else {
            if current {
                self.resend.insert(prefix);
            }
            return Err(format!("RIB dropped {what} reply"));
        };
        let (gone, result) = match (action, answer) {
            (Action::Inject { .. }, Ok(())) => (false, Ok(())),
            (Action::Withdraw, Ok(()) | Err(RibCommandError::NotFound(_))) => (true, Ok(())),
            (Action::Inject { fresh: true }, Err(error)) => (true, Err(error.to_string())),
            (_, Err(error)) => return Err(error.to_string()),
        };
        if current {
            self.resend.remove(&prefix);
        }
        if gone {
            if current {
                self.announced.remove(&prefix);
            } else if let Some(keys) = self.retiring.get_mut(&rd) {
                keys.remove(&prefix);
            }
            if self.importing {
                self.local_changes.push(Self::vpn_key(rd, prefix).prefix);
            }
        }
        result
    }

    async fn withdraw_all(&mut self, rib: &Rib) -> Result<(), String> {
        let deadline = Instant::now() + RIB_ACK_TIMEOUT;
        self.withdraw_all_until(rib, deadline).await
    }

    async fn withdraw_all_until(&mut self, rib: &Rib, deadline: Instant) -> Result<(), String> {
        self.observer = None;
        self.settle_earlier(deadline).await?;
        self.retire_keys(rib, deadline).await?;
        while let Some(&prefix) = self.announced.first() {
            self.withdraw(rib, self.rd, prefix, deadline).await?;
        }
        Ok(())
    }

    async fn drain(&mut self, kernel: &mut impl Kernel, rib: &Rib) -> Result<(), String> {
        let published = self.drain_published(kernel, rib).await;
        let former = self.remove_former(kernel).await;
        published.and(former)
    }

    async fn drain_published(&mut self, kernel: &mut impl Kernel, rib: &Rib) -> Result<(), String> {
        self.withdraw_all(rib).await?;
        self.wanted = None;
        self.set_aside();
        self.drain_sids(kernel, false).await
    }

    async fn drain_sids(
        &mut self,
        kernel: &mut impl Kernel,
        check_imports: bool,
    ) -> Result<(), String> {
        if self.claims.len() != self.services.len() {
            self.recover(kernel.receipts())?;
        }
        while let Some((claim, earlier)) = self.claims.split_last_mut() {
            claim.verify(kernel.receipts())?;
            match confirm_absence(kernel, claim)
                .await
                .map_err(|e| format!("SID {:?}: {e}", claim.route))?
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
            // The last SID receipt can be the only proof of the VRF
            // interface index in a surviving import stamp. Release its
            // lock for drain_unbound, not its name, on an uncertain read.
            if check_imports && earlier.is_empty() {
                let table = self.status.table_id;
                let clear = if self.status.installed_routes == 0 {
                    confirm_clear(kernel, table, &mut claim.guard).await
                } else {
                    Ok(false)
                };
                if !matches!(clear, Ok(true)) {
                    self.claims.pop();
                    clear?;
                    return Err(format!("table {table}: import cleanup pending"));
                }
            }
            kernel.receipts().forget(claim)?;
            self.claims.pop();
        }
        Ok(())
    }
}
