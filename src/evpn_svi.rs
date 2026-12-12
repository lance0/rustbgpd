//! Daemon-side SVI-MAC origination (RFC 9135 §6.1).
//!
//! When an `[[evpn_instances]]` entry sets `advertise_svi_mac = true`,
//! the daemon must originate a Type 2 (MAC/IP Advertisement, RFC 7432
//! §7.2) for the **bridge's own** MAC address — the SVI MAC. This
//! lets remote VTEPs target the bridge for inter-subnet traffic
//! without needing an upstream gateway MAC discovery dance.
//!
//! Boundary: the bridge MAC is observed by the Linux dataplane
//! (`crates/evpn-linux`) and surfaced through the existing
//! `DataplaneReport` broadcast — specifically on
//! `InstanceDataplaneStatus.bridge_mac`. The SVI task subscribes to
//! that broadcast, never reaches into the dataplane crate's
//! `LinkCache`, and never spawns netlink work of its own.
//! ADR-0054 §1 stays clean: Linux observes, daemon decides.
//!
//! ## State machine
//!
//! Per-VNI state is `Option<(EvpnRouteKey, MacAddress)>` — what's
//! currently advertised, if anything. Each `DataplaneReport` row
//! produces a desired view:
//!
//! ```text
//! want = match (state, bridge_mac) {
//!     (Ready, Some(mac)) => Some(mac),       // canonical happy path
//!     _                  => None,            // NotReady / Unbound / no MAC
//! }
//! ```
//!
//! And the transition matrix is:
//!
//! | originated      | want      | action                          |
//! |-----------------|-----------|---------------------------------|
//! | None            | None      | no-op                           |
//! | None            | Some(mac) | originate                       |
//! | Some(_, cur)    | None      | withdraw                        |
//! | Some(_, cur)    | Some(new) `cur == new` → no-op            |
//! | Some(_, cur)    | Some(new) `cur != new` → withdraw + originate |
//!
//! The bridge-MAC-change branch (Cumulus and friends will
//! occasionally re-pick a lower-MAC port if not pinned) emits a
//! Withdraw for the old key before re-originating, so contenders
//! never see two best paths for the SVI MAC at once.
//!
//! ## Counter accounting
//!
//! The daemon's `OriginatedLocalMacCounts` is shared across the
//! local-MAC originator and this task. SVI MACs participate in the
//! same VNI counter via `record_inject` / `record_withdraw` so
//! `rbgp evpn instances` reports the full picture.
//!
//! ## RR-only / inert path
//!
//! When no instance has `advertise_svi_mac = true`, [`spawn`] returns
//! `None` and no background task is created. RR-only deployments
//! (which never reach the SVI path) take the `evpn_instances.is_empty()`
//! short-circuit one layer up via `EvpnDataplaneHandle` not being
//! constructed at all — this module is a no-op for them.
//!
//! ## Reference
//!
//! - ADR-0054 §1, §6 (boundary + level-triggered model)
//! - ADR-0055 §7 (deferred MAC-with-IP origination — the SVI path
//!   here ships the no-IP shape)
//! - RFC 7432 §7.2 (Type 2 NLRI shape)
//! - RFC 9135 §6.1 (default-gateway / SVI MAC advertisement)

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::{
    DataplaneReport, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, InstanceState, MacAddress,
};
use rustbgpd_rib::RibUpdate;
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::EvpnRouteKey;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::evpn_originator::{OriginatedLocalMacCounts, build_originated_route};

/// Cloneable ADR-0063 runtime control surface for daemon apply
/// wiring. The full handle remains owned by coordinated shutdown.
#[derive(Clone, Debug)]
pub(crate) struct EvpnSviRuntimeControl {
    instances_tx: watch::Sender<Arc<EvpnInstanceTable>>,
}

impl EvpnSviRuntimeControl {
    /// Whether the SVI task can still receive runtime model snapshots.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.instances_tx.is_closed()
    }

    /// Replace the effective L2VNI table the SVI task uses for
    /// dataplane-report reconciliation. Returns `false` if the actor
    /// has already exited.
    #[must_use]
    pub fn replace_evpn_instances(&self, instances: Arc<EvpnInstanceTable>) -> bool {
        if self.instances_tx.is_closed() {
            return false;
        }
        self.instances_tx.send_replace(instances);
        true
    }

    /// Rollback republish; see [`crate::evpn_runtime_converger::restore_watch`].
    #[must_use]
    pub(crate) fn restore_evpn_instances(&self, instances: Arc<EvpnInstanceTable>) -> bool {
        crate::evpn_runtime_converger::restore_watch(&self.instances_tx, instances)
    }
}

#[derive(Debug)]
pub struct EvpnSviHandle {
    pub(crate) shutdown: CancellationToken,
    pub(crate) join: tokio::task::JoinHandle<()>,
    instances_tx: watch::Sender<Arc<EvpnInstanceTable>>,
}

impl EvpnSviHandle {
    /// Cloneable ADR-0063 runtime control surface for daemon apply
    /// wiring. The full handle remains owned by coordinated shutdown.
    #[must_use]
    pub(crate) fn runtime_control(&self) -> EvpnSviRuntimeControl {
        EvpnSviRuntimeControl {
            instances_tx: self.instances_tx.clone(),
        }
    }

    /// Replace the effective L2VNI table the SVI task uses for
    /// dataplane-report reconciliation. Returns `false` if the actor
    /// has already exited.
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

    /// Cancel the actor and wait for it to drain. Drain emits
    /// Withdraws for any still-advertised SVI MACs so peer state
    /// converges before the daemon exits.
    pub async fn shutdown(self) {
        let Self {
            shutdown,
            join,
            instances_tx,
        } = self;
        shutdown.cancel();
        drop(instances_tx);
        let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
    }
}

/// Spawn the SVI-MAC origination task. Returns `None` when no
/// instance has `advertise_svi_mac = true` — the typical case, where
/// no background task is created.
#[must_use = "drop the handle to shut down the SVI-MAC origination task"]
pub fn spawn(
    evpn_instances: &Arc<EvpnInstanceTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
    report_rx: broadcast::Receiver<DataplaneReport>,
    metrics: BgpMetrics,
    originated_local_mac_counts: OriginatedLocalMacCounts,
    daemon_shutdown: CancellationToken,
) -> Option<EvpnSviHandle> {
    if !evpn_instances.iter().any(|i| i.advertise_svi_mac) {
        info!("no [[evpn_instances]] has advertise_svi_mac=true; SVI-MAC task not spawned");
        return None;
    }
    let (instances_tx, instances_rx) = watch::channel(evpn_instances.clone());
    let runtime = SviRuntime {
        instances: evpn_instances.clone(),
        rib_tx,
        metrics,
        originated_local_mac_counts,
        shutdown: daemon_shutdown.clone(),
    };
    let join = tokio::spawn(svi_loop(runtime, report_rx, instances_rx));
    Some(EvpnSviHandle {
        shutdown: daemon_shutdown,
        join,
        instances_tx,
    })
}

struct SviRuntime {
    instances: Arc<EvpnInstanceTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    originated_local_mac_counts: OriginatedLocalMacCounts,
    shutdown: CancellationToken,
}

/// Per-VNI tracker of what's currently advertised for the SVI MAC.
type OriginatedSet = BTreeMap<EvpnInstanceId, (EvpnRouteKey, MacAddress)>;

async fn svi_loop(
    mut runtime: SviRuntime,
    mut report_rx: broadcast::Receiver<DataplaneReport>,
    mut instances_rx: watch::Receiver<Arc<EvpnInstanceTable>>,
) {
    let mut originated: OriginatedSet = BTreeMap::new();

    loop {
        tokio::select! {
            biased;
            () = runtime.shutdown.cancelled() => {
                drain_to_withdraws(&mut originated, &runtime).await;
                return;
            }
            recv = report_rx.recv() => match recv {
                Ok(report) => apply_report(&report, &mut originated, &runtime).await,
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    // Reports are level-triggered (full instance_status
                    // re-emitted every reconcile pass), so the next
                    // recv carries fresh state for every instance.
                    // Just log and keep going.
                    warn!(skipped, "EVPN SVI: dataplane report broadcast lagged");
                }
                Err(broadcast::error::RecvError::Closed) => {
                    debug!("EVPN SVI: dataplane report broadcast closed; shutting down");
                    drain_to_withdraws(&mut originated, &runtime).await;
                    return;
                }
            },
            changed = instances_rx.changed() => {
                if changed.is_err() {
                    debug!("EVPN SVI: runtime model watch closed; shutting down");
                    drain_to_withdraws(&mut originated, &runtime).await;
                    return;
                }
                let new_instances = instances_rx.borrow_and_update().clone();
                apply_runtime_instance_model(new_instances, &mut originated, &mut runtime).await;
            }
        }
    }
}

async fn apply_runtime_instance_model(
    new_instances: Arc<EvpnInstanceTable>,
    originated: &mut OriginatedSet,
    runtime: &mut SviRuntime,
) {
    let stale_vnis: Vec<EvpnInstanceId> = originated
        .keys()
        .copied()
        .filter(
            |vni| match (runtime.instances.get(*vni), new_instances.get(*vni)) {
                (Some(old), Some(new)) => old != new || !new.advertise_svi_mac,
                _ => true,
            },
        )
        .collect();

    for vni in stale_vnis {
        if let Some((key, _mac)) = originated.remove(&vni)
            && let Some(inst) = runtime.instances.get(vni)
        {
            withdraw_svi_mac(inst, key, runtime).await;
        }
    }

    runtime.instances = new_instances;
}

/// Apply one [`DataplaneReport`] — walks every status row and runs
/// the per-VNI transition matrix described in the module-level docs.
async fn apply_report(
    report: &DataplaneReport,
    originated: &mut OriginatedSet,
    runtime: &SviRuntime,
) {
    for status in &report.instance_status {
        let Some(inst) = runtime.instances.get(status.vni) else {
            continue;
        };
        if !inst.advertise_svi_mac {
            continue;
        }

        let want: Option<MacAddress> = match (status.state, status.bridge_mac) {
            (InstanceState::Ready, Some(mac)) => Some(mac),
            _ => None,
        };
        let current = originated.get(&status.vni).copied();

        match (current, want) {
            (None, None) => {}
            (None, Some(mac)) => {
                if let Some(key) = inject_svi_mac(inst, mac, runtime).await {
                    originated.insert(status.vni, (key, mac));
                }
            }
            (Some((key, _)), None) => {
                withdraw_svi_mac(inst, key, runtime).await;
                originated.remove(&status.vni);
            }
            (Some((_, cur)), Some(new)) if cur == new => {}
            (Some((old_key, _old_mac)), Some(new_mac)) => {
                // `withdraw_svi_mac` owns the counter decrement for the
                // old key — the caller must NOT also call
                // `record_withdraw` here (carried from v0.18.0).
                withdraw_svi_mac(inst, old_key, runtime).await;
                if let Some(new_key) = inject_svi_mac(inst, new_mac, runtime).await {
                    originated.insert(status.vni, (new_key, new_mac));
                } else {
                    originated.remove(&status.vni);
                }
            }
        }
    }
}

/// Build the Type 2 route for the SVI MAC and Inject it into the
/// RIB. Returns the route key on success so the caller can stash it
/// for a later Withdraw. Failures are logged through the existing
/// metrics surface and yield `None`.
async fn inject_svi_mac(
    inst: &EvpnInstance,
    mac: MacAddress,
    runtime: &SviRuntime,
) -> Option<EvpnRouteKey> {
    let key = svi_mac_key(inst, mac);
    // SVI MAC origination uses no mobility seq (no contender to
    // defend against — this is a steady-state advertisement of the
    // bridge's own MAC). The sticky bit (RFC 7432 §15.4) is set
    // when the operator listed the bridge MAC in `sticky_macs` —
    // ADR-0056 is explicit that this is the supported way to mark
    // an SVI MAC sticky on origination.
    let sticky = inst.sticky_macs.contains(&mac);
    // SVI MAC is the L3 next-hop for the local PE's bridge, not a
    // CE-side MAC. It always advertises with ESI=0 (single-homed
    // sentinel) regardless of whether the VNI participates in a
    // configured Ethernet Segment — peers don't aliasing-resolve
    // SVI MACs. Matches FRR / Cumulus behavior.
    let route = build_originated_route(
        inst,
        mac,
        None,
        sticky,
        key,
        rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
    );
    let (reply_tx, reply_rx) = oneshot::channel();
    if runtime
        .rib_tx
        .send(RibUpdate::InjectEvpn {
            route,
            origin: rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
            reply: reply_tx,
        })
        .await
        .is_err()
    {
        runtime
            .metrics
            .record_evpn_local_origination_error("svi_inject");
        warn!(?key, "EVPN SVI: RIB channel closed; cannot inject SVI MAC");
        return None;
    }
    match reply_rx.await {
        Ok(Ok(())) => {
            runtime.metrics.record_evpn_local_origination("svi_inject");
            runtime.originated_local_mac_counts.record_inject(
                inst.id,
                mac,
                rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
                key,
            );
            debug!(vni = inst.id.as_u32(), ?mac, "originated SVI MAC");
            Some(key)
        }
        Ok(Err(e)) => {
            runtime
                .metrics
                .record_evpn_local_origination_error("svi_inject");
            warn!(?key, error = %e, "EVPN SVI: RIB rejected SVI MAC inject");
            None
        }
        Err(_) => {
            runtime
                .metrics
                .record_evpn_local_origination_error("svi_inject");
            warn!(?key, "EVPN SVI: RIB inject reply dropped");
            None
        }
    }
}

/// Withdraw a previously-injected SVI MAC route. Counter accounting
/// for the success case lives at the call site (the bridge-MAC-change
/// path needs to decrement before the new injection can record).
async fn withdraw_svi_mac(inst: &EvpnInstance, key: EvpnRouteKey, runtime: &SviRuntime) {
    let (reply_tx, reply_rx) = oneshot::channel();
    if runtime
        .rib_tx
        .send(RibUpdate::WithdrawEvpn {
            key,
            origin: rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
            reply: reply_tx,
        })
        .await
        .is_err()
    {
        runtime
            .metrics
            .record_evpn_local_origination_error("svi_withdraw");
        warn!(
            ?key,
            "EVPN SVI: RIB channel closed; cannot withdraw SVI MAC"
        );
        return;
    }
    match reply_rx.await {
        Ok(Ok(())) => {
            runtime
                .metrics
                .record_evpn_local_origination("svi_withdraw");
            // `withdraw_svi_mac` owns the counter decrement for every
            // successful withdraw; callers must not also call
            // `record_withdraw` or the per-instance counter
            // double-decrements.
            if let Some(mac) = mac_from_macip_key(&key) {
                runtime.originated_local_mac_counts.record_withdraw(
                    inst.id,
                    mac,
                    rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
                    key,
                );
            }
            debug!(vni = inst.id.as_u32(), "withdrew SVI MAC");
        }
        Ok(Err(rustbgpd_rib::RibCommandError::NotFound(e))) => {
            // The route is already absent from the RIB; callers stop
            // tracking it, so release its per-VNI count here too.
            if let Some(mac) = mac_from_macip_key(&key) {
                runtime.originated_local_mac_counts.record_withdraw(
                    inst.id,
                    mac,
                    rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
                    key,
                );
            }
            debug!(?key, error = %e, "EVPN SVI: RIB withdraw target absent");
        }
        Ok(Err(e)) => {
            // Withdraw of an unknown key can race with a prior
            // failed inject; log at debug and let the next reconcile
            // pass converge.
            debug!(?key, error = %e, "EVPN SVI: RIB withdraw declined");
        }
        Err(_) => {
            runtime
                .metrics
                .record_evpn_local_origination_error("svi_withdraw");
            warn!(?key, "EVPN SVI: RIB withdraw reply dropped");
        }
    }
}

/// Build the synthetic Type 2 key for an SVI MAC. The shape mirrors
/// what `LocalMacOriginator` produces for kernel-learned MACs: the
/// instance's RD and Ethernet Tag, no host IP. Keeping the shapes aligned
/// means downstream consumers (peers, BMP) treat SVI MACs the same as any
/// other Type 2 entry.
fn svi_mac_key(inst: &EvpnInstance, mac: MacAddress) -> EvpnRouteKey {
    EvpnRouteKey::MacIp {
        rd: inst.rd,
        ethernet_tag: inst.ethernet_tag,
        mac,
        ip: None,
    }
}

/// Pull the MAC out of a [`EvpnRouteKey::MacIp`] for counter accounting.
fn mac_from_macip_key(key: &EvpnRouteKey) -> Option<MacAddress> {
    match key {
        EvpnRouteKey::MacIp { mac, .. } => Some(*mac),
        _ => None,
    }
}

/// On shutdown, withdraw every still-advertised SVI MAC so peer state
/// converges before the daemon exits.
async fn drain_to_withdraws(originated: &mut OriginatedSet, runtime: &SviRuntime) {
    for (vni, (key, _mac)) in std::mem::take(originated) {
        let Some(inst) = runtime.instances.get(vni) else {
            continue;
        };
        // Direct send + ack — apply_actions logging surface is reused
        // through withdraw_svi_mac, which owns the per-VNI counter
        // decrement on every successful withdraw (see the comment at
        // its call site). Calling `record_withdraw` again here would
        // double-decrement the per-instance count, same pattern that
        // bit `apply_report` pre-v0.18.0.
        withdraw_svi_mac(inst, key, runtime).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_evpn::{
        DataplaneReport, EvpnInstance, EvpnInstanceTable, InstanceDataplaneStatus,
    };
    use rustbgpd_rib::route::EvpnRibRoute;

    use crate::test_support::{evpn_instance, vni};

    fn instance(vni_val: u32, advertise_svi: bool) -> EvpnInstance {
        evpn_instance(
            65000,
            vni_val,
            vni_val,
            Some(format!("br{vni_val}")),
            advertise_svi,
        )
    }

    fn instance_table(advertise_svi: bool) -> Arc<EvpnInstanceTable> {
        let mut t = EvpnInstanceTable::new();
        t.insert(instance(100, advertise_svi)).unwrap();
        Arc::new(t)
    }

    fn empty_instance_table() -> Arc<EvpnInstanceTable> {
        Arc::new(EvpnInstanceTable::new())
    }

    fn report_with(vni_val: u32, state: InstanceState, mac: Option<MacAddress>) -> DataplaneReport {
        DataplaneReport {
            intent_generation: 0,
            reconcile_generation: 0,
            instance_status: vec![InstanceDataplaneStatus {
                vni: vni(vni_val),
                state,
                message: None,
                bridge_mac: mac,
                current_apply_failure_count: 0,
                latest_permanent_apply_error: None,
            }],
            applied: vec![],
            failed: vec![],
            current_apply_failures: std::collections::BTreeMap::new(),
            unscoped_apply_failures: rustbgpd_evpn::CurrentApplyFailureSummary::default(),
            bum_enforcement: vec![],
            ip_vrf_status: vec![],
            ip_vrf_definitions: std::sync::Arc::new(rustbgpd_evpn::ip_vrf::IpVrfTable::default()),
            ip_vrf_routes: Some(rustbgpd_evpn::ip_vrf::IpVrfRouteDump::default()),
            managed_netdevs: vec![],
            ip_vrf_installed_routes: std::collections::HashMap::new(),
            ip_vrf_install_drop_counts: std::collections::BTreeMap::new(),
            fdb_nexthops: rustbgpd_evpn::FdbNexthopDataplaneStatus::default(),
            fdb_nhg_drift_counters: rustbgpd_evpn::FdbNhgDriftCounters::default(),
            l3_adoption_counters: rustbgpd_evpn::L3AdoptionCounters::default(),
            single_active_counters: rustbgpd_evpn::SingleActiveCounters::default(),
            foreign_state_counters: rustbgpd_evpn::ForeignStateCounters::default(),
        }
    }

    fn drain_responder(
        mut rib_rx: mpsc::Receiver<RibUpdate>,
        captured: Arc<tokio::sync::Mutex<Vec<EvpnRibRoute>>>,
        withdraws: Arc<tokio::sync::Mutex<Vec<EvpnRouteKey>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::InjectEvpn {
                        route,
                        origin,
                        reply,
                    } => {
                        assert_eq!(
                            origin,
                            rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
                            "SVI originator must inject with NativeSvi origin"
                        );
                        captured.lock().await.push(route);
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { key, origin, reply } => {
                        assert_eq!(
                            origin,
                            rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
                            "SVI originator must withdraw with NativeSvi origin"
                        );
                        withdraws.lock().await.push(key);
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        })
    }

    async fn wait_for_withdraw(
        withdraws: &Arc<tokio::sync::Mutex<Vec<EvpnRouteKey>>>,
        expected: EvpnRouteKey,
        context: &str,
    ) {
        for _ in 0..50 {
            if withdraws.lock().await.contains(&expected) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let observed = withdraws.lock().await.clone();
        panic!("{context}: expected {expected:?}, observed {observed:?}");
    }

    async fn wait_for_inject(
        injects: &Arc<tokio::sync::Mutex<Vec<EvpnRibRoute>>>,
        context: &str,
    ) -> EvpnRouteKey {
        for _ in 0..50 {
            if let Some(route) = injects.lock().await.first() {
                return route.key();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let observed = injects.lock().await.len();
        panic!("{context}: expected an injected SVI MAC route, observed {observed}");
    }

    #[tokio::test]
    async fn runtime_model_remove_drains_originated_svi_mac() {
        let instances = instance_table(true);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let (report_tx, report_rx) = broadcast::channel::<DataplaneReport>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());
        let counts = OriginatedLocalMacCounts::default();
        let shutdown = CancellationToken::new();

        let handle = spawn(
            &instances,
            rib_tx,
            report_rx,
            BgpMetrics::new(),
            counts,
            shutdown,
        )
        .expect("SVI task should spawn");

        let svi_mac = MacAddress::new([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        report_tx
            .send(report_with(100, InstanceState::Ready, Some(svi_mac)))
            .unwrap();
        let key = wait_for_inject(&captured, "initial SVI MAC should originate").await;

        assert!(handle.replace_evpn_instances(empty_instance_table()));
        wait_for_withdraw(
            &withdraws,
            key,
            "runtime model removal should drain SVI MAC",
        )
        .await;
        handle.shutdown().await;
    }

    /// `(None, Ready+mac)` — first observation must originate exactly
    /// one Inject. The plan called this out as a regression target
    /// against the older "transition-based" pseudocode.
    #[tokio::test]
    async fn first_ready_with_mac_originates() {
        let instances = instance_table(true);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: OriginatedLocalMacCounts::default(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();

        let svi_mac = MacAddress::new([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
        apply_report(
            &report_with(100, InstanceState::Ready, Some(svi_mac)),
            &mut originated,
            &runtime,
        )
        .await;

        assert_eq!(originated.len(), 1, "expected one origination");
        let (_, mac) = originated.get(&vni(100)).unwrap();
        assert_eq!(*mac, svi_mac);
        assert_eq!(captured.lock().await.len(), 1, "exactly one Inject");
        assert!(withdraws.lock().await.is_empty());
    }

    /// ADR-0092 amendment H: a VLAN-aware bundle member originates its SVI
    /// MAC under its own Ethernet Tag, and the tracked key (used for the
    /// later withdraw) matches the injected route.
    #[tokio::test]
    async fn bundle_member_svi_mac_carries_member_tag() {
        let mut table = EvpnInstanceTable::new();
        table
            .insert(instance(100, true).with_ethernet_tag(rustbgpd_wire::EthernetTagId(10)))
            .unwrap();
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());
        let runtime = SviRuntime {
            instances: Arc::new(table),
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: OriginatedLocalMacCounts::default(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();
        let svi_mac = MacAddress::new([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
        apply_report(
            &report_with(100, InstanceState::Ready, Some(svi_mac)),
            &mut originated,
            &runtime,
        )
        .await;

        let injected = captured.lock().await;
        let [route] = injected.as_slice() else {
            panic!("expected one Inject, got {injected:?}");
        };
        let rustbgpd_wire::EvpnRoute::MacIp(macip) = &route.route else {
            panic!("expected Type 2, got {:?}", route.route);
        };
        assert_eq!(macip.ethernet_tag, rustbgpd_wire::EthernetTagId(10));
        assert_eq!(originated.get(&vni(100)).unwrap().0, route.key());
    }

    /// Bridge-MAC change must withdraw the old key and inject the new
    /// one — two RIB ops, in that order.
    #[tokio::test]
    async fn bridge_mac_change_withdraws_then_reoriginates() {
        let instances = instance_table(true);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: OriginatedLocalMacCounts::default(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();

        let mac_a = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0A]);
        let mac_b = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0B]);
        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac_a)),
            &mut originated,
            &runtime,
        )
        .await;
        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac_b)),
            &mut originated,
            &runtime,
        )
        .await;

        let injects = captured.lock().await;
        let withdraws = withdraws.lock().await;
        assert_eq!(injects.len(), 2, "two Injects: original + post-change");
        assert_eq!(withdraws.len(), 1, "one Withdraw for the old key");
    }

    /// Pre-v0.21.0 the (Some, Some) caller double-decremented the
    /// `originated_local_mac_counts` per-VNI counter — one inside
    /// `withdraw_svi_mac`, one in the caller. Regression-lock: after
    /// a bridge-MAC change the per-VNI count stays at exactly 1
    /// (the new MAC), not 0 and not 2.
    #[tokio::test]
    async fn bridge_mac_change_keeps_per_vni_count_at_one() {
        let instances = instance_table(true);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let counts = OriginatedLocalMacCounts::default();
        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: counts.clone(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();

        let mac_a = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0A]);
        let mac_b = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0B]);

        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac_a)),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(counts.count(vni(100)), 1, "first inject leaves count=1");

        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac_b)),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(
            counts.count(vni(100)),
            1,
            "bridge-MAC swap must leave the per-VNI count at 1"
        );
    }

    /// `Ready -> NotReady` (e.g. operator deletes the bridge) must
    /// withdraw the previously-originated SVI MAC.
    #[tokio::test]
    async fn ready_to_notready_withdraws() {
        let instances = instance_table(true);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: OriginatedLocalMacCounts::default(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();
        let mac = MacAddress::new([0x02, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac)),
            &mut originated,
            &runtime,
        )
        .await;
        apply_report(
            &report_with(100, InstanceState::NotReady, None),
            &mut originated,
            &runtime,
        )
        .await;

        assert!(originated.is_empty(), "originated set must be empty");
        assert_eq!(withdraws.lock().await.len(), 1);
    }

    /// `advertise_svi_mac = false` rows must be ignored even when the
    /// dataplane report carries a bridge MAC.
    #[tokio::test]
    async fn advertise_svi_mac_false_is_inert() {
        let instances = instance_table(false);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: OriginatedLocalMacCounts::default(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();

        apply_report(
            &report_with(100, InstanceState::Ready, Some(MacAddress::new([0xaa; 6]))),
            &mut originated,
            &runtime,
        )
        .await;

        assert!(originated.is_empty());
        assert!(captured.lock().await.is_empty());
    }

    /// Counter accounting: an Inject bumps the per-VNI counter; the
    /// matching Withdraw decrements it back to zero.
    #[tokio::test]
    async fn counter_round_trips_through_inject_and_withdraw() {
        let instances = instance_table(true);
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let counts = OriginatedLocalMacCounts::default();
        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: counts.clone(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();
        let mac = MacAddress::new([0x02, 0x12, 0x34, 0x56, 0x78, 0x9a]);

        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac)),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(counts.count(vni(100)), 1, "counter must reflect the Inject");

        apply_report(
            &report_with(100, InstanceState::NotReady, None),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(counts.count(vni(100)), 0, "counter must clear on Withdraw");
    }

    /// When the RIB answers an SVI withdraw with `NotFound` (the route is
    /// already absent), the SVI task stops tracking it and must also release
    /// its per-VNI count so `rbgp evpn instances` does not leak +1.
    #[tokio::test]
    async fn counter_clears_when_svi_withdraw_returns_not_found() {
        let instances = instance_table(true);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let _responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::InjectEvpn { origin, reply, .. } => {
                        assert_eq!(origin, rustbgpd_rib::LocalEvpnOrigin::NativeSvi);
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { key, origin, reply } => {
                        assert_eq!(origin, rustbgpd_rib::LocalEvpnOrigin::NativeSvi);
                        let _ = reply.send(Err(rustbgpd_rib::RibCommandError::not_found(format!(
                            "EVPN route {key:?} not found"
                        ))));
                    }
                    _ => {}
                }
            }
        });

        let counts = OriginatedLocalMacCounts::default();
        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: counts.clone(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();
        let mac = MacAddress::new([0x02, 0x12, 0x34, 0x56, 0x78, 0x9b]);

        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac)),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(counts.count(vni(100)), 1, "counter must reflect the Inject");

        apply_report(
            &report_with(100, InstanceState::NotReady, None),
            &mut originated,
            &runtime,
        )
        .await;
        assert!(
            originated.is_empty(),
            "originated set must clear on NotReady"
        );
        assert_eq!(
            counts.count(vni(100)),
            0,
            "counter must clear when SVI withdraw receives NotFound"
        );

        // Also cover a bridge-MAC swap whose old-key withdraw gets NotFound:
        // count must stay 1 (only the new MAC), not leak to 2.
        let mac_a = MacAddress::new([0x02, 0x12, 0x34, 0x56, 0x78, 0x9c]);
        let mac_b = MacAddress::new([0x02, 0x12, 0x34, 0x56, 0x78, 0x9d]);
        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac_a)),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(counts.count(vni(100)), 1);
        apply_report(
            &report_with(100, InstanceState::Ready, Some(mac_b)),
            &mut originated,
            &runtime,
        )
        .await;
        assert_eq!(
            counts.count(vni(100)),
            1,
            "bridge-MAC swap with NotFound on old withdraw must leave count at 1"
        );
    }

    /// ADR-0056: when the bridge MAC is listed in
    /// `[[evpn_instances]].sticky_macs`, the originated SVI Type 2
    /// must carry the RFC 7432 §15.4 MAC Mobility extended community
    /// with `sticky=true`. Without this, the ADR's "operators can
    /// mark the SVI MAC sticky via `sticky_macs`" guarantee is a lie.
    #[tokio::test]
    async fn sticky_macs_marks_originated_svi_mac() {
        use std::collections::BTreeSet;

        use rustbgpd_wire::PathAttribute;

        let svi_mac = MacAddress::new([0x02, 0xab, 0xcd, 0xef, 0x00, 0x01]);
        // Single instance with advertise_svi_mac=true AND the bridge
        // MAC pinned sticky.
        let inst = instance(100, true).with_sticky_macs(BTreeSet::from([svi_mac]));
        let mut t = EvpnInstanceTable::new();
        t.insert(inst).unwrap();
        let instances = Arc::new(t);

        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let _responder = drain_responder(rib_rx, captured.clone(), withdraws.clone());

        let runtime = SviRuntime {
            instances,
            rib_tx,
            metrics: BgpMetrics::new(),
            originated_local_mac_counts: OriginatedLocalMacCounts::default(),
            shutdown: CancellationToken::new(),
        };
        let mut originated = OriginatedSet::new();

        apply_report(
            &report_with(100, InstanceState::Ready, Some(svi_mac)),
            &mut originated,
            &runtime,
        )
        .await;

        let injects = captured.lock().await;
        let route = injects.first().expect("Inject must fire on first Ready");
        let extcomms = route
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::ExtendedCommunities(v) => Some(v),
                _ => None,
            })
            .expect("originated SVI route must carry ExtendedCommunities");
        crate::test_support::assert_wire_vxlan_encapsulation(route);
        let mobility = extcomms
            .iter()
            .find_map(|ec| ec.as_mac_mobility())
            .expect("sticky SVI MAC must emit a MAC Mobility extcomm");
        assert!(
            mobility.0,
            "sticky_macs entry must propagate to MAC Mobility sticky bit"
        );
        assert_eq!(mobility.1, 0, "no contender — seq must stay at 0");
    }

    async fn query_local_evpn_keys(rib_tx: &mpsc::Sender<RibUpdate>) -> Vec<EvpnRouteKey> {
        let (reply_tx, reply_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryEvpnRoutes {
                filter: None,
                reply: reply_tx,
            })
            .await
            .expect("RIB channel open");
        reply_rx
            .await
            .expect("RIB query reply")
            .into_iter()
            .map(|r| r.key())
            .collect()
    }

    async fn wait_for_rib_key_presence(
        rib_tx: &mpsc::Sender<RibUpdate>,
        key: EvpnRouteKey,
        want_present: bool,
        context: &str,
    ) {
        for _ in 0..100 {
            let present = query_local_evpn_keys(rib_tx).await.contains(&key);
            if present == want_present {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let observed = query_local_evpn_keys(rib_tx).await;
        panic!("{context}: want_present={want_present} for {key:?}, observed={observed:?}");
    }

    async fn wait_for_count(
        counts: &OriginatedLocalMacCounts,
        vni_id: EvpnInstanceId,
        want: u64,
        context: &str,
    ) {
        for _ in 0..100 {
            if counts.count(vni_id) == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "{context}: want count={want}, observed={}",
            counts.count(vni_id)
        );
    }

    async fn send_api_inject(
        rib_tx: &mpsc::Sender<RibUpdate>,
        inst: &EvpnInstance,
        mac: MacAddress,
    ) -> Result<(), rustbgpd_rib::RibCommandError> {
        let key = svi_mac_key(inst, mac);
        let route = build_originated_route(
            inst,
            mac,
            None,
            false,
            key,
            rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        );
        let (reply_tx, reply_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::InjectEvpn {
                route,
                origin: rustbgpd_rib::LocalEvpnOrigin::Api,
                reply: reply_tx,
            })
            .await
            .expect("RIB channel open");
        reply_rx.await.expect("RIB reply")
    }

    async fn send_api_withdraw(
        rib_tx: &mpsc::Sender<RibUpdate>,
        key: EvpnRouteKey,
    ) -> Result<(), rustbgpd_rib::RibCommandError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::WithdrawEvpn {
                key,
                origin: rustbgpd_rib::LocalEvpnOrigin::Api,
                reply: reply_tx,
            })
            .await
            .expect("RIB channel open");
        reply_rx.await.expect("RIB reply")
    }

    /// Real-kernel handoff race (Q5a — host learned M, then bridge takes M):
    /// originator advertises M, SVI advertises M (last writer -> `NativeSvi`),
    /// then originator handles the kernel `DELNEIGH` and withdraws M (`Native`).
    /// The RIB returns `NotFound` to the originator and preserves the SVI
    /// gateway route, API writes stay blocked, and the per-VNI count stays 1
    /// until SVI withdraws (when it drops to 0).
    #[tokio::test]
    async fn shared_route_host_to_svi_handoff_preserves_svi_gateway_route() {
        let instances = instance_table(true);
        let inst = instances.get(vni(100)).unwrap().clone();
        let metrics = BgpMetrics::new();
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
        let (_query_tx, query_rx) = mpsc::channel::<RibUpdate>(8);
        let rib_task = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone()).run(),
        );

        let (report_tx, report_rx) = broadcast::channel::<DataplaneReport>(16);
        let (local_mac_tx, local_mac_rx) = mpsc::channel(16);
        let counts = OriginatedLocalMacCounts::default();
        let shutdown = CancellationToken::new();

        let svi_handle = spawn(
            &instances,
            rib_tx.clone(),
            report_rx,
            metrics.clone(),
            counts.clone(),
            shutdown.clone(),
        )
        .expect("SVI task spawns");
        let orig_handle = crate::evpn_originator::spawn(
            crate::evpn_originator::OriginatorConfig {
                poll_interval: Duration::from_millis(50),
            },
            &instances,
            rib_tx.clone(),
            Some(local_mac_rx),
            metrics,
            counts.clone(),
            shutdown.clone(),
            Arc::new(BTreeMap::new()),
        )
        .expect("originator task spawns");

        let shared_mac = MacAddress::new([0x02, 0x77, 0x00, 0x00, 0x00, 0x01]);
        let shared_key = svi_mac_key(&inst, shared_mac);

        // 1. Host learns shared_mac on port -> originator advertises (Native).
        local_mac_tx
            .send(rustbgpd_evpn::LocalMacObservation::Learned {
                vni: vni(100),
                mac: shared_mac,
                ifindex: 4,
            })
            .await
            .unwrap();
        wait_for_rib_key_presence(&rib_tx, shared_key, true, "originator injects host MAC").await;
        wait_for_count(&counts, vni(100), 1, "after originator inject").await;

        // 2. Bridge takes shared_mac -> SVI advertises (NativeSvi becomes owner).
        report_tx
            .send(report_with(100, InstanceState::Ready, Some(shared_mac)))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(counts.count(vni(100)), 1);
        assert!(matches!(
            send_api_inject(&rib_tx, &inst, shared_mac).await,
            Err(rustbgpd_rib::RibCommandError::PreconditionFailed(_))
        ));
        assert!(matches!(
            send_api_withdraw(&rib_tx, shared_key).await,
            Err(rustbgpd_rib::RibCommandError::PreconditionFailed(_))
        ));

        // 3. Originator processes kernel DELNEIGH and withdraws (Native != NativeSvi).
        //    RIB must return NotFound and keep SVI's gateway route + count == 1.
        local_mac_tx
            .send(rustbgpd_evpn::LocalMacObservation::Aged {
                vni: vni(100),
                mac: shared_mac,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let keys_after = query_local_evpn_keys(&rib_tx).await;
        assert!(
            keys_after.contains(&shared_key),
            "originator withdraw must not delete SVI-owned gateway route; keys={keys_after:?}"
        );
        assert_eq!(
            counts.count(vni(100)),
            1,
            "per-VNI count must stay 1 for the surviving SVI route"
        );
        assert!(matches!(
            send_api_withdraw(&rib_tx, shared_key).await,
            Err(rustbgpd_rib::RibCommandError::PreconditionFailed(_))
        ));

        // 4. SVI later withdraws -> route removed cleanly, count drops to 0, API unblocked.
        report_tx
            .send(report_with(100, InstanceState::NotReady, None))
            .unwrap();
        wait_for_rib_key_presence(&rib_tx, shared_key, false, "SVI withdraws gateway MAC").await;
        wait_for_count(&counts, vni(100), 0, "after SVI withdraw").await;
        assert_eq!(send_api_inject(&rib_tx, &inst, shared_mac).await, Ok(()));
        assert_eq!(send_api_withdraw(&rib_tx, shared_key).await, Ok(()));

        drop(local_mac_tx);
        drop(report_tx);
        svi_handle.shutdown().await;
        orig_handle.shutdown().await;
        drop(rib_tx);
        let _ = rib_task.await;
    }

    /// Real-kernel handoff race (Q5b — bridge gives up M, then host uses M):
    /// SVI advertises M, host learns M on port (last writer -> `Native`), then
    /// coalesced `DataplaneReport` causes SVI to withdraw M (`NativeSvi`).
    /// The RIB returns `NotFound` to SVI and preserves the host route, per-VNI
    /// count stays accurate for both `shared_mac` and `new_svi_mac`, and drops
    /// when the host ages out.
    #[tokio::test]
    async fn shared_route_svi_to_host_handoff_preserves_local_originator_route() {
        let instances = instance_table(true);
        let inst = instances.get(vni(100)).unwrap().clone();
        let metrics = BgpMetrics::new();
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
        let (_query_tx, query_rx) = mpsc::channel::<RibUpdate>(8);
        let rib_task = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone()).run(),
        );

        let (report_tx, report_rx) = broadcast::channel::<DataplaneReport>(16);
        let (local_mac_tx, local_mac_rx) = mpsc::channel(16);
        let counts = OriginatedLocalMacCounts::default();
        let shutdown = CancellationToken::new();

        let svi_handle = spawn(
            &instances,
            rib_tx.clone(),
            report_rx,
            metrics.clone(),
            counts.clone(),
            shutdown.clone(),
        )
        .expect("SVI task spawns");
        let orig_handle = crate::evpn_originator::spawn(
            crate::evpn_originator::OriginatorConfig {
                poll_interval: Duration::from_millis(50),
            },
            &instances,
            rib_tx.clone(),
            Some(local_mac_rx),
            metrics,
            counts.clone(),
            shutdown.clone(),
            Arc::new(BTreeMap::new()),
        )
        .expect("originator task spawns");

        let shared_mac = MacAddress::new([0x02, 0x77, 0x00, 0x00, 0x00, 0x01]);
        let new_svi_mac = MacAddress::new([0x02, 0xbb, 0x00, 0x00, 0x00, 0x99]);
        let shared_key = svi_mac_key(&inst, shared_mac);
        let new_svi_key = svi_mac_key(&inst, new_svi_mac);

        // 1. SVI advertises shared_mac (NativeSvi).
        report_tx
            .send(report_with(100, InstanceState::Ready, Some(shared_mac)))
            .unwrap();
        wait_for_rib_key_presence(&rib_tx, shared_key, true, "SVI injects gateway MAC").await;
        wait_for_count(&counts, vni(100), 1, "after SVI inject").await;

        // 2. Host starts using shared_mac on port -> originator advertises (Native becomes owner).
        local_mac_tx
            .send(rustbgpd_evpn::LocalMacObservation::Learned {
                vni: vni(100),
                mac: shared_mac,
                ifindex: 4,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(counts.count(vni(100)), 1);
        assert!(matches!(
            send_api_inject(&rib_tx, &inst, shared_mac).await,
            Err(rustbgpd_rib::RibCommandError::PreconditionFailed(_))
        ));

        // 3. Delayed DataplaneReport arrives with new_svi_mac -> SVI withdraws shared_mac
        //    (NativeSvi != Native -> NotFound) and injects new_svi_mac.
        report_tx
            .send(report_with(100, InstanceState::Ready, Some(new_svi_mac)))
            .unwrap();
        wait_for_rib_key_presence(&rib_tx, new_svi_key, true, "SVI injects new bridge MAC").await;
        let keys_after = query_local_evpn_keys(&rib_tx).await;
        assert!(
            keys_after.contains(&shared_key),
            "SVI withdraw must not delete originator-owned host route; keys={keys_after:?}"
        );
        assert_eq!(
            counts.count(vni(100)),
            2,
            "per-VNI count must reflect both surviving host MAC and new SVI MAC"
        );
        assert!(matches!(
            send_api_withdraw(&rib_tx, shared_key).await,
            Err(rustbgpd_rib::RibCommandError::PreconditionFailed(_))
        ));

        // 4. Host ages out -> shared_key removed, count drops to 1 (new_svi_mac only).
        local_mac_tx
            .send(rustbgpd_evpn::LocalMacObservation::Aged {
                vni: vni(100),
                mac: shared_mac,
            })
            .await
            .unwrap();
        wait_for_rib_key_presence(&rib_tx, shared_key, false, "originator withdraws host MAC")
            .await;
        wait_for_count(&counts, vni(100), 1, "after originator withdraw").await;

        // 5. SVI withdraws new_svi_mac -> count drops to 0.
        report_tx
            .send(report_with(100, InstanceState::NotReady, None))
            .unwrap();
        wait_for_rib_key_presence(&rib_tx, new_svi_key, false, "SVI withdraws new bridge MAC")
            .await;
        wait_for_count(&counts, vni(100), 0, "after final SVI withdraw").await;

        drop(local_mac_tx);
        drop(report_tx);
        svi_handle.shutdown().await;
        orig_handle.shutdown().await;
        drop(rib_tx);
        let _ = rib_task.await;
    }

    /// Remaining two orders with both real tasks + real RIB + API in between:
    /// when the last writer withdraws first, the RIB removes the route; once
    /// the displaced earlier task's withdraw also arrives (receiving `NotFound`),
    /// the per-VNI count returns cleanly to 0 and API ownership is unblocked.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "single end-to-end test covering both last-writer-withdraws-first orders with real tasks and API"
    )]
    async fn shared_route_last_writer_withdraws_first_both_orders_clear_count_and_unblock_api() {
        for svi_second in [true, false] {
            let instances = instance_table(true);
            let inst = instances.get(vni(100)).unwrap().clone();
            let metrics = BgpMetrics::new();
            let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
            let (_query_tx, query_rx) = mpsc::channel::<RibUpdate>(8);
            let rib_task = tokio::spawn(
                rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone()).run(),
            );

            let (report_tx, report_rx) = broadcast::channel::<DataplaneReport>(16);
            let (local_mac_tx, local_mac_rx) = mpsc::channel(16);
            let counts = OriginatedLocalMacCounts::default();
            let shutdown = CancellationToken::new();

            let svi_handle = spawn(
                &instances,
                rib_tx.clone(),
                report_rx,
                metrics.clone(),
                counts.clone(),
                shutdown.clone(),
            )
            .expect("SVI task spawns");
            let orig_handle = crate::evpn_originator::spawn(
                crate::evpn_originator::OriginatorConfig {
                    poll_interval: Duration::from_millis(50),
                },
                &instances,
                rib_tx.clone(),
                Some(local_mac_rx),
                metrics,
                counts.clone(),
                shutdown.clone(),
                Arc::new(BTreeMap::new()),
            )
            .expect("originator task spawns");

            let shared_mac = MacAddress::new([0x02, 0x77, 0x00, 0x00, 0x00, 0x02]);
            let shared_key = svi_mac_key(&inst, shared_mac);

            if svi_second {
                // Advertise: Originator -> SVI. Withdraw: SVI -> Originator.
                local_mac_tx
                    .send(rustbgpd_evpn::LocalMacObservation::Learned {
                        vni: vni(100),
                        mac: shared_mac,
                        ifindex: 4,
                    })
                    .await
                    .unwrap();
                wait_for_rib_key_presence(&rib_tx, shared_key, true, "orig first").await;
                report_tx
                    .send(report_with(100, InstanceState::Ready, Some(shared_mac)))
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(counts.count(vni(100)), 1);

                // Last writer (SVI) withdraws first -> removes RIB route.
                report_tx
                    .send(report_with(100, InstanceState::NotReady, None))
                    .unwrap();
                wait_for_rib_key_presence(&rib_tx, shared_key, false, "SVI withdraws as owner")
                    .await;
                // API can now inject because no daemon task owns the RIB key.
                assert_eq!(send_api_inject(&rib_tx, &inst, shared_mac).await, Ok(()));
                // Displaced originator withdraws -> NotFound (API route untouched!), count -> 0.
                local_mac_tx
                    .send(rustbgpd_evpn::LocalMacObservation::Aged {
                        vni: vni(100),
                        mac: shared_mac,
                    })
                    .await
                    .unwrap();
                wait_for_count(&counts, vni(100), 0, "orig NotFound clears count").await;
                assert!(
                    query_local_evpn_keys(&rib_tx).await.contains(&shared_key),
                    "originator withdraw must not touch API-owned route"
                );
                assert_eq!(send_api_withdraw(&rib_tx, shared_key).await, Ok(()));
            } else {
                // Advertise: SVI -> Originator. Withdraw: Originator -> SVI.
                report_tx
                    .send(report_with(100, InstanceState::Ready, Some(shared_mac)))
                    .unwrap();
                wait_for_rib_key_presence(&rib_tx, shared_key, true, "SVI first").await;
                local_mac_tx
                    .send(rustbgpd_evpn::LocalMacObservation::Learned {
                        vni: vni(100),
                        mac: shared_mac,
                        ifindex: 4,
                    })
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(counts.count(vni(100)), 1);

                // Last writer (Originator) withdraws first -> removes RIB route.
                local_mac_tx
                    .send(rustbgpd_evpn::LocalMacObservation::Aged {
                        vni: vni(100),
                        mac: shared_mac,
                    })
                    .await
                    .unwrap();
                wait_for_rib_key_presence(&rib_tx, shared_key, false, "orig withdraws as owner")
                    .await;
                // API can now inject; SVI's subsequent withdraw gets NotFound without
                // disturbing the API route and clears the per-VNI count to 0.
                assert_eq!(send_api_inject(&rib_tx, &inst, shared_mac).await, Ok(()));
                report_tx
                    .send(report_with(100, InstanceState::NotReady, None))
                    .unwrap();
                wait_for_count(&counts, vni(100), 0, "SVI NotFound clears count").await;
                assert!(
                    query_local_evpn_keys(&rib_tx).await.contains(&shared_key),
                    "SVI withdraw must not touch API-owned route"
                );
                assert_eq!(send_api_withdraw(&rib_tx, shared_key).await, Ok(()));
            }

            drop(local_mac_tx);
            drop(report_tx);
            svi_handle.shutdown().await;
            orig_handle.shutdown().await;
            drop(rib_tx);
            let _ = rib_task.await;
        }
    }
}
