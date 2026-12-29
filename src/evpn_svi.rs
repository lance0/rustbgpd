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
//! want = bridge_mac
//! ```
//!
//! The dataplane reports a MAC only while the bridge and VXLAN binding works.
//! The state is not consulted: an instance that is `NotReady` only because a
//! CE port floods against its role still routes, and keeps its SVI MAC.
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

use rustbgpd_evpn::{DataplaneReport, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, MacAddress};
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
    #[cfg(test)]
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
    // A report can precede or trail the model change on the other watch.
    // Neither inject nor withdraw a MAC using another binding's probe.
    let same_table = Arc::ptr_eq(&report.instance_definitions, &runtime.instances);
    for status in &report.instance_status {
        let Some(inst) = runtime.instances.get(status.vni) else {
            continue;
        };
        if !inst.advertise_svi_mac
            || (!same_table && report.instance_definitions.get(status.vni) != Some(inst))
        {
            continue;
        }

        let want = status.bridge_mac;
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
    // bridge's own MAC). The sticky bit (RFC 7432 §15.2) is set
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

/// Withdraw a previously-injected SVI MAC route and lower the per-VNI
/// count.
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
        // `NotFound` means the route is already absent. Callers stop
        // tracking it either way, so the count goes down in both cases;
        // callers must not call `record_withdraw` themselves.
        Ok(result @ (Ok(()) | Err(rustbgpd_rib::RibCommandError::NotFound(_)))) => {
            if let Some(mac) = mac_from_macip_key(&key) {
                runtime.originated_local_mac_counts.record_withdraw(
                    inst.id,
                    mac,
                    rustbgpd_rib::LocalEvpnOrigin::NativeSvi,
                    key,
                );
            }
            match result {
                Ok(()) => {
                    runtime
                        .metrics
                        .record_evpn_local_origination("svi_withdraw");
                    debug!(vni = inst.id.as_u32(), "withdrew SVI MAC");
                }
                Err(e) => debug!(?key, error = %e, "EVPN SVI: RIB withdraw target absent"),
            }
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
        DataplaneReport, EvpnInstance, EvpnInstanceTable, InstanceDataplaneStatus, InstanceState,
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
            instance_definitions: instance_table(true),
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
        // The same VNI under its old Ethernet Tag must not originate a
        // route under the new tag, or withdraw a new route on a late loss.
        let mut ready = report_with(100, InstanceState::Ready, Some(svi_mac));
        apply_report(&ready, &mut originated, &runtime).await;
        assert!(originated.is_empty());
        assert!(captured.lock().await.is_empty());
        ready.instance_definitions = Arc::clone(&runtime.instances);
        apply_report(&ready, &mut originated, &runtime).await;
        let stale_loss = report_with(100, InstanceState::NotReady, None);
        apply_report(&stale_loss, &mut originated, &runtime).await;
        assert!(withdraws.lock().await.is_empty());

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
        // Flooding against the role is no reason to withdraw the gateway.
        apply_report(
            &report_with(100, InstanceState::NotReady, Some(mac)),
            &mut originated,
            &runtime,
        )
        .await;
        assert!(withdraws.lock().await.is_empty());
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

        let mut ready = report_with(100, InstanceState::Ready, Some(MacAddress::new([0xaa; 6])));
        ready.instance_definitions = Arc::clone(&runtime.instances);
        apply_report(&ready, &mut originated, &runtime).await;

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
    /// must carry the RFC 7432 §15.2 MAC Mobility extended community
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

        let mut ready = report_with(100, InstanceState::Ready, Some(svi_mac));
        ready.instance_definitions = Arc::clone(&runtime.instances);
        apply_report(&ready, &mut originated, &runtime).await;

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

    /// ESI on the host's routes in the shared-route tests. The SVI's routes
    /// carry the zero ESI, so a query shows whose route the RIB holds.
    const HOST_ESI: rustbgpd_wire::EthernetSegmentIdentifier =
        rustbgpd_wire::EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    const SVI_ESI: rustbgpd_wire::EthernetSegmentIdentifier =
        rustbgpd_wire::EthernetSegmentIdentifier::ZERO;

    /// The real SVI task, local-MAC originator and RIB manager, wired as in
    /// the daemon.
    struct SharedRoute {
        inst: EvpnInstance,
        mac: MacAddress,
        rib_tx: mpsc::Sender<RibUpdate>,
        report_tx: broadcast::Sender<DataplaneReport>,
        local_mac_tx: mpsc::Sender<rustbgpd_evpn::LocalMacObservation>,
        metrics: BgpMetrics,
        counts: OriginatedLocalMacCounts,
        svi: EvpnSviHandle,
        originator: crate::evpn_originator::EvpnOriginatorHandle,
        _query_tx: mpsc::Sender<RibUpdate>,
    }

    impl SharedRoute {
        fn start() -> Self {
            let instances = instance_table(true);
            let metrics = BgpMetrics::new();
            let (rib_tx, rib_rx) = mpsc::channel(64);
            let (query_tx, query_rx) = mpsc::channel(8);
            tokio::spawn(
                rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone()).run(),
            );
            let (report_tx, report_rx) = broadcast::channel(16);
            let (local_mac_tx, local_mac_rx) = mpsc::channel(16);
            let counts = OriginatedLocalMacCounts::default();
            let shutdown = CancellationToken::new();
            let svi = spawn(
                &instances,
                rib_tx.clone(),
                report_rx,
                metrics.clone(),
                counts.clone(),
                shutdown.clone(),
            )
            .expect("SVI task spawns");
            let originator = start_host(&instances, &rib_tx, local_mac_rx, &metrics, &counts);
            Self {
                inst: instances.get(vni(100)).unwrap().clone(),
                mac: MacAddress::new([0x02, 0x77, 0, 0, 0, 1]),
                rib_tx,
                report_tx,
                local_mac_tx,
                metrics,
                counts,
                svi,
                originator,
                _query_tx: query_tx,
            }
        }

        async fn host_learned(&self) {
            let learned = rustbgpd_evpn::LocalMacObservation::Learned {
                vni: vni(100),
                mac: self.mac,
                ifindex: 4,
            };
            self.local_mac_tx.send(learned).await.unwrap();
        }

        async fn host_aged(&self) {
            let aged = rustbgpd_evpn::LocalMacObservation::Aged {
                vni: vni(100),
                mac: self.mac,
            };
            self.local_mac_tx.send(aged).await.unwrap();
        }

        fn bridge_has(&self, mac: MacAddress) {
            self.report_tx
                .send(report_with(100, InstanceState::Ready, Some(mac)))
                .unwrap();
        }

        fn bridge_down(&self) {
            self.report_tx
                .send(report_with(100, InstanceState::NotReady, None))
                .unwrap();
        }

        /// Sum of one counter family, for one `action` or all of them.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a small event counter"
        )]
        fn counter(&self, family: &str, action: Option<&str>) -> u64 {
            self.metrics
                .registry()
                .gather()
                .iter()
                .filter(|f| f.name().ends_with(family))
                .flat_map(prometheus::proto::MetricFamily::get_metric)
                .filter(|m| {
                    action.is_none_or(|want| m.get_label().iter().any(|l| l.value() == want))
                })
                .map(|m| m.get_counter().get_value() as u64)
                .sum()
        }

        /// Wait until a task has seen the RIB's `Ok` for `action` exactly
        /// `want` times. The task updates its count in the same step.
        async fn wait_for(&self, action: &str, want: u64) {
            let family = "evpn_local_originations_total";
            tokio::time::timeout(Duration::from_secs(20), async {
                while self.counter(family, Some(action)) < want {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {action} = {want}"));
            assert_eq!(self.counter(family, Some(action)), want, "{action}");
        }

        /// Assert whose route the RIB holds at the shared key (by ESI), the
        /// per-VNI count, and that the API is refused exactly while a daemon
        /// route is there.
        async fn assert_state(
            &self,
            esi: Option<rustbgpd_wire::EthernetSegmentIdentifier>,
            count: u64,
            context: &str,
        ) {
            let key = svi_mac_key(&self.inst, self.mac);
            let (reply, reply_rx) = oneshot::channel();
            self.rib_tx
                .send(RibUpdate::QueryEvpnRoutes {
                    filter: None,
                    reply,
                })
                .await
                .unwrap();
            let held = reply_rx.await.unwrap().into_iter().find_map(|route| {
                let found = route.key() == key;
                match route.route {
                    rustbgpd_wire::EvpnRoute::MacIp(mac_ip) if found => Some(mac_ip.esi),
                    _ => None,
                }
            });
            assert_eq!(held, esi, "route holder: {context}");
            assert_eq!(self.counts.count(vni(100)), count, "count: {context}");

            let origin = rustbgpd_rib::LocalEvpnOrigin::Api;
            let route = build_originated_route(&self.inst, self.mac, None, false, key, SVI_ESI);
            let (reply, add_rx) = oneshot::channel();
            self.rib_tx
                .send(RibUpdate::InjectEvpn {
                    route,
                    origin,
                    reply,
                })
                .await
                .unwrap();
            let (reply, delete_rx) = oneshot::channel();
            self.rib_tx
                .send(RibUpdate::WithdrawEvpn { key, origin, reply })
                .await
                .unwrap();
            for result in [add_rx.await.unwrap(), delete_rx.await.unwrap()] {
                if esi.is_some() {
                    assert!(
                        matches!(
                            result,
                            Err(rustbgpd_rib::RibCommandError::PreconditionFailed(_))
                        ),
                        "API must be refused: {context}: {result:?}"
                    );
                } else {
                    assert_eq!(result, Ok(()), "API must be allowed: {context}");
                }
            }
        }

        async fn finish(self) {
            assert_eq!(
                self.counter("evpn_local_origination_errors_total", None),
                0,
                "a handoff must not count as a failed origination"
            );
            self.svi.shutdown().await;
            self.originator.shutdown().await;
        }
    }

    fn start_host(
        instances: &Arc<EvpnInstanceTable>,
        rib: &mpsc::Sender<RibUpdate>,
        observations: mpsc::Receiver<rustbgpd_evpn::LocalMacObservation>,
        metrics: &BgpMetrics,
        counts: &OriginatedLocalMacCounts,
    ) -> crate::evpn_originator::EvpnOriginatorHandle {
        crate::evpn_originator::spawn(
            crate::evpn_originator::OriginatorConfig {
                poll_interval: Duration::from_millis(50),
            },
            instances,
            rib.clone(),
            Some(observations),
            metrics.clone(),
            counts.clone(),
            CancellationToken::new(),
            Arc::new(BTreeMap::from([(vni(100), HOST_ESI)])),
        )
        .unwrap()
    }

    fn changed_vtep(address: &str) -> Arc<EvpnInstanceTable> {
        let mut inst = instance(100, true);
        inst.local_vtep_ip = address.parse().unwrap();
        let mut table = EvpnInstanceTable::new();
        table.insert(inst).unwrap();
        Arc::new(table)
    }

    impl SharedRoute {
        async fn move_host(&self, model: &Arc<EvpnInstanceTable>, injects: u64) {
            assert!(self.originator.replace_runtime_model(
                model.clone(),
                Arc::new(BTreeMap::from([(vni(100), HOST_ESI)])),
                Arc::default(),
            ));
            self.wait_for("inject", injects).await;
        }

        async fn assert_host_sequence(&self, model: &EvpnInstanceTable, expected: Option<u32>) {
            let (reply, rows) = oneshot::channel();
            self.rib_tx
                .send(RibUpdate::QueryEvpnRoutes {
                    filter: None,
                    reply,
                })
                .await
                .unwrap();
            let host = rows.await.unwrap().into_iter().find(|row| {
                matches!(&row.route, rustbgpd_wire::EvpnRoute::MacIp(m) if m.esi == HOST_ESI && m.mac == self.mac)
            }).expect("host must be advertised");
            assert_eq!(host.next_hop, model.get(vni(100)).unwrap().local_vtep_ip);
            let mobility = host.attributes.iter().find_map(|attr| match attr {
                rustbgpd_wire::PathAttribute::ExtendedCommunities(values) => {
                    values.iter().find_map(|ec| ec.as_mac_mobility())
                }
                _ => None,
            });
            assert_eq!(mobility, expected.map(|seq| (false, seq)));
        }
    }

    async fn shared_vtep_change(host_first: bool) {
        let t = SharedRoute::start();
        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.bridge_has(t.mac);
        t.wait_for("svi_inject", 1).await;
        let model = changed_vtep("10.0.0.77");
        if host_first {
            t.move_host(&model, 2).await;
        }
        assert!(t.svi.replace_evpn_instances(model.clone()));
        t.wait_for("svi_withdraw", 1).await;
        if !host_first {
            t.move_host(&model, 2).await;
        }
        t.assert_host_sequence(&model, None).await;
        t.finish().await;
    }

    #[tokio::test]
    async fn shared_route_vtep_host_first_is_not_a_move() {
        shared_vtep_change(true).await;
    }

    #[tokio::test]
    async fn shared_route_vtep_gateway_first_is_not_a_move() {
        shared_vtep_change(false).await;
    }

    #[tokio::test]
    async fn shared_route_vtep_restart_and_second_change_before_gateway_catches_up() {
        let mut t = SharedRoute::start();
        t.bridge_has(t.mac);
        t.wait_for("svi_inject", 1).await;
        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.originator.shutdown().await;
        let first = changed_vtep("10.0.0.77");
        let (tx, rx) = mpsc::channel(16);
        t.local_mac_tx = tx;
        t.originator = start_host(&first, &t.rib_tx, rx, &t.metrics, &t.counts);
        t.host_learned().await;
        t.wait_for("inject", 2).await;
        t.assert_host_sequence(&first, None).await;
        let second = changed_vtep("10.0.0.78");
        t.move_host(&second, 3).await;
        assert!(t.svi.replace_evpn_instances(second.clone()));
        t.wait_for("svi_withdraw", 1).await;
        t.assert_host_sequence(&second, None).await;
        t.finish().await;
    }

    #[tokio::test]
    async fn shared_route_vtep_other_site_injected_by_api_still_counts() {
        let t = SharedRoute::start();
        let mut other = t.inst.clone();
        other.rd = instance(200, true).rd;
        other.local_vtep_ip = "10.0.0.99".parse().unwrap();
        let route = build_originated_route(
            &other,
            t.mac,
            None,
            false,
            svi_mac_key(&other, t.mac),
            SVI_ESI,
        );
        let (reply, added) = oneshot::channel();
        t.rib_tx
            .send(RibUpdate::InjectEvpn {
                route,
                origin: rustbgpd_rib::LocalEvpnOrigin::Api,
                reply,
            })
            .await
            .unwrap();
        added.await.unwrap().unwrap();
        let model = changed_vtep("10.0.0.77");
        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.move_host(&model, 2).await;
        t.assert_host_sequence(&model, Some(1)).await;
        t.finish().await;
    }

    /// A host's MAC moves onto the bridge: the originator's late withdraw
    /// must leave the SVI's route in place.
    #[tokio::test]
    async fn shared_route_host_to_svi_handoff_keeps_svi_route() {
        let t = SharedRoute::start();
        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.assert_state(Some(HOST_ESI), 1, "host learned").await;

        t.bridge_has(t.mac);
        t.wait_for("svi_inject", 1).await;
        t.assert_state(Some(SVI_ESI), 1, "bridge took the MAC")
            .await;

        t.host_aged().await;
        t.wait_for("withdraw", 1).await;
        t.assert_state(Some(SVI_ESI), 1, "host aged").await;

        t.bridge_down();
        t.wait_for("svi_withdraw", 1).await;
        t.assert_state(None, 0, "bridge down").await;
        t.finish().await;
    }

    /// The bridge gives up a MAC that a host then uses: the SVI's late
    /// withdraw must leave the host's route in place.
    #[tokio::test]
    async fn shared_route_svi_to_host_handoff_keeps_host_route() {
        let t = SharedRoute::start();
        t.bridge_has(t.mac);
        t.wait_for("svi_inject", 1).await;
        t.assert_state(Some(SVI_ESI), 1, "bridge has the MAC").await;

        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.assert_state(Some(HOST_ESI), 1, "host learned").await;

        // The bridge's new address arrives late.
        t.bridge_has(MacAddress::new([0x02, 0xbb, 0, 0, 0, 0x99]));
        t.wait_for("svi_withdraw", 1).await;
        t.wait_for("svi_inject", 2).await;
        t.assert_state(Some(HOST_ESI), 2, "bridge moved to a new MAC")
            .await;

        t.host_aged().await;
        t.wait_for("withdraw", 1).await;
        t.assert_state(None, 1, "host aged").await;

        t.bridge_down();
        t.wait_for("svi_withdraw", 2).await;
        t.assert_state(None, 0, "bridge down").await;
        t.finish().await;
    }

    /// The bridge takes a host's MAC and goes down before the originator
    /// handles the host's removal: the host's route comes back until then.
    #[tokio::test]
    async fn shared_route_svi_withdraw_restores_host_route() {
        let t = SharedRoute::start();
        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.bridge_has(t.mac);
        t.wait_for("svi_inject", 1).await;
        t.assert_state(Some(SVI_ESI), 1, "bridge took the MAC")
            .await;

        t.bridge_down();
        t.wait_for("svi_withdraw", 1).await;
        t.assert_state(Some(HOST_ESI), 1, "bridge down").await;

        t.host_aged().await;
        t.wait_for("withdraw", 1).await;
        t.assert_state(None, 0, "host aged").await;
        t.finish().await;
    }

    /// `bridge fdb replace <bridge-mac> dev <port> master static` makes the
    /// kernel report the bridge's own MAC as a host, once without a VLAN and
    /// once for VLAN 1, while the bridge keeps that address. Removing the pin
    /// must bring the SVI's route back.
    #[tokio::test]
    async fn shared_route_static_pin_removal_restores_svi_route() {
        let t = SharedRoute::start();
        t.bridge_has(t.mac);
        t.wait_for("svi_inject", 1).await;

        t.host_learned().await;
        t.host_learned().await;
        t.wait_for("inject", 1).await;
        t.assert_state(Some(HOST_ESI), 1, "bridge MAC pinned to a port")
            .await;

        t.host_aged().await;
        t.host_aged().await;
        t.wait_for("withdraw", 1).await;
        t.assert_state(Some(SVI_ESI), 1, "pin removed").await;

        t.bridge_down();
        t.wait_for("svi_withdraw", 1).await;
        t.assert_state(None, 0, "bridge down").await;
        t.finish().await;
    }
}
