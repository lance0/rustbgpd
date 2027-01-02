use super::*;
use rustbgpd_transport::LocalForwardingState;
use rustbgpd_wire::Ipv4Prefix;
use std::sync::Mutex;

const SOURCE: &str = r#"
[global]
asn = 65001
listen_port = 179
router_id = "192.0.2.1"
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
"#;
pub(super) const EDGE: &str = r#"
[srv6]
source_address = "fd00:111::1"
underlay_device = "uplink"
[[srv6_locators]]
name = "site"
prefix = "fd00:1:1::/48"
[[vrfs]]
name = "red"
device = "red"
table_id = 10
rd = "65001:10"
export_route_targets = ["65001:10"]
locator = "site"
[[vrfs]]
name = "blue"
device = "blue"
table_id = 11
rd = "65001:11"
export_route_targets = ["65001:11"]
locator = "site"
sid_behavior = "per_family"
"#;
pub(super) fn plan(extra: &str) -> ResolvedSrv6 {
    let config: crate::config::Config = toml::from_str(&format!("{SOURCE}{extra}")).unwrap();
    let resolved = config.resolve_srv6().unwrap();
    config.validate_srv6_supported(&resolved).unwrap();
    resolved
}
pub(super) fn directory(dir: &tempfile::TempDir) -> Arc<PinnedRuntimeStateDirectory> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    Arc::new(PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap())
}

type Record = ([bool; 4], std::time::Instant);

#[derive(Clone, Debug, Default)]
struct Records(Arc<Mutex<Vec<Record>>>);

impl crate::forwarding_state::RecoveryWriter for Records {
    fn record(&self, families: [bool; 4], until: std::time::Instant) {
        self.0.lock().unwrap().push((families, until));
    }
}

pub(super) fn forwarding() -> Arc<ForwardingState> {
    Arc::new(ForwardingState::new(&toml::from_str(SOURCE).unwrap()))
}

#[tokio::test]
async fn disabled_waits_without_kernel_state_or_a_vpn_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, mut rx) = mpsc::channel(1);
    let (_tx, plans) = watch::channel(Arc::new(plan("")));
    let pinned = directory(&dir);
    let state = forwarding();
    let recover = check_startup_receipts(&state, &pinned);
    assert!(!recover);
    let mut owner = spawn(plans, recover, &state, &rib, &pinned);
    assert!(owner.withdraw().await);
    assert!(owner.cleanup(true).await);
    assert!(rx.try_recv().is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
pub(super) struct Lab {
    quiet: bool,
    reads: usize,
    receipts: Receipts,
    pub(super) rows: Vec<Route>,
    present: bool,
    pub(super) vrf_index: u32,
    reject_readback: bool,
    import_read_error: Option<&'static str>,
    device_error: Option<DataplaneError>,
    source: watch::Sender<VrfPrefixes>,
    events: Arc<Mutex<Vec<&'static str>>>,
}
fn prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new("192.0.2.0".parse().unwrap(), 24))
}
impl Lab {
    pub(super) fn new(dir: &tempfile::TempDir) -> Self {
        Self {
            quiet: false,
            reads: 0,
            receipts: Receipts::new(directory(dir)).unwrap(),
            rows: vec![],
            present: true,
            vrf_index: 9,
            reject_readback: false,
            import_read_error: None,
            device_error: None,
            source: watch::channel(VrfPrefixes::Known(BTreeSet::from([prefix()]))).0,
            events: Arc::default(),
        }
    }
    pub(super) fn rib(&self) -> Rib {
        let (tx, mut rx) = mpsc::channel(8);
        let events = self.events.clone();
        tokio::spawn(async move {
            while let Some(op) = rx.recv().await {
                let (event, reply) = match op {
                    RibUpdate::InjectVpn { reply, .. } => ("inject", reply),
                    RibUpdate::WithdrawVpn { reply, .. } => ("withdraw", reply),
                    _ => panic!("unexpected RIB command"),
                };
                events.lock().unwrap().push(event);
                reply.send(Ok(())).unwrap();
            }
        });
        tx
    }
}
impl Kernel for Lab {
    fn imports_clear(&mut self, _: u32) -> impl Future<Output = Result<bool, String>> {
        std::future::ready(match self.import_read_error.take() {
            Some(error) => Err(error.into()),
            None => Ok(!self.rows.iter().any(|r| matches!(r, Route::Encap { .. }))),
        })
    }
    fn quiet(&self) -> bool {
        self.quiet
    }
    fn receipts(&self) -> &Receipts {
        &self.receipts
    }
    fn device(
        &mut self,
        _: &str,
        _: u32,
        _: &str,
    ) -> impl Future<Output = Result<(u32, u32), DataplaneError>> {
        std::future::ready(if self.present && self.device_error.is_none() {
            Ok((7, self.vrf_index))
        } else {
            Err(match self.device_error.take() {
                Some(error) => error,
                None => DataplaneError::InvalidArgument("table disappeared".into()),
            })
        })
    }
    fn state(&mut self, route: &Route) -> impl Future<Output = Result<LocalState, DataplaneError>> {
        self.reads += self.rows.len();
        std::future::ready(if self.rows.contains(route) {
            self.events.lock().unwrap().push("readback");
            if self.reject_readback {
                self.reject_readback = false;
                Err(DataplaneError::Unanswered("lost dump".into()))
            } else {
                Ok(LocalState::Exact)
            }
        } else if self
            .rows
            .iter()
            .any(|r| matches!((r,route),(Route::Local{sid:a,..},Route::Local{sid:b,..}) if a==b))
        {
            Ok(LocalState::Conflict)
        } else {
            Ok(LocalState::Missing)
        })
    }
    fn add(&mut self, route: &Route) -> impl Future<Output = Result<(), DataplaneError>> {
        std::future::ready({
            if let Route::Local {
                sid,
                behavior,
                vrf_table: table,
                ..
            } = *route
            {
                assert!(
                    !self
                        .rows
                        .iter()
                        .any(|row| matches!(row, Route::Local {sid: s,..} if *s == sid))
                );
                assert!(
                    self.receipts
                        .directory()
                        .real_path
                        .join(self.receipts.sid_name(sid, behavior, table))
                        .exists()
                );
            }
            self.events.lock().unwrap().push("add");
            self.rows.push(*route);
            Ok(())
        })
    }
    fn delete(&mut self, route: &Route) -> impl Future<Output = Result<(), DataplaneError>> {
        std::future::ready({
            self.events.lock().unwrap().push("delete");
            self.rows.retain(|r| r != route);
            Ok(())
        })
    }
    fn observe(
        &mut self,
        _: u32,
    ) -> impl Future<Output = Result<VrfRouteObserver, DataplaneError>> {
        std::future::ready(Ok(self.source.subscribe()))
    }
}
pub(super) async fn step(vrf: &mut Vrf, lab: &mut Lab, rib: &Rib) {
    let result = vrf
        .reconcile(lab, "uplink", rib, &CancellationToken::new())
        .await;
    vrf.report(result);
}

#[test]
fn resolved_vrf_status_carries_configured_metadata() {
    let vrfs = Vrf::resolve(plan(EDGE));
    assert_eq!(vrfs.len(), 2);
    let red = &vrfs[0].status;
    assert_eq!(red.device, "red");
    assert_eq!(red.export_route_targets, ["65001:10"]);
    assert_eq!(red.import_route_targets, Vec::<String>::new());
    assert_eq!(red.locator, "site");
    assert_eq!(red.functions, [10]);
    assert_eq!(red.sid_behavior, "dt46");
    let blue = &vrfs[1].status;
    assert_eq!(blue.device, "blue");
    assert_eq!(blue.functions, [11, 12]);
    assert_eq!(blue.sid_behavior, "per_family");
}

#[tokio::test]
async fn import_identity_survives_unknown_read_and_blocks_table_reuse_until_clear() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let cfg = EDGE.replace(
        "export_route_targets",
        "import_route_targets = [\"65001:99\"]\nexport_route_targets",
    );
    let mut vrf = Vrf::resolve(plan(&cfg)).remove(0);
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    let (sid, behavior) = vrf.services[0];
    let path = dir.path().join(lab.receipts.sid_name(sid, behavior, 10));
    lab.present = false;
    lab.import_read_error = Some("snapshot failed");
    step(&mut vrf, &mut lab, &rib).await;
    assert!(lab.rows.is_empty() && path.exists());
    assert!(vrf.status.reason.contains("snapshot failed"));
    lab.present = true;
    lab.vrf_index += 1;
    lab.rows.push(Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        sid,
        rustbgpd_evpn_linux::linux::srv6::Mode::EncapRed,
        7,
        SID_METRIC,
    ));
    step(&mut vrf, &mut lab, &rib).await;
    assert!(!vrf.status.ready && path.exists());
    assert!(vrf.status.reason.contains("import cleanup pending"));
    lab.rows.clear();
    step(&mut vrf, &mut lab, &rib).await;
    assert!(!path.exists());
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    assert_eq!(vrf.claims[0].vrf_index, lab.vrf_index);
}

pub(super) async fn lose_import_device(dir: &tempfile::TempDir, plan: ResolvedSrv6, row: Route) {
    let mut lab = Lab::new(dir);
    let rib = lab.rib();
    let mut vrf = Vrf::resolve(plan).remove(0);
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready && vrf.importing);
    lab.rows.push(row);
    lab.present = false;
    step(&mut vrf, &mut lab, &rib).await;
    assert_eq!(vrf.status.announced_routes, 0);
    assert_eq!(lab.rows, [row]);
    assert!(vrf.status.reason.contains("import cleanup pending"));
}

#[tokio::test]
async fn unknown_keeps_routes_but_table_loss_withdraws_before_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    assert_eq!(*lab.events.lock().unwrap(), ["add", "readback", "inject"]);
    lab.source.send_replace(VrfPrefixes::Unknown);
    step(&mut vrf, &mut lab, &rib).await;
    assert!(!vrf.status.ready);
    assert_eq!(vrf.status.announced_routes, 1);
    lab.events.lock().unwrap().clear();
    lab.present = false;
    step(&mut vrf, &mut lab, &rib).await;
    assert_eq!(
        *lab.events.lock().unwrap(),
        ["withdraw", "readback", "delete"]
    );
    assert_eq!(vrf.status.announced_routes, 0);
    assert!(vrf.status.reason.contains("table disappeared"));
    lab.present = true;
    lab.source
        .send_replace(VrfPrefixes::Known(BTreeSet::from([prefix()])));
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    assert_eq!(vrf.status.announced_routes, 1);
    lab.rows.clear();
    step(&mut vrf, &mut lab, &rib).await;
    assert_eq!(vrf.status.announced_routes, 0);
    assert_eq!(lab.events.lock().unwrap().last(), Some(&"withdraw"));
}

#[tokio::test]
async fn no_announcement_on_failed_readback_or_foreign_sid() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    lab.reject_readback = true;
    step(&mut vrf, &mut lab, &rib).await;
    assert!(!vrf.status.ready);
    assert_eq!(
        *lab.events.lock().unwrap(),
        ["add", "readback", "readback", "delete"]
    );
    for metric in [100, SID_METRIC] {
        let foreign = Route::local(vrf.services[0].0, Behavior::Dt46, 10, 7, metric);
        lab.rows = vec![foreign];
        step(&mut vrf, &mut lab, &rib).await;
        assert!(!vrf.status.ready);
        assert_eq!(vrf.status.announced_routes, 0);
        vrf.drain(&mut lab, &rib).await.unwrap();
        assert_eq!(lab.rows, [foreign]);
    }
}

#[tokio::test]
async fn crash_adopts_receipted_sids_and_same_prefix_in_two_vrfs_stays_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    for mut vrf in Vrf::resolve(plan(EDGE)) {
        step(&mut vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    assert_eq!(lab.rows.len(), 3);
    lab.events.lock().unwrap().clear();
    let mut after = Vrf::resolve(plan(EDGE));
    for vrf in &mut after {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    assert!(!lab.events.lock().unwrap().contains(&"add"));
    assert_ne!(after[0].key(prefix()), after[1].key(prefix()));
    assert_eq!(after[0].announcement(prefix()).behavior, 20);
    assert_eq!(after[1].announcement(prefix()).behavior, 19);
    let v6 = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "fdab::".parse().unwrap(),
        64,
    ));
    assert_eq!(after[1].announcement(v6).behavior, 18);
    assert_eq!(
        after[1].announcement(v6).sid,
        "fd00:1:1:c::".parse::<Ipv6Addr>().unwrap()
    );
    for vrf in &mut after {
        vrf.drain(&mut lab, &rib).await.unwrap();
    }
    assert_eq!(lab.rows.len(), 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_stuck_retired_sid_does_not_block_a_later_vpn_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    let (sid, action) = *vrfs[1].services.last().unwrap();
    let name = lab.receipts.sid_name(sid, action, 11);
    std::fs::hard_link(dir.path().join(name), dir.path().join("held")).unwrap();
    // No fake SID must reach a real netlink delete, even on failure.
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vrfs, Arc::new(plan(EDGE)), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let mut red_only = plan(EDGE);
    red_only.vrfs.truncate(1);
    assert!(
        active
            .change(&Arc::new(red_only), &rib, &stop)
            .await
            .is_err()
    );
    assert_eq!(active.retired.len(), 1);
    lab.events.lock().unwrap().clear();
    // Keep the real netlink handle read-only. Blue fails verification
    // before lookup, and red has no kernel row or receipt to release.
    let red = &mut active.vrfs[0];
    lab.receipts.forget(&red.claims.pop().unwrap()).unwrap();
    let mut replacement = plan(EDGE);
    replacement.vrfs.truncate(1);
    replacement.vrfs[0].device = "other".into();
    // Only blue waits. Red is installed again, here without a device.
    for (next, active_vrfs) in [(replacement, 1), (plan(""), 0), (plan(EDGE), 1)] {
        let next = Arc::new(next);
        let error = active.change(&next, &rib, &stop).await.unwrap_err();
        assert!(error.contains("blue"), "{error}");
        assert_eq!(active.vrfs.len(), active_vrfs);
        assert!(active.vrfs.iter().all(|v| v.status.table_id == 10));
        assert_eq!(active.retired.len(), 1);
        assert_eq!(active.retired[0].status.table_id, 11);
        active.probe(&rib, &stop, Some(&next)).await.unwrap();
    }
    assert_eq!(*lab.events.lock().unwrap(), ["withdraw"]);
}

#[tokio::test]
async fn failed_withdrawal_keeps_the_sid_until_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut vrf, &mut lab, &rib).await;
    let (blocked, mut rx) = mpsc::channel(1);
    let (drain, ()) = tokio::join!(vrf.drain(&mut lab, &blocked), async {
        let Some(RibUpdate::WithdrawVpn { reply, .. }) = rx.recv().await else {
            panic!("missing withdraw")
        };
        reply
            .send(Err(RibCommandError::internal("withdrawal refused")))
            .unwrap();
    });
    assert!(drain.is_err());
    assert_eq!(lab.rows.len(), 1);
    assert_eq!(vrf.announced.len(), 1);
    vrf.drain(&mut lab, &rib).await.unwrap();
    assert_eq!(lab.rows.len(), 0);
}

#[tokio::test]
async fn replacement_vrf_requires_a_new_sid_even_when_table_is_identical() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut vrf, &mut lab, &rib).await;
    lab.events.lock().unwrap().clear();
    lab.vrf_index += 1;
    step(&mut vrf, &mut lab, &rib).await;
    assert_eq!(
        *lab.events.lock().unwrap(),
        ["withdraw", "readback", "delete"]
    );
    assert!(!vrf.status.ready);
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    drop(vrf);
    lab.present = false;
    let mut restarted = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut restarted, &mut lab, &rib).await;
    assert!(!restarted.status.ready);
    assert_eq!(lab.rows, []);
}

#[tokio::test]
async fn closed_observer_consumes_replacement_initial_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut vrf, &mut lab, &rib).await;
    assert_eq!(vrf.status.announced_routes, 1);
    lab.source = watch::channel(VrfPrefixes::Known(BTreeSet::new())).0;
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    assert_eq!(vrf.status.announced_routes, 0);
}

#[tokio::test(start_paused = true)]
async fn quiet_service_checks_read_no_main_rows_across_vrfs_and_fall_back_on_loss() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    let (tx, rx) = watch::channel(());
    let mut monitor = SidMonitor::new(rx);
    assert!(monitor.refresh());
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    assert!(lab.reads > 0);
    for (count, rows) in [(1, 8_u32), (2, 100_000)] {
        lab.rows.extend((1..=rows).map(|i| {
            Route::local(
                Ipv6Addr::from(u128::from(i)),
                Behavior::Dt46,
                100,
                7,
                SID_METRIC,
            )
        }));
        lab.reads = 0;
        lab.quiet = !monitor.refresh();
        for vrf in &mut vrfs[..count] {
            step(vrf, &mut lab, &rib).await;
        }
        assert_eq!(lab.reads, 0);
    }
    tx.send(()).unwrap();
    assert!(monitor.refresh());
    assert!(!monitor.refresh());
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(monitor.refresh());
    drop(tx);
    assert!(monitor.refresh());
    assert!(monitor.refresh());
}

#[tokio::test]
async fn planned_stop_withdraws_and_waits_for_sessions_before_deleting_sids() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    assert_eq!(lab.rows.len(), 3);
    let events = lab.events.clone();
    events.lock().unwrap().clear();
    let (withdrawn_tx, withdrawn_rx) = oneshot::channel();
    let (cleanup_tx, cleanup_rx) = oneshot::channel();
    let mut stop = Box::pin(planned_stop(
        &mut vrfs,
        &mut lab,
        &rib,
        withdrawn_tx,
        cleanup_rx,
        async |_, _| Ok(()),
    ));
    let outcome = tokio::select! {
        result = &mut stop => panic!("stop finished before sessions closed: {result:?}"),
        outcome = withdrawn_rx => outcome.expect("withdrawn reported"),
    };
    outcome.expect("withdrawals accepted");
    assert_eq!(*events.lock().unwrap(), ["withdraw", "withdraw"]);
    cleanup_tx.send(true).unwrap();
    stop.await.expect("cleanup succeeded");
    assert_eq!(
        *events.lock().unwrap(),
        [
            "withdraw", "withdraw", "readback", "delete", "readback", "delete", "readback",
            "delete"
        ]
    );
    assert_eq!(lab.rows.len(), 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn abandoned_planned_stop_keeps_sids_and_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
    }
    let events = lab.events.clone();
    events.lock().unwrap().clear();
    for abandon in ["kept", "dropped"] {
        let (withdrawn_tx, withdrawn_rx) = oneshot::channel();
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        let mut stop = Box::pin(planned_stop(
            &mut vrfs,
            &mut lab,
            &rib,
            withdrawn_tx,
            cleanup_rx,
            async |_, _| Ok(()),
        ));
        let outcome = tokio::select! {
            result = &mut stop => panic!("stop finished before cleanup: {result:?}"),
            outcome = withdrawn_rx => outcome.expect("withdrawn reported"),
        };
        outcome.expect("withdrawals accepted");
        if abandon == "kept" {
            cleanup_tx.send(false).unwrap();
        } else {
            drop(cleanup_tx);
        }
        stop.await.expect("abandoned stop returns cleanly");
    }
    assert_eq!(lab.rows.len(), 3);
    assert_eq!(*events.lock().unwrap(), ["withdraw", "withdraw"]);
    assert!(std::fs::read_dir(dir.path()).unwrap().count() > 0);
}

#[tokio::test]
async fn planned_stop_withdrawal_refusal_keeps_sids_after_sessions_close() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = vec![Vrf::resolve(plan(EDGE)).remove(0)];
    step(&mut vrfs[0], &mut lab, &rib).await;
    let (blocked, mut rx) = mpsc::channel(1);
    let (withdrawn_tx, withdrawn_rx) = oneshot::channel();
    let (cleanup_tx, cleanup_rx) = oneshot::channel();
    let mut stop = Box::pin(planned_stop(
        &mut vrfs,
        &mut lab,
        &blocked,
        withdrawn_tx,
        cleanup_rx,
        async |_, _| Ok(()),
    ));
    let (stopped, ()) = tokio::join!(&mut stop, async {
        let Some(RibUpdate::WithdrawVpn { reply, .. }) = rx.recv().await else {
            panic!("missing withdraw")
        };
        reply
            .send(Err(RibCommandError::internal("withdrawal refused")))
            .unwrap();
    });
    assert!(stopped.is_err());
    assert!(withdrawn_rx.await.expect("withdrawn reported").is_err());
    drop(stop);
    assert!(cleanup_tx.send(true).is_err());
    assert_eq!(lab.rows.len(), 1);
    assert!(!lab.events.lock().unwrap().contains(&"delete"));
}

#[tokio::test]
async fn rd_interruption_preserves_old_key_then_retries_before_withdrawal_and_undo() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let prior = red.key(prefix());
    let sid = red.announcement(prefix()).sid;
    let changed = EDGE.replace("rd = \"65001:10\"", "rd = \"65001:210\"");
    red.retarget(Vrf::resolve(plan(&changed)).remove(0));
    let next = red.key(prefix());
    assert_ne!(prior, next);
    let (tx, mut rx) = mpsc::channel(1);
    tokio::join!(step(&mut red, &mut lab, &tx), async {
        let Some(RibUpdate::InjectVpn { route, reply }) = rx.recv().await else {
            panic!("withdrew before replacement")
        };
        assert_eq!(route.key, next);
        reply
            .send(Err(RibCommandError::internal("interrupted")))
            .unwrap();
    });
    assert!(!red.status.ready);
    assert!(red.status.reason.contains("interrupted"));
    assert_eq!(red.status.announced_routes, 1);
    for (add, remove) in [(&next, &prior), (&prior, &next)] {
        if add == &prior {
            red.retarget(Vrf::resolve(plan(EDGE)).remove(0));
        }
        tokio::join!(step(&mut red, &mut lab, &tx), async {
            let Some(RibUpdate::InjectVpn { route, reply }) = rx.recv().await else {
                panic!("missing replacement")
            };
            assert_eq!(&route.key, add);
            assert_eq!(route.sid, sid);
            reply.send(Ok(())).unwrap();
            let Some(RibUpdate::WithdrawVpn { key, reply }) = rx.recv().await else {
                panic!("missing withdrawal")
            };
            assert_eq!(&key, remove);
            reply.send(Ok(())).unwrap();
        });
        assert!(red.status.ready);
        assert_eq!(red.status.announced_routes, 1);
    }
}

#[tokio::test]
async fn export_rt_replaces_the_same_key_without_withdrawing_or_touching_another_vrf() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    for v in &mut vrfs {
        step(v, &mut lab, &rib).await;
    }
    let rows = lab.rows.clone();
    lab.quiet = true;
    let changed = EDGE.replace("[\"65001:11\"]", "[\"65001:99\"]");
    let next = Vrf::resolve(plan(&changed));
    let blue = next[1].announcement(prefix());
    assert_ne!(vrfs[1].targets, blue.route_targets);
    lab.events.lock().unwrap().clear();
    for (v, new) in vrfs.iter_mut().zip(next) {
        v.retarget(new);
        step(v, &mut lab, &rib).await;
        step(v, &mut lab, &rib).await;
    }
    assert_eq!(lab.rows, rows);
    assert_eq!(vrfs[1].targets, blue.route_targets);
    assert_eq!(*lab.events.lock().unwrap(), ["inject"]);
}

#[tokio::test(start_paused = true)]
async fn slow_probes_and_continuous_imports_both_progress_until_planned_stop() {
    let stop = CancellationToken::new();
    let mut clock = ProbeClock::new();
    let (tx, mut rx) = mpsc::channel(1);
    for key in 0..3 {
        tx.send(key).await.unwrap();
        assert!(matches!(clock.next(&stop, rx.recv()).await, Turn::Probe));
        tokio::time::advance(PROBE_INTERVAL * 3).await;
        clock.completed();
        let Turn::Imports(Some(received)) = clock.next(&stop, rx.recv()).await else {
            panic!("a slow probe starved the waiting withdrawal")
        };
        assert_eq!(received, key);
        tokio::time::advance(PROBE_INTERVAL).await;
    }
    stop.cancel();
    tx.send(3).await.unwrap();
    assert!(matches!(clock.next(&stop, rx.recv()).await, Turn::Stop));
    assert_eq!(rx.try_recv(), Ok(3));
}

#[tokio::test]
async fn failed_import_drain_preserves_sid_receipts_for_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
    }
    let (withdrawn, answer) = oneshot::channel();
    let (sessions, cleanup) = oneshot::channel();
    sessions.send(true).unwrap();
    let result = planned_stop(
        &mut vrfs,
        &mut lab,
        &rib,
        withdrawn,
        cleanup,
        async |_, _| Err("import remains".into()),
    )
    .await;
    assert!(answer.await.unwrap().is_ok());
    assert_eq!(result.unwrap_err(), "import remains");
    assert_eq!(lab.rows.len(), 3);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
}

#[test]
fn unreadable_receipt_blocks_forwarding_claim_until_a_clean_restart() {
    use crate::forwarding_state::ForwardingState;
    use rustbgpd_transport::LocalForwardingState;
    use rustbgpd_wire::{Afi, Safi};

    let dir = tempfile::tempdir().unwrap();
    let pinned = directory(&dir);
    let config = toml::from_str(SOURCE).unwrap();
    let restart = |recover| {
        let state = ForwardingState::new(&config);
        assert_eq!(check_startup_receipts(&state, &pinned), recover);
        state
    };
    std::fs::write(dir.path().join("unrelated"), []).unwrap();
    assert_eq!(restart(false).kernel_families(), []);
    for name in ["srv6-v1-unreadable", "srv6-encap-v1-unreadable"] {
        // A self-referencing symlink cannot be opened, even by root.
        let path = dir.path().join(name);
        std::os::unix::fs::symlink(name, &path).unwrap();
        let state = restart(true);
        std::fs::remove_file(path).unwrap();
        assert_eq!(
            state.kernel_families(),
            [(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)]
        );
        assert_eq!(restart(false).kernel_families(), []);
    }
}

async fn answer_vpn_inject(
    rx: &mut mpsc::Receiver<RibUpdate>,
    expected: VpnRouteKey,
    result: Result<(), RibCommandError>,
) {
    let Some(RibUpdate::InjectVpn { route, reply }) = rx.recv().await else {
        panic!("missing injection");
    };
    assert_eq!(route.key, expected);
    reply.send(result).unwrap();
}

async fn answer_vpn_withdraw(
    rx: &mut mpsc::Receiver<RibUpdate>,
    expected: VpnRouteKey,
    result: Result<(), RibCommandError>,
) {
    let Some(RibUpdate::WithdrawVpn { key, reply }) = rx.recv().await else {
        panic!("missing withdrawal");
    };
    assert_eq!(key, expected);
    reply.send(result).unwrap();
}

#[tokio::test]
async fn unrelated_edit_keeps_retiring_keys_until_replacement_is_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    let old_rd = red.rd;
    let old_key = red.key(prefix());
    let changed = EDGE.replace("rd = \"65001:10\"", "rd = \"65001:210\"");
    let next_plan = plan(&changed);
    lab.events.lock().unwrap().clear();
    lab.source.send_replace(VrfPrefixes::Unknown);
    red.retarget(Vrf::resolve(next_plan.clone()).remove(0));
    let new_key = red.key(prefix());
    assert!(red.announced.is_empty());
    assert_eq!(red.retiring.len(), 1);
    step(&mut red, &mut lab, &rib).await;
    assert!(!red.status.ready);
    assert_eq!(red.status.announced_routes, 1);
    let mut pending = red.status.clone();
    red.mark_pending(&mut pending, "another edit");
    assert_eq!(pending.announced_routes, 1);
    assert!(
        red.retiring
            .get(&old_rd)
            .is_some_and(|keys| keys.contains(&prefix()))
    );
    let owners: std::collections::HashMap<_, _> = next_plan
        .vrfs
        .iter()
        .map(|v| (v.rd.unwrap(), v.table_id))
        .collect();
    super::live::hand_off_conflicts(std::slice::from_mut(&mut red), &owners, &rib)
        .await
        .unwrap();
    assert!(!lab.events.lock().unwrap().contains(&"withdraw"));
    assert!(red.announced.is_empty());
    assert_eq!(red.retiring.len(), 1);
    lab.source
        .send_replace(VrfPrefixes::Known(BTreeSet::from([prefix()])));
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    assert!(red.retiring.is_empty());
    assert_eq!(red.key(prefix()), new_key);
    assert_ne!(old_key, new_key);
    let vpn: Vec<_> = lab
        .events
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|event| matches!(*event, "inject" | "withdraw"))
        .collect();
    assert_eq!(vpn, ["inject", "withdraw"]);
}

#[tokio::test]
async fn rollback_to_a_retiring_rd_republishes_without_withdrawing_live_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    let original_rd = red.rd;
    let original_key = red.key(prefix());
    let changed = EDGE.replace("rd = \"65001:10\"", "rd = \"65001:210\"");
    lab.source.send_replace(VrfPrefixes::Unknown);
    red.retarget(Vrf::resolve(plan(&changed)).remove(0));
    lab.events.lock().unwrap().clear();
    step(&mut red, &mut lab, &rib).await;
    assert!(!red.status.ready);
    assert_eq!(red.status.announced_routes, 1);
    assert_eq!(red.retiring.len(), 1);
    assert!(!lab.events.lock().unwrap().contains(&"withdraw"));
    red.retarget(Vrf::resolve(plan(EDGE)).remove(0));
    assert_eq!(red.rd, original_rd);
    assert!(red.retiring.is_empty());
    assert!(red.announced.contains(&prefix()));
    assert!(red.republish);
    lab.events.lock().unwrap().clear();
    step(&mut red, &mut lab, &rib).await;
    assert!(!red.status.ready);
    assert_eq!(red.status.announced_routes, 1);
    assert!(!lab.events.lock().unwrap().contains(&"withdraw"));
    lab.source
        .send_replace(VrfPrefixes::Known(BTreeSet::from([prefix()])));
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    assert_eq!(red.status.announced_routes, 1);
    assert_eq!(red.key(prefix()), original_key);
    assert!(red.retiring.is_empty());
    let vpn: Vec<_> = lab
        .events
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|event| matches!(*event, "inject" | "withdraw"))
        .collect();
    assert_eq!(vpn, ["inject"]);
}

#[tokio::test]
async fn repeated_retargets_retire_every_old_rd_after_the_new_key_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    let old_rd = red.rd;
    let first = red.key(prefix());
    let second_plan = plan(&EDGE.replace("rd = \"65001:10\"", "rd = \"65001:210\""));
    red.retarget(Vrf::resolve(second_plan).remove(0));
    let second = red.key(prefix());
    let (tx, mut rx) = mpsc::channel(4);
    tokio::join!(step(&mut red, &mut lab, &tx), async {
        answer_vpn_inject(&mut rx, second, Ok(())).await;
        answer_vpn_withdraw(&mut rx, first, Err(RibCommandError::internal("busy"))).await;
    });
    assert!(!red.status.ready);
    assert_eq!(red.announced.len(), 1);
    assert_eq!(red.retiring.len(), 1);
    assert_eq!(red.status.announced_routes, 2);
    let third_plan = plan(&EDGE.replace("rd = \"65001:10\"", "rd = \"65001:310\""));
    red.retarget(Vrf::resolve(third_plan).remove(0));
    let third = red.key(prefix());
    assert_eq!(red.retiring.len(), 2);
    assert!(red.retiring.contains_key(&old_rd));
    assert!(red.retiring.contains_key(&second.route_distinguisher));
    let (tx, mut rx) = mpsc::channel(4);
    tokio::join!(step(&mut red, &mut lab, &tx), async {
        answer_vpn_inject(&mut rx, third, Ok(())).await;
        let mut withdrawn = BTreeSet::new();
        for _ in 0..2 {
            let Some(RibUpdate::WithdrawVpn { key, reply }) = rx.recv().await else {
                panic!("missing withdrawal");
            };
            withdrawn.insert(key);
            reply.send(Ok(())).unwrap();
        }
        assert_eq!(withdrawn, BTreeSet::from([first, second]));
    });
    assert!(red.status.ready);
    assert_eq!(red.status.announced_routes, 1);
    assert_eq!(red.key(prefix()), third);
    assert!(red.retiring.is_empty());
}

#[tokio::test]
async fn conflict_handoff_withdraws_only_keys_claimed_by_another_table() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    let old_rd = red.rd;
    let old_key = red.key(prefix());
    let second_plan = plan(&EDGE.replace("rd = \"65001:10\"", "rd = \"65001:210\""));
    red.retarget(Vrf::resolve(second_plan).remove(0));
    let new_key = red.key(prefix());
    let (tx, mut rx) = mpsc::channel(4);
    tokio::join!(step(&mut red, &mut lab, &tx), async {
        answer_vpn_inject(&mut rx, new_key, Ok(())).await;
        answer_vpn_withdraw(&mut rx, old_key, Err(RibCommandError::internal("busy"))).await;
    });
    assert!(!red.status.ready);
    assert_eq!(red.announced.len(), 1);
    assert_eq!(red.retiring.len(), 1);
    let mut owners: std::collections::HashMap<_, u32> = std::collections::HashMap::new();
    owners.insert(old_rd, 11);
    owners.insert(new_key.route_distinguisher, 10);
    let (tx, mut rx) = mpsc::channel(4);
    let outcome = tokio::join!(
        super::live::hand_off_conflicts(std::slice::from_mut(&mut red), &owners, &tx),
        async {
            answer_vpn_withdraw(&mut rx, old_key, Ok(())).await;
        }
    )
    .0;
    assert!(outcome.is_ok());
    assert!(red.retiring.is_empty());
    assert!(red.announced.contains(&prefix()));
    assert!(!red.republish);
    let mut owners: std::collections::HashMap<_, u32> = std::collections::HashMap::new();
    owners.insert(new_key.route_distinguisher, 11);
    let (tx, mut rx) = mpsc::channel(4);
    let outcome = tokio::join!(
        super::live::hand_off_conflicts(std::slice::from_mut(&mut red), &owners, &tx),
        async {
            answer_vpn_withdraw(&mut rx, new_key, Ok(())).await;
        }
    )
    .0;
    assert!(outcome.is_ok());
    assert!(red.announced.is_empty());
    assert!(red.retiring.is_empty());
    assert!(red.republish);
}

#[tokio::test]
async fn failed_conflict_handoff_keeps_remaining_keys_and_rolls_back_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    let old_rd = red.rd;
    let old_key = red.key(prefix());
    let second_plan = plan(&EDGE.replace("rd = \"65001:10\"", "rd = \"65001:210\""));
    red.retarget(Vrf::resolve(second_plan).remove(0));
    let new_key = red.key(prefix());
    let (tx, mut rx) = mpsc::channel(4);
    tokio::join!(step(&mut red, &mut lab, &tx), async {
        answer_vpn_inject(&mut rx, new_key, Ok(())).await;
        answer_vpn_withdraw(&mut rx, old_key, Err(RibCommandError::internal("busy"))).await;
    });
    assert!(!red.status.ready);
    let mut owners: std::collections::HashMap<_, u32> = std::collections::HashMap::new();
    owners.insert(new_key.route_distinguisher, 11);
    owners.insert(old_rd, 10);
    let (tx, mut rx) = mpsc::channel(4);
    let outcome = tokio::join!(
        super::live::hand_off_conflicts(std::slice::from_mut(&mut red), &owners, &tx),
        async {
            answer_vpn_withdraw(&mut rx, new_key, Err(RibCommandError::internal("busy"))).await;
        }
    )
    .0;
    assert!(outcome.is_err());
    assert!(red.announced.contains(&prefix()));
    assert!(
        red.retiring
            .get(&old_rd)
            .is_some_and(|keys| keys.contains(&prefix()))
    );
    assert!(red.republish);
    let (tx, mut rx) = mpsc::channel(4);
    let outcome = tokio::join!(
        super::live::hand_off_conflicts(std::slice::from_mut(&mut red), &owners, &tx),
        async {
            answer_vpn_withdraw(&mut rx, new_key, Ok(())).await;
        }
    )
    .0;
    assert!(outcome.is_ok());
    assert!(red.announced.is_empty());
    assert!(
        red.retiring
            .get(&old_rd)
            .is_some_and(|keys| keys.contains(&prefix()))
    );
    assert!(red.republish);
    let (tx, mut rx) = mpsc::channel(4);
    tokio::join!(step(&mut red, &mut lab, &tx), async {
        answer_vpn_inject(&mut rx, new_key, Ok(())).await;
        answer_vpn_withdraw(&mut rx, old_key, Ok(())).await;
    });
    assert!(red.status.ready);
    assert_eq!(red.status.announced_routes, 1);
    assert_eq!(red.key(prefix()), new_key);
    assert!(red.retiring.is_empty());
}

// Another program can interrupt one link dump, which decides nothing.
async fn probe_until_lost(active: &mut Active, rib: &Rib, next: &ResolvedSrv6) {
    let stop = CancellationToken::new();
    for _ in 0..50 {
        active.probe(rib, &stop, Some(next)).await.unwrap();
        if active.vrfs.iter().all(|vrf| vrf.announced_count() == 0) {
            return;
        }
    }
    panic!(
        "a lost SID stayed announced during a pending edit: {}",
        active.vrfs[0].status.reason
    );
}

#[tokio::test]
async fn pending_removal_withdraws_a_renamed_retained_vrf_when_its_sid_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let old = plan(EDGE);
    let mut vrfs = Vrf::resolve(old.clone());
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    let (blue_sid, blue_action) = *vrfs[1].services.last().unwrap();
    let blue_name = lab.receipts.sid_name(blue_sid, blue_action, 11);
    std::fs::hard_link(dir.path().join(blue_name), dir.path().join("blue-held")).unwrap();
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vrfs, Arc::new(old), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let mut next = plan(&EDGE.replace("name = \"red\"", "name = \"renamed\""));
    next.vrfs.truncate(1);
    let next = Arc::new(next);
    let error = active.change(&next, &rib, &stop).await.unwrap_err();
    assert!(error.contains("blue"), "{error}");
    assert_eq!(active.vrfs[0].announced_count(), 1);
    // This host has no `red` device, so the first real check shows the loss.
    probe_until_lost(&mut active, &rib, &next).await;
}

#[tokio::test]
async fn a_stuck_removal_does_not_hold_an_rd_swap_between_other_vrfs() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let green = r#"[[vrfs]]
name = "green"
device = "green"
table_id = 20
rd = "65001:20"
export_route_targets = ["65001:20"]
locator = "site"
"#;
    let old = plan(&format!("{EDGE}{green}"));
    let mut vrfs = Vrf::resolve(old.clone());
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    let (red_sid, red_action) = *vrfs[0].services.last().unwrap();
    let red_name = lab.receipts.sid_name(red_sid, red_action, 10);
    let (blue_sid, blue_action) = *vrfs[1].services.last().unwrap();
    let blue_name = lab.receipts.sid_name(blue_sid, blue_action, 11);
    let (green_sid, green_action) = *vrfs[2].services.last().unwrap();
    let green_name = lab.receipts.sid_name(green_sid, green_action, 20);
    std::fs::hard_link(dir.path().join(green_name), dir.path().join("green-held")).unwrap();
    let [red_rd, blue_rd] = [vrfs[0].rd, vrfs[1].rd];
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vrfs, Arc::new(old), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let rd_red = "rd = \"65001:10\"";
    let rd_blue = "rd = \"65001:11\"";
    let swapped = EDGE
        .replace(rd_red, "rd = \"65001:SWAP\"")
        .replace(rd_blue, rd_red)
        .replace("rd = \"65001:SWAP\"", rd_blue);
    let mut next = plan(&format!("{swapped}{green}"));
    next.vrfs.retain(|v| v.table_id != 20);
    let next = Arc::new(next);
    let error = active.change(&next, &rib, &stop).await.unwrap_err();
    assert!(error.contains("green"), "{error}");
    assert_eq!(active.vrfs.len(), 2);
    assert_eq!(active.retired.len(), 1);
    assert_eq!([active.vrfs[0].rd, active.vrfs[1].rd], [blue_rd, red_rd]);
    let sid_events = active.control_sid_events();
    lab.events.lock().unwrap().clear();
    active.probe(&rib, &stop, Some(&next)).await.unwrap();
    assert_eq!(*lab.events.lock().unwrap(), ["inject", "inject"]);
    assert_eq!(active.vrfs[0].announced_count(), 1);
    assert_eq!(active.vrfs[1].announced_count(), 1);
    // A receipt that cannot be verified proves no loss.
    std::fs::hard_link(dir.path().join(red_name), dir.path().join("red-held")).unwrap();
    std::fs::hard_link(dir.path().join(blue_name), dir.path().join("blue-held")).unwrap();
    active.probe(&rib, &stop, Some(&next)).await.unwrap();
    assert_eq!(active.vrfs[0].announced_count(), 1);
    assert_eq!(active.vrfs[1].announced_count(), 1);
    assert!(active.vrfs[0].status.reason.starts_with("check pending: "));
    // Losing a retained SID during the pending handoff still withdraws.
    drop(sid_events);
    probe_until_lost(&mut active, &rib, &next).await;
}

#[test]
fn usid_terminal_services_match_classic_wire_bytes() {
    use rustbgpd_wire::{decode_prefix_sid_services, encode_prefix_sid_l3_service};
    let v6 = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "fdab::".parse().unwrap(),
        64,
    ));
    for (addr, block, len) in [("fd00:1:2::", 32, 48), ("fd00:1:2:3::", 48, 64)] {
        let layout = EDGE.replace(
            "fd00:1:1::/48\"",
            &format!("{addr}/{len}\"\nblock_len = {block}"),
        );
        let classic = Vrf::resolve(plan(&layout));
        let terminal = Vrf::resolve(plan(
            &layout.replace("[[srv6_locators]]", "[[srv6_locators]]\nusid = true"),
        ));
        for (index, network, code, function) in [
            (0, prefix(), 20, 10_u32),
            (0, v6, 20, 10),
            (1, prefix(), 19, 11),
            (1, v6, 18, 12),
        ] {
            let adv = terminal[index].announcement(network);
            let original = classic[index].announcement(network);
            let (bytes, label) =
                encode_prefix_sid_l3_service(adv.sid, adv.behavior, adv.structure).unwrap();
            assert_eq!(
                (bytes, label),
                encode_prefix_sid_l3_service(original.sid, original.behavior, original.structure)
                    .unwrap()
            );
            let mut expected = [0_u8; 40];
            expected[..11].copy_from_slice(&[0xc0, 40, 37, 5, 0, 34, 0, 1, 0, 30, 0]);
            expected[11..27].copy_from_slice(&addr.parse::<Ipv6Addr>().unwrap().octets());
            expected[29..].copy_from_slice(&[code, 0, 1, 0, 6, block, 16, 16, 0, 16, len]);
            assert_eq!(bytes, expected);
            assert_eq!(label.label, function << 4);
            let service = decode_prefix_sid_services(&bytes[3..]).unwrap();
            let restored =
                rustbgpd_rib::restore_vpn_srv6_sid(&service[0].sids[0], Some(label.label)).unwrap();
            assert_eq!(restored, adv.sid);
        }
    }
}

#[test]
fn a_stopped_owner_never_reads_as_ready() {
    let (publish, status) = watch::channel(vec![VrfState {
        name: "red".into(),
        ready: true,
        installed_routes: 7,
        ..VrfState::default()
    }]);
    assert_eq!(read_status(&status), *status.borrow());
    drop(publish);
    let row = read_status(&status).remove(0);
    assert!(!row.ready && row.reason.contains("stopped"), "{row:?}");
    assert_eq!(row.installed_routes, 7);
}

#[tokio::test]
async fn inconclusive_checks_keep_routes_and_sids_until_a_read_shows_the_loss() {
    for import in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let rib = lab.rib();
        let mut source = EDGE.to_owned();
        if import {
            source = source.replace(
                "export_route_targets",
                "import_route_targets = [\"65001:99\"]\nexport_route_targets",
            );
        }
        // Two SIDs: an unanswered read of one must not hide the loss of the other.
        let mut vrf = Vrf::resolve(plan(&source)).remove(1);
        step(&mut vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready && vrf.verified);
        let claims = vrf.claims.len();
        assert_eq!(claims, 2);
        let (sid, behavior) = vrf.services[0];
        let receipt = dir.path().join(lab.receipts.sid_name(sid, behavior, 11));
        let copy = dir.path().join("backup");
        lab.events.lock().unwrap().clear();

        for cause in 0..5 {
            match cause {
                0 => lab.device_error = Some(DataplaneError::Unconfirmed("interrupted".into())),
                1 => lab.device_error = Some(DataplaneError::Unanswered("timeout".into())),
                2 => lab.device_error = Some(DataplaneError::Io(std::io::Error::other("read"))),
                3 => lab.reject_readback = true,
                _ => std::fs::hard_link(&receipt, &copy).unwrap(),
            }
            step(&mut vrf, &mut lab, &rib).await;
            assert!(!vrf.status.ready && vrf.verified, "cause {cause}");
            assert!(
                vrf.status.reason.starts_with("check pending: "),
                "{}",
                vrf.status.reason
            );
            assert_eq!(vrf.status.announced_routes, 1);
            assert_eq!((vrf.claims.len(), lab.rows.len()), (claims, claims));
            let _ = std::fs::remove_file(&copy);
            step(&mut vrf, &mut lab, &rib).await;
            assert!(vrf.status.ready, "cause {cause}: {}", vrf.status.reason);
        }
        assert!(
            lab.events
                .lock()
                .unwrap()
                .iter()
                .all(|event| *event == "readback"),
            "an unanswered read must change nothing"
        );

        // A prefix that left the VRF does not wait for the check.
        let extra = Prefix::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24));
        for (error, have) in [(false, vec![prefix(), extra]), (true, vec![prefix()])] {
            let have = BTreeSet::from_iter(have);
            lab.source.send_replace(VrfPrefixes::Known(have.clone()));
            lab.device_error = error.then(|| DataplaneError::Unanswered("timeout".into()));
            step(&mut vrf, &mut lab, &rib).await;
            assert_eq!(vrf.status.ready, !error);
            assert_eq!(vrf.announced, have);
        }

        lab.reject_readback = true;
        lab.rows.pop();
        step(&mut vrf, &mut lab, &rib).await;
        assert!(!vrf.verified);
        assert_eq!(vrf.status.announced_routes, 0);
        assert!(lab.events.lock().unwrap().contains(&"withdraw"));
    }
}

#[tokio::test]
async fn an_incomplete_sid_receipt_holds_neither_the_vrf_nor_its_removal() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    for length in 0..8 {
        for remove in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut lab = Lab::new(&dir);
            let rib = lab.rib();
            let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
            let (sid, action) = vrf.services[0];
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.path().join(lab.receipts.sid_name(sid, action, 10)))
                .unwrap()
                .write_all(&[1; 8][..length])
                .unwrap();
            // Without a complete receipt the row can only belong to others.
            let foreign = Route::local(sid, action, 10, 7, SID_METRIC);
            lab.rows.push(foreign);
            if remove {
                vrf.drain(&mut lab, &rib).await.unwrap();
                assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
            } else {
                step(&mut vrf, &mut lab, &rib).await;
                assert!(vrf.status.reason.contains("conflicts"), "{length}");
            }
            assert_eq!(lab.rows, [foreign], "{length}");
            lab.rows.clear();
            step(&mut vrf, &mut lab, &rib).await;
            assert!(vrf.status.ready, "{length}: {}", vrf.status.reason);
        }
    }
}

// The file size limit stands in for a full disk: the file can be created,
// the write fails. It applies to the whole process, hence the child.
#[test]
fn a_failed_sid_receipt_write_leaves_no_file() {
    let output = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--ignored", "--nocapture"])
        .arg("srv6_edge::tests::failed_sid_receipt_write_inner")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{text}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "invoked by a_failed_sid_receipt_write_leaves_no_file under a file size limit"]
fn failed_sid_receipt_write_inner() {
    let dir = tempfile::tempdir().unwrap();
    let receipts = Receipts::new(directory(&dir)).unwrap();
    let error = receipts
        .open(
            "fd00:1:1:a::".parse().unwrap(),
            Behavior::Dt46,
            10,
            Some((7, 9)),
        )
        .err()
        .expect("the write exceeds the limit");
    assert!(error.contains("persist SID"), "{error}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_pending_edit_withdraws_lost_prefixes_and_announces_new_ones_only_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let old = plan(EDGE);
    let mut vrfs = Vrf::resolve(old.clone());
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    let blue = vrfs.pop().unwrap();
    // A replaced RD whose key is still announced loses the prefix too.
    vrfs[0].retiring.insert(blue.rd, BTreeSet::from([prefix()]));
    let mut old = old;
    old.vrfs.truncate(1);
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vrfs, Arc::new(old.clone()), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let mut next = plan(&EDGE.replace("= [\"65001:10\"]", "= [\"65001:99\"]"));
    next.vrfs.truncate(1);
    let _sid_events = active.control_sid_events();
    lab.events.lock().unwrap().clear();
    lab.source.send_replace(VrfPrefixes::Unknown);
    active.probe(&rib, &stop, Some(&next)).await.unwrap();
    assert_eq!(active.vrfs[0].announced_count(), 2);
    let extra = Prefix::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24));
    lab.source
        .send_replace(VrfPrefixes::Known(BTreeSet::from([extra])));
    active.probe(&rib, &stop, Some(&next)).await.unwrap();
    assert_eq!(active.vrfs[0].announced_count(), 0);
    assert_eq!(*lab.events.lock().unwrap(), ["withdraw", "withdraw"]);
    // Abort the edit. The snapshot read above must not hide the new prefix.
    active.probe(&rib, &stop, Some(&old)).await.unwrap();
    assert_eq!(active.vrfs[0].announced, BTreeSet::from([extra]));
}

#[tokio::test(start_paused = true)]
async fn a_vrf_returns_after_its_sid_vanished_in_a_busy_main_table() {
    for import in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let rib = lab.rib();
        let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
        vrf.importing = import;
        step(&mut vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
        lab.rows.clear();
        for ready in [false, true] {
            // Every reread of the main table sees a route change.
            for claim in &mut vrf.claims {
                claim.guard.hold();
            }
            step(&mut vrf, &mut lab, &rib).await;
            assert_eq!(
                vrf.status.ready, ready,
                "import {import}: {}",
                vrf.status.reason
            );
        }
    }
}

#[tokio::test]
async fn a_stuck_removal_holds_only_its_own_table_and_sids() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let old = plan(EDGE);
    let mut vrfs = Vrf::resolve(old.clone());
    for vrf in &mut vrfs {
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.status.ready);
    }
    let (sid, action) = *vrfs[1].services.last().unwrap();
    let held = dir.path().join("held");
    std::fs::hard_link(
        dir.path().join(lab.receipts.sid_name(sid, action, 11)),
        &held,
    )
    .unwrap();
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vrfs, Arc::new(old), &rib)
        .await
        .unwrap();
    let extra = |name: &str, table: u32| {
        format!(
            "[[vrfs]]\nname = \"{name}\"\ndevice = \"{name}\"\ntable_id = {table}\nrd = \"65001:{table}\"\nexport_route_targets = [\"65001:{table}\"]\nlocator = \"site\"\n"
        )
    };
    // Blue used the functions 11 and 12. Same table, same SID, unrelated.
    let red = EDGE.split("[[vrfs]]\nname = \"blue\"").next().unwrap();
    let next = plan(&format!(
        "{}{}{}{}",
        red.replace("= [\"65001:10\"]", "= [\"65001:99\"]"),
        extra("table", 11),
        extra("sid", 12),
        extra("green", 20),
    ));
    let next = Arc::new(next);
    let stop = CancellationToken::new();
    let names = |active: &Active| -> Vec<String> {
        active.vrfs.iter().map(|v| v.status.name.clone()).collect()
    };
    for _ in 0..2 {
        let error = active.change(&next, &rib, &stop).await.unwrap_err();
        assert!(error.starts_with("blue: "), "{error}");
        assert_eq!(names(&active), ["red", "green"]);
        assert_eq!(active.retired.len(), 1);
        let want = next.vrfs[0].export_route_targets[0].to_extended_community();
        assert_eq!(active.vrfs[0].targets, [want]);
    }
    let (publish, status) = watch::channel(Vec::new());
    active.publish_failure(&publish, &next, "blue");
    let waiting: Vec<_> = status
        .borrow()
        .iter()
        .filter(|row| row.reason.contains("blue"))
        .map(|row| row.table_id)
        .collect();
    assert_eq!(waiting, [11, 12]);
    std::fs::remove_file(held).unwrap();
    // The mock rows do not exist on this host, so the receipt can go.
    active.change(&next, &rib, &stop).await.unwrap();
    assert_eq!(names(&active), ["red", "table", "sid", "green"]);
    assert!(active.retired.is_empty());
}

pub(super) fn ip(script: &str) {
    let status = std::process::Command::new("sh")
        .args(["-ec", script])
        .status()
        .unwrap();
    assert!(status.success(), "{script}");
}

fn ifindex(name: &str) -> u32 {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

// Run in the netns test container with `EVPN_LINUX_NETNS=1`.
#[test]
fn netns_replaced_vrf_releases_receipted_routes() {
    in_netns("srv6_edge::tests::netns_replaced_vrf_inner");
}

pub(super) fn in_netns(inner: &str) {
    if std::env::var("EVPN_LINUX_NETNS").as_deref() != Ok("1") {
        return;
    }
    let ns = format!("srv6-edge-{}", std::process::id());
    ip(&format!("ip netns add {ns}"));
    let output = std::process::Command::new("ip")
        .args(["netns", "exec", &ns])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--ignored", "--nocapture"])
        .arg(inner)
        .output()
        .unwrap();
    ip(&format!("ip netns delete {ns}"));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{text}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{text}");
}

pub(super) const NETNS_RED: &str = "mount -t proc -o nosuid,nodev,noexec proc /mnt
    ip link add uplink type dummy
    ip link set lo up
    ip link set uplink up
    ip -6 addr add fd00:111::1/64 dev uplink nodad
    echo 1 > /mnt/sys/net/vrf/strict_mode
    echo 1 > /mnt/sys/net/ipv6/conf/all/forwarding
    echo 1 > /mnt/sys/net/ipv4/ip_forward
    ip link add red type vrf table 10
    ip link set red up";

// Answer the import feed of an empty VPN table.
fn empty_vpn_rib() -> Rib {
    let (rib, mut rx) = mpsc::channel(8);
    let (changes, _) = tokio::sync::broadcast::channel(8);
    tokio::spawn(async move {
        while let Some(op) = rx.recv().await {
            match op {
                RibUpdate::SubscribeVpnChanges { reply } => {
                    let _ = reply.send(changes.subscribe());
                }
                RibUpdate::QueryVpnBestPage { reply, .. } => {
                    let _ = reply.send((Vec::new(), None));
                }
                _ => panic!("unexpected RIB command"),
            }
        }
    });
    rib
}

#[tokio::test]
#[ignore = "invoked by netns_replaced_vrf_releases_receipted_routes inside its namespace"]
async fn netns_replaced_vrf_inner() {
    ip(NETNS_RED);
    let mut with_red = plan(&EDGE.replace(
        "export_route_targets = [\"65001:10\"]",
        "export_route_targets = [\"65001:10\"]\nimport_route_targets = [\"65001:99\"]",
    ));
    with_red.vrfs.truncate(1);
    let (sid, action) = Vrf::resolve(with_red.clone())[0].services[0];
    for configured in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let pinned = directory(&dir);
        let mut kernel = Linux::connect(&pinned).await.unwrap();
        let (dev, old) = (ifindex("uplink"), ifindex("red"));
        let encap = |prefix: &str, metric| {
            Route::encap(
                prefix.parse().unwrap(),
                24,
                10,
                "fd00:2:2:a::".parse().unwrap(),
                rustbgpd_evpn_linux::linux::srv6::Mode::EncapRed,
                dev,
                metric,
            )
        };
        // What a crashed daemon leaves behind.
        let claim = kernel
            .receipts
            .open(sid, action, 10, Some((dev, old)))
            .unwrap()
            .unwrap();
        let local = claim.route;
        drop(claim);
        kernel.io.add(&local).await.unwrap();
        let ours = encap("10.1.0.0", SID_METRIC);
        let mut book = receipt::EncapBook::open(&kernel.receipts, 10, old).unwrap();
        book.reserve(ours, old).unwrap();
        book.sync().unwrap();
        drop(book);
        kernel.io.encap_add(&ours).await.unwrap();
        // The same prefix at another metric, and for the startup cleanup
        // also a row that only lacks a receipt.
        let mut foreign = vec![encap("10.1.0.0", 100)];
        if !configured {
            foreign.push(encap("10.2.0.0", SID_METRIC));
        }
        for row in &foreign {
            kernel.io.encap_add(row).await.unwrap();
        }
        ip("ip link delete red; ip link add red type vrf table 10; ip link set red up");
        assert_ne!(old, ifindex("red"));
        let rows = async |kernel: &mut Linux| -> Vec<Route> {
            kernel.io.encap_snapshot(10).await.unwrap().rows().collect()
        };
        assert!(rows(&mut kernel).await.contains(&ours), "survives its VRF");
        if configured {
            let (_plans, plans) = watch::channel(Arc::new(with_red.clone()));
            let mut owner = spawn(plans, true, &forwarding(), &empty_vpn_rib(), &pinned);
            let ready = tokio::time::timeout(
                Duration::from_secs(20),
                owner.status.wait_for(|rows| rows.iter().any(|v| v.ready)),
            )
            .await
            .is_ok();
            assert!(ready, "{:?}", *owner.status.borrow());
            assert_eq!(
                kernel.io.local_state(&local).await.unwrap(),
                LocalState::Exact
            );
            assert!(owner.withdraw().await);
            assert!(owner.cleanup(true).await);
        } else {
            receipt::Orphans::discover(&kernel.receipts, &plan(""))
                .unwrap()
                .retry(&mut kernel, &plan(""))
                .await
                .unwrap();
        }
        let left = rows(&mut kernel).await;
        assert_eq!(left.len(), foreign.len(), "{left:?}");
        for row in &foreign {
            assert!(left.contains(row), "{row:?} in {left:?}");
            kernel.io.encap_delete_confirmed(row).await.unwrap();
        }
        assert_eq!(
            kernel.io.local_state(&local).await.unwrap(),
            LocalState::Missing
        );
        // A clean stop can leave the import receipt behind, without slots.
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(entry.metadata().unwrap().len(), 0, "{entry:?}");
            assert_eq!(entry.file_name(), *kernel.receipts.encap_name(10));
        }
    }
}

#[tokio::test]
async fn a_retained_table_gets_the_new_sid_structure() {
    let old = plan(EDGE);
    let next = plan(&EDGE.replace("/48\"", "/48\"\nblock_len = 40"));
    let retained = super::live::retained_tables(&old, &next, |v| v.sids);
    assert_eq!(retained.get(&10), Some(&false));
    let fresh = Vrf::resolve(next.clone()).remove(0).announcement(prefix());
    let mut vrf = Vrf::resolve(old).remove(0);
    vrf.retarget(Vrf::resolve(next).remove(0));
    assert_eq!(vrf.announcement(prefix()).structure, fresh.structure);
    assert!(vrf.republish);
}

#[tokio::test]
async fn pending_sid_check_withdraws_only_known_losses_during_an_edit() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut vrfs = Vrf::resolve(plan(EDGE));
    let other = vrfs.pop().unwrap().rd;
    let vrf = &mut vrfs[0];
    step(vrf, &mut lab, &rib).await;
    vrf.retiring.insert(other, BTreeSet::from([prefix()]));
    lab.events.lock().unwrap().clear();
    for (snapshot, left) in [
        (VrfPrefixes::Unknown, 2),
        (VrfPrefixes::Known(BTreeSet::new()), 0),
    ] {
        lab.source.send_replace(snapshot);
        lab.device_error = Some(DataplaneError::Unanswered("interrupted".into()));
        let reason = vrf.withdraw_lost(&mut lab, "lo", &rib).await.unwrap_err();
        assert!(reason.starts_with("check pending:"), "{reason}");
        assert_eq!(vrf.announced_count(), left);
        assert!(vrf.verified);
    }
    assert_eq!(*lab.events.lock().unwrap(), ["withdraw", "withdraw"]);
}

// A pending edit cannot announce a prefix again, so it must not withdraw one
// that came back while the RIB was slow to answer.
#[tokio::test]
async fn a_prefix_that_returns_during_a_rib_wait_is_not_withdrawn() {
    let other = Prefix::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24));
    for open in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let both = VrfPrefixes::Known(BTreeSet::from([prefix(), other]));
        lab.source.send_replace(both.clone());
        let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
        let rib = lab.rib();
        step(&mut vrf, &mut lab, &rib).await;
        assert_eq!(vrf.announced.len(), 2);
        let (tx, mut rx) = mpsc::channel(8);
        let (reply, answer) = tokio::sync::oneshot::channel();
        let mut earlier = None;
        if open {
            vrf.unanswered = Some(super::Unanswered {
                rd: vrf.rd,
                prefix: prefix(),
                action: super::Action::Inject { fresh: false },
                answer,
            });
            earlier = Some(reply);
        }
        let source = lab.source.clone();
        source.send_replace(VrfPrefixes::Known(BTreeSet::new()));
        let (result, ()) = tokio::join!(vrf.withdraw_lost(&mut lab, "lo", &tx), async {
            let reply = match earlier {
                Some(reply) => reply,
                None => match rx.recv().await {
                    Some(RibUpdate::WithdrawVpn { reply, .. }) => reply,
                    _ => panic!("missing withdrawal"),
                },
            };
            source.send_replace(both);
            reply.send(Ok(())).unwrap();
        });
        result.unwrap();
        assert!(rx.try_recv().is_err(), "a second withdrawal");
        assert_eq!(vrf.announced.len(), if open { 2 } else { 1 });
    }
}

// The same while the withdrawal waits for room in a full mailbox.
#[tokio::test(start_paused = true)]
async fn a_prefix_that_returns_while_the_rib_mailbox_is_full_is_not_withdrawn() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let rib = lab.rib();
    step(&mut vrf, &mut lab, &rib).await;
    let (tx, mut rx) = mpsc::channel(1);
    let (reply, _answer) = tokio::sync::oneshot::channel();
    let key = Vrf::vpn_key(vrf.rd, prefix());
    assert!(tx.try_send(RibUpdate::WithdrawVpn { key, reply }).is_ok());
    let source = lab.source.clone();
    let present = source.send_replace(VrfPrefixes::Known(BTreeSet::new()));
    let (result, ()) = tokio::join!(vrf.withdraw_lost(&mut lab, "lo", &tx), async {
        // Paused time moves only when the withdrawal waits.
        tokio::time::sleep(Duration::from_millis(1)).await;
        source.send_replace(present);
        assert!(rx.recv().await.is_some());
    });
    result.unwrap();
    assert!(rx.try_recv().is_err(), "a withdrawal");
    assert_eq!(vrf.announced.len(), 1);
}

// A prefix that came back needs no withdrawal, so a mailbox that fills up
// before the earlier answer does not hold the turn.
#[tokio::test(start_paused = true)]
async fn a_returned_prefix_does_not_wait_for_the_rib_mailbox() {
    let other = Prefix::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24));
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let both = VrfPrefixes::Known(BTreeSet::from([prefix(), other]));
    lab.source.send_replace(both.clone());
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let rib = lab.rib();
    step(&mut vrf, &mut lab, &rib).await;
    let source = lab.source.clone();
    source.send_replace(VrfPrefixes::Known(BTreeSet::new()));
    let (tx, mut rx) = mpsc::channel(1);
    let (filler, _answer) = tokio::sync::oneshot::channel();
    let key = Vrf::vpn_key(vrf.rd, prefix());
    let (result, ()) = tokio::join!(vrf.withdraw_lost(&mut lab, "lo", &tx), async {
        let Some(RibUpdate::WithdrawVpn { reply, .. }) = rx.recv().await else {
            panic!("missing withdrawal");
        };
        source.send_replace(both);
        let filler = RibUpdate::WithdrawVpn { key, reply: filler };
        assert!(tx.try_send(filler).is_ok());
        reply.send(Ok(())).unwrap();
    });
    result.unwrap();
    assert_eq!(vrf.announced.len(), 1);
}

#[tokio::test]
async fn startup_shows_a_locked_orphan_until_the_last_receipt_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let pinned = directory(&dir);
    let receipts = Receipts::new(pinned.clone()).unwrap();
    let claim = receipts
        .open(
            "fd00:1:1:a::".parse().unwrap(),
            Behavior::Dt46,
            10,
            Some((7, 3)),
        )
        .unwrap()
        .unwrap();
    let (rib, _rx) = mpsc::channel(1);
    let empty = Arc::new(plan(""));
    let (tx, plans) = watch::channel(empty.clone());
    let start = std::time::Instant::now();
    let records = Records::default();
    let state = Arc::new(
        ForwardingState::new(&toml::from_str(SOURCE).unwrap()).with_restart_loss(
            crate::forwarding_state::RestartLoss {
                inherited: Arc::new(std::sync::OnceLock::from([None; 4])),
                until: start,
                writer: Box::new(records.clone()),
            },
        ),
    );
    let vpn = || LocalForwardingState::kernel_families(&*state).len();
    let retention = Duration::from_mins(62);
    LocalForwardingState::advertise_retention(&*state, retention);
    // What the last VRF left behind when it was removed at run time.
    state.set_srv6(true);
    let mut owner = spawn(plans, true, &state, &rib, &pinned);
    tokio::time::timeout(
        Duration::from_secs(5),
        owner.status.wait_for(|rows| {
            rows.len() == 1
                && rows[0].table_id == 10
                && !rows[0].ready
                && rows[0].reason.contains("retained")
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(vpn(), 2, "a SID may still be there");
    // A crash after the last receipt is gone must not hide the removal.
    let early = records.0.lock().unwrap().clone();
    let gone = std::time::Instant::now();
    receipts.forget(&claim).unwrap();
    tx.send_replace(empty);
    tokio::time::timeout(Duration::from_secs(5), owner.status.wait_for(Vec::is_empty))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.shutdown_families()[3] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("nothing of the last VRF is left, so a later stop ends no VPN forwarding");
    assert_eq!(state.shutdown_families(), [false; 4]);
    // A neighbor that was down meanwhile missed the withdrawals.
    assert_eq!(vpn(), 2, "its next OPEN must not claim the SIDs");
    let records = records.0.lock().unwrap().clone();
    assert_eq!(early[0].0, [false, false, false, true]);
    for (families, until) in &records {
        assert_eq!(*families, [false, false, false, true]);
        assert!(*until >= start + retention);
    }
    assert!(records.last().unwrap().1 >= gone + retention);
    assert!(owner.withdraw().await);
    assert!(owner.cleanup(true).await);
}

#[tokio::test(start_paused = true)]
async fn reconcile_injection_shares_one_deadline_and_keeps_possible_route_for_cleanup() {
    use tokio::time::{Duration, Instant, advance};

    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let (tx, mut rx) = mpsc::channel(1);
    let slot = tx.reserve().await.unwrap();
    let start = Instant::now();
    let ((), held) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(step(&mut vrf, &mut lab, &tx), async {
            advance(Duration::from_secs(4)).await;
            drop(slot);
            let Some(RibUpdate::InjectVpn { reply, .. }) = rx.recv().await else {
                panic!("missing injection");
            };
            reply
        })
    })
    .await
    .expect("reconcile waited past the RIB deadline");
    assert_eq!(start.elapsed(), crate::evpn_ack::RIB_ACK_TIMEOUT);
    assert!(!vrf.status.ready);
    assert!(
        vrf.status.reason.contains("timed out"),
        "{}",
        vrf.status.reason
    );
    assert_eq!(vrf.claims.len(), vrf.services.len());
    assert!(
        lab.rows
            .iter()
            .all(|row| matches!(row, Route::Local { .. }))
    );
    assert!(vrf.announced.contains(&prefix()));
    drop(held);
    let key = vrf.key(prefix());
    let withdrawn = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(vrf.drain(&mut lab, &tx), async {
            let Some(RibUpdate::WithdrawVpn { key: got, reply }) = rx.recv().await else {
                panic!("missing withdrawal");
            };
            assert_eq!(got, key);
            reply.send(Ok(())).unwrap();
        })
    })
    .await
    .expect("cleanup waited past the RIB deadline");
    withdrawn.0.unwrap();
    assert!(vrf.claims.is_empty());
    assert!(vrf.announced.is_empty());
}

#[tokio::test(start_paused = true)]
async fn reconcile_injection_admission_timeout_keeps_claims() {
    use tokio::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let (tx, mut rx) = mpsc::channel(1);
    let slot = tx.reserve().await.unwrap();
    let start = Instant::now();
    tokio::time::timeout(Duration::from_secs(6), step(&mut vrf, &mut lab, &tx))
        .await
        .expect("reconcile waited past the RIB deadline");
    assert_eq!(start.elapsed(), crate::evpn_ack::RIB_ACK_TIMEOUT);
    assert!(!vrf.status.ready);
    assert!(
        vrf.status.reason.contains("admission timed out"),
        "{}",
        vrf.status.reason
    );
    assert!(vrf.announced.is_empty());
    assert_eq!(vrf.claims.len(), vrf.services.len());
    assert!(
        lab.rows
            .iter()
            .any(|row| matches!(row, Route::Local { .. }))
    );
    assert!(rx.try_recv().is_err());
    drop(slot);
}

#[tokio::test(start_paused = true)]
async fn withdrawal_timeout_retains_announcement_and_claims_for_a_retry() {
    use tokio::time::{Duration, Instant, advance};

    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let rib = lab.rib();
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    assert!(vrf.announced.contains(&prefix()));
    lab.source.send_replace(VrfPrefixes::Known(BTreeSet::new()));
    let (tx, mut rx) = mpsc::channel(1);
    let start = Instant::now();
    let ((), held) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(step(&mut vrf, &mut lab, &tx), async {
            advance(Duration::from_millis(250)).await;
            let Some(RibUpdate::WithdrawVpn { reply, .. }) = rx.recv().await else {
                panic!("missing withdrawal");
            };
            reply
        })
    })
    .await
    .expect("withdrawal waited past the RIB deadline");
    assert_eq!(start.elapsed(), crate::evpn_ack::RIB_ACK_TIMEOUT);
    assert!(!vrf.status.ready);
    assert!(
        vrf.status.reason.contains("timed out"),
        "{}",
        vrf.status.reason
    );
    assert!(vrf.announced.contains(&prefix()));
    assert_eq!(vrf.claims.len(), vrf.services.len());
    drop(held);
    tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(step(&mut vrf, &mut lab, &tx), async {
            let Some(RibUpdate::WithdrawVpn { reply, .. }) = rx.recv().await else {
                panic!("missing retried withdrawal");
            };
            reply.send(Ok(())).unwrap();
        })
    })
    .await
    .expect("retried withdrawal waited past the RIB deadline");
    assert!(vrf.status.ready);
    assert!(vrf.announced.is_empty());
    assert_eq!(vrf.claims.len(), vrf.services.len());
}

#[tokio::test(start_paused = true)]
async fn timed_out_withdrawal_reinjects_when_the_prefix_returns() {
    use tokio::time::{Duration, advance};

    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let rib = lab.rib();
    step(&mut vrf, &mut lab, &rib).await;
    assert!(vrf.status.ready);
    assert!(vrf.announced.contains(&prefix()));
    lab.source.send_replace(VrfPrefixes::Known(BTreeSet::new()));
    let (tx, mut rx) = mpsc::channel(1);
    let ((), held) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(step(&mut vrf, &mut lab, &tx), async {
            advance(Duration::from_millis(250)).await;
            let Some(RibUpdate::WithdrawVpn { reply, .. }) = rx.recv().await else {
                panic!("missing withdrawal");
            };
            reply
        })
    })
    .await
    .expect("withdrawal waited past the RIB deadline");
    assert!(
        vrf.status.reason.contains("timed out"),
        "{}",
        vrf.status.reason
    );
    assert!(vrf.announced.contains(&prefix()));
    assert_eq!(vrf.claims.len(), vrf.services.len());
    drop(held);
    lab.source
        .send_replace(VrfPrefixes::Known(BTreeSet::from([prefix()])));
    tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(step(&mut vrf, &mut lab, &tx), async {
            let Some(RibUpdate::InjectVpn { reply, .. }) = rx.recv().await else {
                panic!("missing reinjection after a timed-out withdrawal");
            };
            reply.send(Ok(())).unwrap();
        })
    })
    .await
    .expect("reinjection waited past the RIB deadline");
    assert!(vrf.status.ready);
    assert!(vrf.announced.contains(&prefix()));
    assert_eq!(vrf.claims.len(), vrf.services.len());
}

#[tokio::test(start_paused = true)]
async fn a_slow_rib_gets_every_prefix_over_several_turns() {
    use tokio::time::{Duration, sleep};

    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let rib = lab.rib();
    let subnet = |n: u8| Prefix::V4(Ipv4Prefix::new([10, 0, n, 0].into(), 24));
    let many: BTreeSet<_> = (0..12).map(subnet).collect();
    lab.source.send_replace(VrfPrefixes::Known(many.clone()));
    step(&mut vrf, &mut lab, &rib).await;
    assert_eq!(vrf.announced, many);

    // The attributes of all routes change and one prefix goes away. The RIB
    // answers, but not all of it fits into the time of one turn.
    vrf.republish = true;
    let gone = subnet(3);
    let want: BTreeSet<_> = many.iter().copied().filter(|p| *p != gone).collect();
    lab.source.send_replace(VrfPrefixes::Known(want.clone()));
    let (tx, mut rx) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(op) = rx.recv().await {
            let (RibUpdate::InjectVpn { reply, .. } | RibUpdate::WithdrawVpn { reply, .. }) = op
            else {
                panic!("unexpected RIB command");
            };
            sleep(Duration::from_secs(1)).await;
            let _ = reply.send(Ok(()));
        }
    });
    for _ in 0..5 {
        step(&mut vrf, &mut lab, &tx).await;
    }
    assert!(vrf.status.ready, "{}", vrf.status.reason);
    assert_eq!(vrf.announced, want);
}

/// Every answer arrives after the turn that asked for it has ended. The next
/// turns use it, so the RIB gets each command once.
#[tokio::test(start_paused = true)]
async fn answers_that_are_always_late_still_reach_every_prefix() {
    use tokio::time::{Duration, sleep};

    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
    let subnet = |n: u8| Prefix::V4(Ipv4Prefix::new([10, 0, n, 0].into(), 24));
    let all: BTreeSet<_> = (0..3).map(subnet).collect();
    lab.source.send_replace(VrfPrefixes::Known(all.clone()));
    let (tx, mut rx) = mpsc::channel(8);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let log = sent.clone();
    tokio::spawn(async move {
        while let Some(op) = rx.recv().await {
            let (what, key, reply) = match op {
                RibUpdate::InjectVpn { route, reply } => ("inject", route.key, reply),
                RibUpdate::WithdrawVpn { key, reply } => ("withdraw", key, reply),
                _ => panic!("unexpected RIB command"),
            };
            log.lock().unwrap().push((what, key));
            sleep(crate::evpn_ack::RIB_ACK_TIMEOUT + Duration::from_secs(1)).await;
            let _ = reply.send(Ok(()));
        }
    });
    for _ in 0..4 {
        step(&mut vrf, &mut lab, &tx).await;
    }
    assert!(vrf.status.ready, "{}", vrf.status.reason);
    assert_eq!(vrf.announced, all);
    let rd = vrf.rd;
    let expected = |what, prefixes: &[Prefix]| -> Vec<_> {
        let keys = prefixes.iter().map(|&p| Vrf::vpn_key(rd, p));
        keys.map(|key| (what, key)).collect()
    };
    let mut log = expected("inject", &[subnet(0), subnet(1), subnet(2)]);
    assert_eq!(*sent.lock().unwrap(), log);

    // Two prefixes go away.
    log.extend(expected("withdraw", &[subnet(0), subnet(1)]));
    let want = BTreeSet::from([subnet(2)]);
    lab.source.send_replace(VrfPrefixes::Known(want.clone()));
    for _ in 0..3 {
        step(&mut vrf, &mut lab, &tx).await;
    }
    assert!(vrf.status.ready, "{}", vrf.status.reason);
    assert_eq!(vrf.announced, want);
    assert_eq!(*sent.lock().unwrap(), log);
}

/// What changes while an answer is late counts after that answer.
#[tokio::test(start_paused = true)]
async fn a_late_answer_does_not_hide_a_newer_change() {
    for (change, answer) in [
        ("targets", Ok(())),
        ("rd", Ok(())),
        ("gone", Ok(())),
        ("refused", Err(RibCommandError::Internal("full".into()))),
        ("sid", Ok(())),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let mut vrf = Vrf::resolve(plan(EDGE)).remove(0);
        let (tx, mut rx) = mpsc::channel(8);
        step(&mut vrf, &mut lab, &tx).await;
        let Ok(RibUpdate::InjectVpn { reply, .. }) = rx.try_recv() else {
            panic!("missing injection");
        };
        let old = vrf.key(prefix());
        assert!(vrf.announced.contains(&prefix()));
        let mut next = Vrf::resolve(plan(EDGE)).remove(0);
        match change {
            "targets" => next.targets = vec![],
            "rd" => next.rd = "65000:999".parse().unwrap(),
            "sid" => lab.present = false,
            _ => drop(lab.source.send_replace(VrfPrefixes::Known(BTreeSet::new()))),
        }
        vrf.retarget(next);
        reply.send(answer).unwrap();
        let rib = lab.rib();
        let mut seen = Vec::new();
        let (relay, mut relayed) = mpsc::channel(8);
        let forward = async {
            while let Some(op) = relayed.recv().await {
                seen.push(match &op {
                    RibUpdate::InjectVpn { route, .. } => {
                        ("inject", route.key, route.route_targets.len())
                    }
                    RibUpdate::WithdrawVpn { key, .. } => ("withdraw", *key, 0),
                    _ => panic!("unexpected RIB command"),
                });
                rib.send(op).await.unwrap();
            }
        };
        let turn = async {
            step(&mut vrf, &mut lab, &relay).await;
            drop(relay);
        };
        tokio::join!(turn, forward);
        let new = vrf.key(prefix());
        let expected = match change {
            "targets" => vec![("inject", old, 0)],
            "rd" => vec![("inject", new, 1), ("withdraw", old, 0)],
            "refused" => vec![],
            _ => vec![("withdraw", old, 0)],
        };
        assert_eq!(seen, expected, "{change}");
        assert_eq!(
            vrf.announced.contains(&prefix()),
            matches!(change, "targets" | "rd"),
            "{change}"
        );
        assert!(vrf.retiring.is_empty() && vrf.resend.is_empty(), "{change}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_open_rib_command_holds_only_an_edit_that_withdraws() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let mut red = Vrf::resolve(plan(EDGE)).remove(0);
    let (tx, mut rx) = mpsc::channel(8);
    step(&mut red, &mut lab, &tx).await;
    let Ok(RibUpdate::InjectVpn { reply: _open, .. }) = rx.try_recv() else {
        panic!("missing injection");
    };
    let (rd, table) = (red.rd, red.status.table_id);
    for (owner, held) in [(table, false), (table + 1, true)] {
        let owners = std::collections::HashMap::from([(rd, owner)]);
        let start = tokio::time::Instant::now();
        let result =
            super::live::hand_off_conflicts(std::slice::from_mut(&mut red), &owners, &tx).await;
        assert_eq!(result.is_err(), held);
        assert_eq!(start.elapsed() == Duration::ZERO, !held);
        assert!(rx.try_recv().is_err());
    }
}

#[test]
fn retained_evidence_is_not_retried_every_second() {
    use crate::kernel_route_notify::absence::{BACKOFF, UNCLEAR};

    assert_eq!(super::retry_after(receipt::RETAINED), BACKOFF);
    assert_eq!(super::retry_after(&format!("red: {UNCLEAR}")), BACKOFF);
    assert_eq!(super::retry_after("table disappeared"), PROBE_INTERVAL);
}

fn locator_plan(site: u8) -> ResolvedSrv6 {
    let mut p = plan(&EDGE.replace("fd00:1:1::", &format!("fd00:1:{site}::")));
    p.vrfs.truncate(1);
    p
}

#[tokio::test(start_paused = true)]
async fn live_locator_replacement_holds_both_sets_until_ack_then_grace() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let original = locator_plan(1);
    let replacement = locator_plan(2);
    let third = locator_plan(3);
    let mut red = Vrf::resolve(original.clone()).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let old = lab.rows[0];
    let sid = replacement.vrfs[0].sids.dt46.unwrap();
    let new = Route::local(sid, Behavior::Dt46, 10, 7, SID_METRIC);
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vec![red], Arc::new(original), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    active
        .change(&Arc::new(replacement), &rib, &stop)
        .await
        .unwrap();
    let (slow, mut rx) = mpsc::channel(1);
    let ((), ()) = tokio::join!(step(&mut active.vrfs[0], &mut lab, &slow), async {
        let Some(RibUpdate::InjectVpn { route, reply }) = rx.recv().await else {
            panic!("expected replacement")
        };
        assert_eq!(route.sid, sid);
        drop(reply);
    });
    assert_eq!(lab.rows, [old, new]);
    tokio::time::advance(Duration::from_secs(20)).await;
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    assert!(active.vrfs[0].status.ready);
    let third = Arc::new(third);
    tokio::time::advance(Duration::from_millis(9999)).await;
    active.change(&third, &rib, &stop).await.unwrap();
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    assert!(active.vrfs[0].status.reason.contains("retirement"));
    assert_eq!(active.vrfs[0].announced_count(), 1);
    assert_eq!(lab.rows, [old, new]);
    tokio::time::advance(Duration::from_millis(1)).await;
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    assert!(!lab.rows.contains(&old) && lab.rows.contains(&new));
    assert_eq!(
        active.vrfs[0].announcement(prefix()).sid,
        third.vrfs[0].sids.dt46.unwrap()
    );
    assert_eq!(lab.rows.len(), 2);
    assert!(!lab.events.lock().unwrap().contains(&"withdraw"));
    active.vrfs[0].drain(&mut lab, &rib).await.unwrap();
    assert_eq!(lab.rows, [] as [Route; 0]);
    assert!(!receipt::may_have_records(&directory(&dir)));
}

#[tokio::test(start_paused = true)]
async fn a_blocked_replacement_preserves_the_old_sid_and_can_be_undone() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let first = locator_plan(1);
    let mut red = Vrf::resolve(first.clone()).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let old = lab.rows[0];
    let second = locator_plan(2);
    let foreign = Route::local(
        second.vrfs[0].sids.dt46.unwrap(),
        Behavior::Dt4,
        90,
        7,
        SID_METRIC,
    );
    lab.rows.push(foreign);
    red.retarget(Vrf::resolve(second).remove(0));
    step(&mut red, &mut lab, &rib).await;
    assert!(!red.status.ready);
    assert_eq!(red.announced_count(), 1);
    assert_eq!(lab.rows, [old, foreign]);
    red.retarget(Vrf::resolve(first).remove(0));
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    assert_eq!(lab.rows, [old, foreign]);
    assert!(!lab.events.lock().unwrap().contains(&"withdraw"));
}

#[tokio::test(start_paused = true)]
async fn random_binding_histories_keep_exact_receipts_and_advertised_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut current = locator_plan(1);
    let mut red = Vrf::resolve(current.clone()).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let mut seed = 0x5eed_u32;
    for _ in 0..128 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let mut config = EDGE
            .split("[[vrfs]]\nname = \"blue\"")
            .next()
            .unwrap()
            .replace("fd00:1:1::", &format!("fd00:1:{}::", 1 + (seed >> 16) % 3));
        if seed & 0x100 != 0 {
            config.push_str("sid_behavior = \"per_family\"\n");
        }
        if seed & 0x200 != 0 {
            config = config.replace("device = \"red\"", "device = \"other\"");
        }
        if seed & 0x400 != 0 {
            config = config.replace("fd00:111::1", "fd00:111::2");
        }
        let next = plan(&config);
        let a = &current.vrfs[0];
        let b = &next.vrfs[0];
        let continuous = a.device == b.device
            && current.source_address == next.source_address
            && (a.sid_behavior == b.sid_behavior
                || a.locator != b.locator
                || current.locators[0].prefix != next.locators[0].prefix);
        assert_eq!(
            live::retained_tables(&current, &next, |v| v.sids).contains_key(&10),
            continuous
        );
        let fresh = Vrf::resolve(next.clone()).remove(0);
        let expected = fresh.announcement(prefix());
        let old = lab.rows.clone();
        if continuous {
            red.retarget(fresh);
        } else {
            red.drain(&mut lab, &rib).await.unwrap();
            assert_eq!(lab.rows, [] as [Route; 0]);
            assert!(!receipt::may_have_records(&directory(&dir)));
            red = fresh;
        }
        step(&mut red, &mut lab, &rib).await;
        assert!(red.status.ready, "{}", red.status.reason);
        assert_eq!(red.announcement(prefix()).sid, expected.sid);
        assert_eq!(red.announcement(prefix()).next_hop, expected.next_hop);
        if continuous {
            assert!(old.iter().all(|row| lab.rows.contains(row)));
        }
        tokio::time::advance(Duration::from_secs(11)).await;
        step(&mut red, &mut lab, &rib).await;
        assert_eq!(lab.rows.len(), red.services.len());
        for &(sid, behavior) in &red.services {
            assert!(
                lab.rows
                    .contains(&Route::local(sid, behavior, 10, 7, SID_METRIC))
            );
            assert!(
                dir.path()
                    .join(lab.receipts.sid_name(sid, behavior, 10))
                    .exists()
            );
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            lab.rows.len()
        );
        current = next;
    }
}

async fn steps(vrf: &mut Vrf, lab: &mut Lab, rib: &Rib, count: usize) {
    for _ in 0..count {
        tokio::time::advance(Duration::from_secs(1)).await;
        step(vrf, lab, rib).await;
    }
}

fn foreign(sid: Option<Ipv6Addr>) -> Route {
    Route::local(sid.unwrap(), Behavior::Dt4, 90, 7, SID_METRIC)
}

#[tokio::test(start_paused = true)]
async fn a_locator_that_never_worked_can_be_replaced_live() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let (first, second) = (locator_plan(1), locator_plan(2));
    let taken = foreign(first.vrfs[0].sids.dt46);
    lab.rows.push(taken);
    let mut red = Vrf::resolve(first).remove(0);
    step(&mut red, &mut lab, &rib).await;
    assert!(!red.status.ready);
    red.retarget(Vrf::resolve(second.clone()).remove(0));
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready, "{}", red.status.reason);
    assert_eq!(
        red.announcement(prefix()).sid,
        second.vrfs[0].sids.dt46.unwrap()
    );
    steps(&mut red, &mut lab, &rib, 11).await;
    assert_eq!(lab.rows.len(), 2);
    assert!(red.status.ready && lab.rows.contains(&taken));
}

// The published set is lost, and its receipt is the only proof of the old
// VRF interface for an installed import. The new set waits for that import.
#[tokio::test(start_paused = true)]
async fn a_replacement_waits_for_imports_of_the_old_interface() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let importing = |site: u8| {
        let mut p = locator_plan(site);
        p.vrfs[0].import_route_targets = p.vrfs[0].export_route_targets.clone();
        Vrf::resolve(p).remove(0)
    };
    let mut red = importing(1);
    step(&mut red, &mut lab, &rib).await;
    assert!(red.status.ready);
    let old = red.services[0];
    lab.vrf_index += 1;
    lab.rows = vec![Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        "fd00:2:2:1::".parse().unwrap(),
        rustbgpd_evpn_linux::linux::srv6::Mode::EncapRed,
        7,
        SID_METRIC,
    )];
    red.retarget(importing(2));
    steps(&mut red, &mut lab, &rib, 3).await;
    assert_eq!(red.announced_count(), 0);
    assert_eq!(lab.rows.len(), 1);
    assert!(
        dir.path()
            .join(lab.receipts.sid_name(old.0, old.1, 10))
            .exists()
    );
    lab.rows.clear();
    steps(&mut red, &mut lab, &rib, 60).await;
    assert!(red.status.ready, "{}", red.status.reason);
    assert_eq!(lab.rows.len(), 1);
    assert_eq!(red.claims[0].vrf_index, lab.vrf_index);
}

// DT4 of the new pair goes in, DT6 is refused. The VRF device is created
// again, then the obstacle goes away.
#[tokio::test(start_paused = true)]
async fn a_half_installed_replacement_survives_a_new_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let edge = |site: u8| {
        let mut p = plan(&EDGE.replace("fd00:1:1::", &format!("fd00:1:{site}::")));
        p.vrfs.remove(0);
        p
    };
    let mut blue = Vrf::resolve(edge(1)).remove(0);
    step(&mut blue, &mut lab, &rib).await;
    assert!(blue.status.ready);
    let next = edge(2);
    lab.rows.push(foreign(next.vrfs[0].sids.dt6));
    blue.retarget(Vrf::resolve(next).remove(0));
    step(&mut blue, &mut lab, &rib).await;
    assert!(blue.status.reason.contains("replacement SID pending"));
    assert_eq!(blue.announced_count(), 1);
    // No half of the new pair stays behind.
    assert_eq!(lab.rows.len(), 3);
    lab.vrf_index += 1;
    lab.rows.clear();
    steps(&mut blue, &mut lab, &rib, 15).await;
    assert!(blue.status.ready, "{}", blue.status.reason);
    assert_eq!(lab.rows.len(), 2);
    assert!(blue.claims.iter().all(|c| c.vrf_index == lab.vrf_index));
}

fn per_family(site: u8) -> ResolvedSrv6 {
    let mut p = plan(
        &EDGE
            .replace("fd00:1:1::", &format!("fd00:1:{site}::"))
            .replace(
                "locator = \"site\"\n[[vrfs]]",
                "locator = \"site\"\nsid_behavior = \"per_family\"\n[[vrfs]]",
            )
            .replace("table_id = 11", "table_id = 31"),
    );
    p.vrfs.truncate(1);
    assert_eq!(p.vrfs[0].sids.dt4, locator_plan(site).vrfs[0].sids.dt46);
    p
}

// The first SID is published and the second cannot be installed. The third
// plan gives the address of the first SID another action.
#[tokio::test(start_paused = true)]
async fn an_edit_after_a_blocked_one_respects_the_sid_still_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let (first, second, third) = (locator_plan(1), locator_plan(2), per_family(1));
    let mut red = Vrf::resolve(first.clone()).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let old = lab.rows[0];
    lab.rows.push(foreign(second.vrfs[0].sids.dt46));
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vec![red], Arc::new(first), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    active.change(&Arc::new(second), &rib, &stop).await.unwrap();
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    let reason = &active.vrfs[0].status.reason;
    assert!(reason.contains("replacement SID pending"), "{reason}");
    active.change(&Arc::new(third), &rib, &stop).await.unwrap();
    assert_eq!(*lab.events.lock().unwrap().last().unwrap(), "withdraw");
    assert!(!receipt::may_have_records(&directory(&dir)));
    // `change` works on this host, which never had the fake row.
    lab.rows.retain(|row| *row != old);
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    let red = &active.vrfs[0];
    assert!(red.status.ready, "{}", red.status.reason);
}

#[tokio::test(start_paused = true)]
async fn an_undo_or_a_new_action_does_not_wait_for_the_grace_time() {
    for undo in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let rib = lab.rib();
        let mut red = Vrf::resolve(locator_plan(1)).remove(0);
        step(&mut red, &mut lab, &rib).await;
        let old = lab.rows[0];
        red.retarget(Vrf::resolve(locator_plan(2)).remove(0));
        step(&mut red, &mut lab, &rib).await;
        assert!(red.status.ready && lab.rows.len() == 2);
        lab.events.lock().unwrap().clear();
        let next = if undo { locator_plan(1) } else { per_family(1) };
        let fresh = Vrf::resolve(next.clone()).remove(0);
        red.retarget(Vrf::resolve(next).remove(0));
        step(&mut red, &mut lab, &rib).await;
        assert!(red.status.ready, "{}", red.status.reason);
        assert_eq!(
            red.announcement(prefix()).sid,
            fresh.announcement(prefix()).sid
        );
        assert_eq!(red.status.functions, fresh.status.functions);
        assert_eq!(red.status.sid_behavior, fresh.status.sid_behavior);
        let events = std::mem::take(&mut *lab.events.lock().unwrap());
        assert!(!events.contains(&"withdraw"));
        assert_eq!(events[events.len() - 2..], ["readback", "inject"]);
        assert_eq!(lab.rows.contains(&old), undo);
        steps(&mut red, &mut lab, &rib, 11).await;
        assert!(red.status.ready);
        assert_eq!(lab.rows.len(), red.services.len());
    }
}

#[tokio::test(start_paused = true)]
async fn a_returning_prefix_gets_the_new_sid_before_the_grace_time_starts() {
    let other = Prefix::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24));
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let source = lab.source.clone();
    let both = VrfPrefixes::Known(BTreeSet::from([prefix(), other]));
    source.send_replace(both.clone());
    let mut red = Vrf::resolve(locator_plan(1)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let old = lab.rows[0];
    red.retarget(Vrf::resolve(locator_plan(2)).remove(0));
    source.send_replace(VrfPrefixes::Known(BTreeSet::from([other])));
    let (slow, mut rx) = mpsc::channel(1);
    let ((), ()) = tokio::join!(step(&mut red, &mut lab, &slow), async {
        let Some(RibUpdate::InjectVpn { route, reply }) = rx.recv().await else {
            panic!("missing injection");
        };
        assert_eq!(
            route.key,
            Vrf::vpn_key(route.key.route_distinguisher, other)
        );
        source.send_replace(both);
        reply.send(Ok(())).unwrap();
    });
    assert!(red.announced.contains(&prefix()));
    // The prefixes become unknown, so the returned one keeps its old SID.
    lab.source.send_replace(VrfPrefixes::Unknown);
    steps(&mut red, &mut lab, &rib, 20).await;
    assert!(lab.rows.contains(&old), "the old SID is still announced");
    lab.source
        .send_replace(VrfPrefixes::Known(BTreeSet::from([prefix(), other])));
    steps(&mut red, &mut lab, &rib, 12).await;
    assert!(red.status.ready && !lab.rows.contains(&old));
}

#[tokio::test(start_paused = true)]
async fn a_stuck_former_sid_does_not_hold_another_vrf_or_edit() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let (first, second) = (locator_plan(1), locator_plan(2));
    let sid = first.vrfs[0].sids.dt46.unwrap();
    let mut red = Vrf::resolve(first.clone()).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let name = lab.receipts.sid_name(sid, Behavior::Dt46, 10);
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vec![red], Arc::new(first.clone()), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    active.change(&Arc::new(second), &rib, &stop).await.unwrap();
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    let held = dir.path().join("held");
    std::fs::hard_link(dir.path().join(name), &held).unwrap();
    steps(&mut active.vrfs[0], &mut lab, &rib, 15).await;
    let stuck = |active: &Active| {
        let reason = &active.vrfs[0].status.reason;
        let want = format!("former SID {sid} not removed");
        assert!(reason.contains(&want), "{reason}");
        assert_eq!(active.vrfs[0].announced_count(), 1);
    };
    stuck(&active);
    // Both the edit of red and the new VRF take effect.
    let third = plan(&EDGE.replace("fd00:1:1::", "fd00:1:3::"));
    active
        .change(&Arc::new(third.clone()), &rib, &stop)
        .await
        .unwrap();
    assert_eq!(active.vrfs[1].status.table_id, 11);
    for vrf in &mut active.vrfs {
        steps(vrf, &mut lab, &rib, 15).await;
    }
    stuck(&active);
    assert_eq!(
        active.vrfs[0].announcement(prefix()).sid,
        third.vrfs[0].sids.dt46.unwrap()
    );
    assert!(active.vrfs[1].status.ready);
    // A new device drains the VRF. What is left goes to its next binding.
    let mut moved = third;
    moved.vrfs[0].device = "other".into();
    let released: Vec<_> = active.vrfs[0].services.iter().map(|s| s.0).collect();
    active
        .change(&Arc::new(moved.clone()), &rib, &stop)
        .await
        .unwrap();
    assert!(active.retired.is_empty());
    lab.rows
        .retain(|r| !matches!(r, Route::Local { sid, .. } if released.contains(sid)));
    step(&mut active.vrfs[0], &mut lab, &rib).await;
    stuck(&active);
    // Only an edit that needs this very SID waits, with the routes in place.
    let mut back = moved;
    back.locators.clone_from(&first.locators);
    back.vrfs[0].sids = first.vrfs[0].sids;
    back.vrfs.truncate(1);
    active.change(&Arc::new(back), &rib, &stop).await.unwrap();
    steps(&mut active.vrfs[0], &mut lab, &rib, 3).await;
    stuck(&active);
    std::fs::remove_file(held).unwrap();
    steps(&mut active.vrfs[0], &mut lab, &rib, 15).await;
    let red = &active.vrfs[0];
    assert!(red.status.ready, "{}", red.status.reason);
    assert_eq!(red.announcement(prefix()).sid, sid);
}

// The RIB refused to release blue's RD, so the edit that swaps the RDs is
// retried. Red has given its RD up and must not announce under it again.
#[tokio::test(start_paused = true)]
async fn a_handed_off_rd_stays_withdrawn_while_old_sids_retire() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let second = plan(&EDGE.replace("fd00:1:1::", "fd00:1:2::"));
    let mut vrfs = Vrf::resolve(plan(EDGE));
    for (vrf, next) in vrfs.iter_mut().zip(Vrf::resolve(second.clone())) {
        step(vrf, &mut lab, &rib).await;
        vrf.retarget(next);
        step(vrf, &mut lab, &rib).await;
        assert!(vrf.retiring() && vrf.status.ready);
    }
    let mut swapped = second.clone();
    swapped.vrfs[0].rd = second.vrfs[1].rd;
    swapped.vrfs[1].rd = second.vrfs[0].rd;
    let swapped = Arc::new(swapped);
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vrfs, Arc::new(second), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let _sid_events = active.control_sid_events();
    let (tx, mut rx) = mpsc::channel(4);
    let [red, blue] = [0, 1].map(|i: usize| active.vrfs[i].key(prefix()));
    let (result, ()) = tokio::join!(active.change(&swapped, &tx, &stop), async {
        answer_vpn_withdraw(&mut rx, red, Ok(())).await;
        let busy = Err(RibCommandError::internal("busy"));
        answer_vpn_withdraw(&mut rx, blue, busy).await;
    });
    result.unwrap_err();
    lab.events.lock().unwrap().clear();
    active.probe(&rib, &stop, Some(&swapped)).await.unwrap();
    assert_eq!(active.vrfs[0].announced_count(), 0);
    assert!(!lab.events.lock().unwrap().contains(&"inject"));
}

// The RIB has not taken the replacement yet, so its route needs the old SID.
#[tokio::test(start_paused = true)]
async fn a_retiring_sid_that_vanishes_before_the_answer_returns_or_is_reported() {
    for taken in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let mut red = Vrf::resolve(locator_plan(1)).remove(0);
        let rib = lab.rib();
        step(&mut red, &mut lab, &rib).await;
        let old = lab.rows[0];
        let Route::Local { sid, .. } = old else {
            panic!("SID route");
        };
        red.retarget(Vrf::resolve(locator_plan(2)).remove(0));
        let (slow, mut rx) = mpsc::channel(1);
        let ((), answer) = tokio::join!(step(&mut red, &mut lab, &slow), async {
            match rx.recv().await {
                Some(RibUpdate::InjectVpn { reply, .. }) => reply,
                _ => panic!("missing injection"),
            }
        });
        assert!(red.retiring());
        lab.rows.retain(|row| *row != old);
        if taken {
            lab.rows.push(foreign(Some(sid)));
        }
        step(&mut red, &mut lab, &slow).await;
        assert_eq!(lab.rows.contains(&old), !taken);
        let reason = &red.status.reason;
        assert_eq!(
            reason.contains("retiring SID still in use"),
            taken,
            "{reason}"
        );
        assert_eq!(red.announced_count(), 1);
        // With the answer, nothing of ours needs the old SID any more.
        answer.send(Ok(())).unwrap();
        step(&mut red, &mut lab, &rib).await;
        step(&mut red, &mut lab, &rib).await;
        assert!(red.status.ready, "{}", red.status.reason);
        lab.rows.retain(|row| *row != old);
        step(&mut red, &mut lab, &rib).await;
        assert!(red.status.ready && !lab.rows.contains(&old));
    }
}

#[tokio::test(start_paused = true)]
async fn repeated_undos_behind_a_stuck_sid_keep_one_former_set() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let rib = lab.rib();
    let mut red = Vrf::resolve(locator_plan(1)).remove(0);
    step(&mut red, &mut lab, &rib).await;
    let name = lab.receipts.sid_name(red.services[0].0, Behavior::Dt46, 10);
    red.retarget(Vrf::resolve(locator_plan(2)).remove(0));
    step(&mut red, &mut lab, &rib).await;
    let held = dir.path().join("held");
    std::fs::hard_link(dir.path().join(name), &held).unwrap();
    steps(&mut red, &mut lab, &rib, 12).await;
    assert_eq!(red.former.len(), 1);
    for site in [1, 2, 1, 2, 1, 2] {
        red.retarget(Vrf::resolve(locator_plan(site)).remove(0));
        step(&mut red, &mut lab, &rib).await;
    }
    assert_eq!(red.former.len(), 1);
    std::fs::remove_file(held).unwrap();
    steps(&mut red, &mut lab, &rib, 12).await;
    assert!(red.status.ready && red.former.is_empty());
    assert_eq!(lab.rows.len(), 1);
}

// Edits, late RIB answers, a new device and obstacles at any time. A route
// in the RIB always has its SID, and a replaced SID stays ten seconds.
#[tokio::test(start_paused = true)]
async fn random_edits_never_leave_an_announced_sid_without_its_route() {
    for seed in 0..12_u32 {
        random_rotations(seed).await;
    }
}

#[expect(clippy::too_many_lines, reason = "one history and its checks")]
async fn random_rotations(seed: u32) {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let (rib, mut commands) = mpsc::channel::<RibUpdate>(8);
    // The announced SID of the one prefix, and when each SID was replaced.
    let announced = Arc::new(Mutex::new(None::<Ipv6Addr>));
    let replaced = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let late = Arc::new(Mutex::new(false));
    let (now, past, slow) = (announced.clone(), replaced.clone(), late.clone());
    tokio::spawn(async move {
        while let Some(command) = commands.recv().await {
            let wait = std::mem::take(&mut *slow.lock().unwrap());
            if wait {
                tokio::time::sleep(RIB_ACK_TIMEOUT + Duration::from_secs(1)).await;
            }
            let (next, reply) = match command {
                RibUpdate::InjectVpn { route, reply } => (Some(route.sid), reply),
                RibUpdate::WithdrawVpn { reply, .. } => (None, reply),
                _ => panic!("unexpected RIB command"),
            };
            let before = std::mem::replace(&mut *now.lock().unwrap(), next);
            if let Some(sid) = before.filter(|_| before != next) {
                past.lock().unwrap().insert(sid, Instant::now());
            }
            let _ = reply.send(Ok(()));
        }
    });
    let mut random = seed.wrapping_mul(7919).wrapping_add(0x5eed);
    let mut roll = |n: u32| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 16) % n
    };
    let target = |site: u32, split: u32| {
        let site = u8::try_from(1 + site).unwrap();
        if split == 0 {
            per_family(site)
        } else {
            locator_plan(site)
        }
    };
    let is_foreign = |r: &Route| matches!(r, Route::Local { vrf_table: 90, .. });
    let has = |rows: &[Route], sid: Ipv6Addr| {
        rows.iter()
            .any(|r| matches!(r, Route::Local { sid: s, .. } if *s == sid))
    };
    let mut current = locator_plan(1);
    let mut red = Vrf::resolve(current.clone()).remove(0);
    // A withdrawal can be late after the routes have gone with the device.
    let mut lost = false;
    for turn in 0..150 {
        let before = lab.rows.clone();
        let mut excused = false;
        match roll(10) {
            0..=2 => {
                let next = target(roll(3), roll(3));
                let mut published = current.clone();
                published.vrfs[0].sids = red.published_sids();
                let fresh = Vrf::resolve(next.clone()).remove(0);
                // An address that gets another action cannot keep its route.
                excused = red
                    .sets()
                    .flat_map(|set| &set.services)
                    .any(|a| fresh.services.iter().any(|b| a.0 == b.0 && a.1 != b.1));
                if published.continuous_tables(&next).contains(&10) {
                    red.retarget(fresh);
                } else {
                    excused = true;
                    // A route of someone else at the address ends no earlier.
                    while red.drain(&mut lab, &rib).await.is_err() {
                        lab.rows.retain(|r| !is_foreign(r));
                        tokio::time::advance(Duration::from_secs(1)).await;
                    }
                    red = fresh;
                }
                current = next;
            }
            3 => {
                // The device and every route on it go, and it returns.
                lab.vrf_index += 1;
                lab.rows.retain(is_foreign);
                (excused, lost) = (true, true);
            }
            4 => {
                let sid = target(roll(3), roll(3)).vrfs[0].sids.addresses().next();
                if !has(&lab.rows, sid.unwrap()) {
                    lab.rows.push(foreign(sid));
                }
            }
            5 | 6 => lab.rows.retain(|r| !is_foreign(r)),
            7 => *late.lock().unwrap() = true,
            _ => (),
        }
        tokio::time::advance(Duration::from_secs(u64::from(1 + roll(4)))).await;
        step(&mut red, &mut lab, &rib).await;
        let owned: Vec<_> = lab
            .rows
            .iter()
            .copied()
            .filter(|r| !is_foreign(r))
            .collect();
        lost &= !red.status.ready;
        if let Some(sid) = *announced.lock().unwrap() {
            assert!(
                lost || has(&owned, sid),
                "seed {seed} turn {turn}: {sid} is announced without a route"
            );
        }
        for route in before.iter().filter(|r| !is_foreign(r)) {
            let Route::Local { sid, .. } = *route else {
                continue;
            };
            if !excused
                && !has(&owned, sid)
                && let Some(since) = replaced.lock().unwrap().get(&sid)
            {
                assert!(
                    since.elapsed() >= Duration::from_secs(10),
                    "seed {seed} turn {turn}: {sid} went {:?} after its replacement",
                    since.elapsed()
                );
            }
        }
    }
    lab.rows.retain(|r| !is_foreign(r));
    steps(&mut red, &mut lab, &rib, 60).await;
    assert!(red.status.ready, "seed {seed}: {}", red.status.reason);
    assert_eq!(red.published_sids(), current.vrfs[0].sids);
    assert_eq!(lab.rows.len(), red.services.len(), "seed {seed}");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        lab.rows.len()
    );
}
