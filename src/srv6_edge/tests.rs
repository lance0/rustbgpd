use super::*;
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

// No runtime at all: an accidental spawn or opening a request driver fails.
#[test]
fn disabled_creates_no_owner_or_kernel_state() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, mut rx) = mpsc::channel(1);
    assert!(spawn(plan(""), &rib, &directory(&dir)).is_none());
    assert!(rx.try_recv().is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

struct Lab {
    quiet: bool,
    reads: usize,
    receipts: Receipts,
    rows: Vec<Route>,
    present: bool,
    vrf_index: u32,
    reject_readback: bool,
    device_error: Option<DataplaneError>,
    source: watch::Sender<VrfPrefixes>,
    events: Arc<Mutex<Vec<&'static str>>>,
}
fn prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new("192.0.2.0".parse().unwrap(), 24))
}
impl Lab {
    fn new(dir: &tempfile::TempDir) -> Self {
        Self {
            quiet: false,
            reads: 0,
            receipts: Receipts::new(directory(dir)).unwrap(),
            rows: vec![],
            present: true,
            vrf_index: 9,
            reject_readback: false,
            device_error: None,
            source: watch::channel(VrfPrefixes::Known(BTreeSet::from([prefix()]))).0,
            events: Arc::default(),
        }
    }
    fn rib(&self) -> Rib {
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
async fn step(vrf: &mut Vrf, lab: &mut Lab, rib: &Rib) {
    let result = vrf
        .reconcile(lab, "uplink", rib, &CancellationToken::new())
        .await;
    vrf.report(result);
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
