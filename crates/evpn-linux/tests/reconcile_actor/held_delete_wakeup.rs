//! The actor wakes when a held retired nexthop ID is due for its
//! recheck. A pass that ends without a counted check must still move
//! that deadline, or the actor reruns the pass without pause.

use super::*;

/// Upper bounds on reports in 300 s of paused time. Unreadable inventory
/// retries on backoff (about 50 passes); a failing check adds a few.
const MAX_RETRY_PASSES: usize = 100;
const MAX_CHECK_PASSES: usize = 12;
const RUN_SECS: u64 = 300;
/// Injected failures are capped so a looping actor runs out of them and
/// the test ends instead of hanging.
const FAILURES: usize = 5_000;

fn foreign_row(h: &Harness, id: u32) {
    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(99),
            dst: None,
            nh_id: Some(id),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );
}

fn fail_checks(h: &Harness, n: usize) {
    for _ in 0..n {
        h.handle
            .inject_fdb_nexthop_references_failure(rustbgpd_evpn_linux::DataplaneError::Io(
                std::io::Error::new(std::io::ErrorKind::TimedOut, "census timed out"),
            ));
    }
}

fn multi_homed_macs(m: u8, remote: &str, alias: &str, seg: u8) -> RemoteMacTable {
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(m), entry_multi_homed(remote, &[alias], seg))
        .unwrap();
    macs.build()
}

/// A nexthop group retired while a foreign FDB row still names it.
async fn held_group() -> (Harness, EvpnInstanceTable) {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(
            1,
            inst.clone(),
            multi_homed_macs(1, "10.0.0.2", "10.0.0.3", 7),
        ))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    let id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();
    foreign_row(&h, id);
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let r = wait_for_generation(&mut h, 2).await;
    assert_eq!(r.fdb_nexthops.pending_delete_held_count, 3);
    (h, inst)
}

/// Retire a second group while every reference check fails, so a newly
/// retired ID is queued next to the held one.
async fn retire_second_group_with_failing_checks(h: &mut Harness, inst: &EvpnInstanceTable) {
    h.intent_tx
        .send(intent(
            3,
            inst.clone(),
            multi_homed_macs(2, "10.0.0.4", "10.0.0.5", 8),
        ))
        .unwrap();
    wait_for_generation(h, 3).await;
    fail_checks(h, FAILURES);
    h.intent_tx
        .send(intent(4, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let r = wait_for_generation(h, 4).await;
    assert_eq!(r.fdb_nexthops.pending_delete_held_count, 3);
    assert_eq!(r.fdb_nexthops.pending_delete_count, 6);
}

/// Reports seen over `RUN_SECS` of paused time.
async fn passes_over_five_minutes(h: &mut Harness) -> usize {
    let mut total = 0;
    for _ in 0..RUN_SECS {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..500 {
            total += h.try_drain_reports().await.len();
        }
    }
    total
}

#[tokio::test(start_paused = true)]
async fn held_id_with_healthy_checks_does_not_loop() {
    let (mut h, _) = held_group().await;
    let passes = passes_over_five_minutes(&mut h).await;
    assert!(passes < MAX_CHECK_PASSES, "{passes} passes");
}

#[tokio::test(start_paused = true)]
async fn held_id_does_not_loop_when_link_inventory_is_unreadable() {
    let (mut h, _) = held_group().await;
    for _ in 0..FAILURES {
        h.handle.inject_probe_dump_failure();
    }
    let passes = passes_over_five_minutes(&mut h).await;
    assert!(passes < MAX_RETRY_PASSES, "{passes} passes");
}

#[tokio::test(start_paused = true)]
async fn held_id_does_not_loop_when_fdb_snapshot_is_unreadable() {
    let (mut h, _) = held_group().await;
    for _ in 0..FAILURES {
        h.handle.inject_snapshot_dump_failure();
    }
    let passes = passes_over_five_minutes(&mut h).await;
    assert!(passes < MAX_RETRY_PASSES, "{passes} passes");
}

#[tokio::test(start_paused = true)]
async fn held_and_new_ids_do_not_loop_when_reference_check_fails() {
    let (mut h, inst) = held_group().await;
    retire_second_group_with_failing_checks(&mut h, &inst).await;
    let passes = passes_over_five_minutes(&mut h).await;
    assert!(passes < MAX_CHECK_PASSES, "{passes} passes");
}

#[tokio::test(start_paused = true)]
async fn held_and_new_ids_do_not_loop_when_reference_check_times_out() {
    let (mut h, inst) = held_group().await;
    retire_second_group_with_failing_checks(&mut h, &inst).await;
    h.handle
        .delay_fdb_nexthop_references(Duration::from_secs(5));
    let passes = passes_over_five_minutes(&mut h).await;
    assert!(passes < MAX_CHECK_PASSES, "{passes} passes");
}

/// A group still named by a foreign row survives shutdown, and so do its
/// members.
#[tokio::test(start_paused = true)]
async fn shutdown_keeps_a_referenced_nexthop_group() {
    let (h, _) = held_group().await;
    let handle = h.handle.clone();
    let before = handle.nexthop_ops().len();
    assert_eq!(before, 3);
    h.shutdown.cancel();
    h.actor_join.await.unwrap();
    assert_eq!(handle.nexthop_ops().len(), before);
}
