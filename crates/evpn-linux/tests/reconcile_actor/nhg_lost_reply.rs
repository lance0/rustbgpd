//! Rejected and unanswered nexthop-group FDB row writes. A new
//! snapshot decides whether a write landed or lost its dependency.

use super::*;
use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

const VTEPS: [&str; 2] = ["10.0.0.2", "10.0.0.3"];

fn instances() -> EvpnInstanceTable {
    one_instance_table(instance(100, Some("br100"), "10.0.0.1"))
}

/// Remote MACs that all share one multihomed segment.
fn grouped(macs: &[u8]) -> RemoteMacTable {
    let mut table = RemoteMacTable::builder();
    for &id in macs {
        table
            .insert(
                vni(100),
                mac(id),
                entry_multi_homed(VTEPS[0], &[VTEPS[1]], 7),
            )
            .unwrap();
    }
    table.build()
}

fn install(id: u8, convert_from_dst: bool) -> DataplaneOp {
    DataplaneOp::InstallFdbNhg {
        vni: vni(100),
        mac: mac(id),
        vlan: None,
        group_key: group_key(),
        members: VTEPS.iter().map(|ip| ipa(ip)).collect(),
        standby: None,
        convert_from_dst,
    }
}

fn remove(id: u8) -> DataplaneOp {
    DataplaneOp::RemoveFdbNhg {
        vni: vni(100),
        mac: mac(id),
        vlan: None,
        group_key: group_key(),
    }
}

fn group_key() -> rustbgpd_evpn_linux::group_state::AliasGroupKey {
    rustbgpd_evpn_linux::group_state::AliasGroupKey::new(
        vni(100),
        EthernetSegmentIdentifier::new([7; 10]),
        EthernetTagId(0),
    )
}

/// Another controller's marked row at the same key.
fn other_group_row(id: u8) -> KernelFdbEntry {
    KernelFdbEntry {
        mac: mac(id),
        vlan: None,
        dst: None,
        nh_id: Some(77),
        protocol: None,
        flags: KernelFdbFlags {
            extern_learn: true,
            master: true,
            ..Default::default()
        },
    }
}

async fn publish(
    h: &mut Harness,
    generation: u64,
    macs: RemoteMacTable,
) -> rustbgpd_evpn::DataplaneReport {
    h.intent_tx
        .send(intent(generation, instances(), macs))
        .unwrap();
    wait_for_generation(h, generation).await
}

/// The kernel loses a group and its VXLAN rows. One bridge row survives;
/// another MAC needs the whole pair and a third joins before the drift read.
#[tokio::test(start_paused = true)]
async fn recreated_group_unblocks_all_missing_mac_rows() {
    let mut h = spawn();
    let v = vni(100);
    assert!(publish(&mut h, 1, grouped(&[1, 2])).await.failed.is_empty());
    let id = h.handle.kernel_fdb_nh_id(v, mac(1)).unwrap();
    h.handle.force_remove_fdb(v, None, mac(1));
    h.handle.pre_load_fdb(
        v,
        KernelFdbEntry {
            nh_id: None,
            ..other_group_row(2)
        },
    );
    h.handle.force_remove_nexthop_op(id).unwrap();

    let wanted = grouped(&[1, 2, 3]);
    let failed = publish(&mut h, 2, wanted.clone()).await.failed;
    assert_eq!(failed.len(), 3, "{failed:?}");
    assert!(failed.iter().all(|f| f.retry_in_ms == 0));
    assert!(publish(&mut h, 3, wanted.clone()).await.failed.is_empty());
    let drift = next_periodic_report(&mut h).await;
    assert_eq!(drift.fdb_nhg_drift_counters.groups_replaced, 1);
    assert!(h.handle.nexthop_ops().contains_key(&id));
    // No further intent is needed.
    assert!(next_periodic_report(&mut h).await.failed.is_empty());
    for m in 1..=3 {
        assert_eq!(h.handle.kernel_fdb_nh_id(v, mac(m)), Some(id), "MAC {m}");
    }
    let snapshot = h.handle.kernel_snapshot();
    assert!(snapshot.find_fdb(v, mac(2)).unwrap().is_repaired_self());
    h.shutdown().await;
}

/// A kernel that keeps refusing costs one write per MAC and one extra pass
/// per drift check, and each refusal is reported once.
#[tokio::test(start_paused = true)]
async fn refused_group_rows_run_once_per_drift_check() {
    const MACS: [u8; 3] = [1, 2, 3];
    const REFUSED_CHECKS: u64 = 3;
    let mut h = spawn();
    let v = vni(100);
    // Drift checks start once startup adoption is done.
    publish(&mut h, 1, grouped(&[])).await;
    // The first write and each of its retries consume one refusal.
    for _ in 0..=REFUSED_CHECKS {
        for id in MACS {
            let op = install(id, false);
            h.handle.inject_failure_permission_denied(Some(op));
        }
    }
    let failed = publish(&mut h, 2, grouped(&MACS)).await.failed;
    assert_eq!(failed.len(), MACS.len(), "{failed:?}");
    let dumps = h.handle.snapshot_dump_calls();
    let reports = wait(&mut h, REFUSED_CHECKS * 60 + 5).await;
    assert!(reports.iter().all(|report| report.failed.is_empty()));
    assert!(MACS.iter().all(|&id| !h.handle.kernel_has_fdb(v, mac(id))));
    assert_eq!(
        h.handle.snapshot_dump_calls() - dumps,
        2 * REFUSED_CHECKS,
        "one periodic pass and one retry pass per check"
    );
    wait(&mut h, 60).await;
    for id in MACS {
        assert_eq!(kernel_vteps(&h, id), VTEPS.map(ipa), "MAC {id}");
    }
    h.shutdown().await;
}

/// A failed repair leaves the refused row for the next check.
#[tokio::test(start_paused = true)]
async fn mac_returns_after_a_failed_group_repair() {
    let mut h = spawn();
    let (id, _) = install_and_settle_multihomed(&mut h).await;
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    h.handle.force_remove_nexthop_op(id).unwrap();
    assert_eq!(publish(&mut h, 2, grouped(&[1])).await.failed.len(), 1);
    h.handle.inject_add_nexthop_group_failure();
    wait(&mut h, 65).await;
    assert!(kernel_vteps(&h, 1).is_empty());
    wait(&mut h, 60).await;
    assert_eq!(kernel_vteps(&h, 1), VTEPS.map(ipa));
    h.shutdown().await;
}

/// Publish while the kernel leaves this MAC's live row out of the next
/// FDB dump.
async fn publish_with_skipped_row(
    h: &mut Harness,
    generation: u64,
    macs: RemoteMacTable,
    id: u8,
) -> rustbgpd_evpn::DataplaneReport {
    let row = h
        .handle
        .kernel_snapshot()
        .iter_fdb()
        .find(|((_, row_mac), _)| *row_mac == mac(id))
        .map(|(_, row)| row.clone())
        .expect("the row is live");
    h.handle.force_remove_fdb(vni(100), None, mac(id));
    let (dumped, resume) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent(generation, instances(), macs))
        .unwrap();
    dumped.await.unwrap();
    h.handle.pre_load_fdb(vni(100), row);
    resume.send(()).unwrap();
    wait_for_generation(h, generation).await
}

fn spawn() -> Harness {
    let h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h
}

async fn lost_install(applied: bool) -> Harness {
    let mut h = spawn();
    // Startup adoption also collects unused groups; finish it first.
    publish(&mut h, 1, grouped(&[])).await;
    h.handle.inject_lost_reply(install(1, false), applied);
    let report = publish(&mut h, 2, grouped(&[1, 2])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    assert_eq!(h.handle.kernel_has_fdb(vni(100), mac(1)), applied);
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(2)),
        "a later FDB write ran before the unknown one was settled"
    );
    h
}

async fn lost_remove(applied: bool) -> Harness {
    let mut h = spawn();
    let report = publish(&mut h, 1, grouped(&[1])).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    h.handle.inject_lost_reply(remove(1), applied);
    let report = publish(&mut h, 2, grouped(&[])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    assert_eq!(h.handle.kernel_has_fdb(vni(100), mac(1)), !applied);
    assert!(
        !h.handle.nexthop_ops().is_empty(),
        "the group was released before the delete was settled"
    );
    h
}

#[tokio::test(start_paused = true)]
async fn applied_install_is_owned_and_removed_on_withdrawal() {
    let mut h = lost_install(true).await;
    publish(&mut h, 3, grouped(&[])).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "the row of a lost but applied install stayed after withdrawal"
    );
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "{:?}",
        h.handle.nexthop_ops()
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn applied_install_keeps_its_group() {
    let mut h = lost_install(true).await;
    let group = h.handle.kernel_fdb_nh_id(vni(100), mac(1));
    let report = publish(&mut h, 3, grouped(&[1, 2])).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.applied.len(), 1, "{:?}", report.applied);
    for id in [1, 2] {
        assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(id)), group);
    }
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn applied_install_is_drained_at_shutdown() {
    let h = lost_install(true).await;
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(!handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(handle.nexthop_ops().is_empty());
}

#[tokio::test(start_paused = true)]
async fn missing_install_is_retried_or_dropped_by_intent() {
    let mut h = lost_install(false).await;
    let report = publish(&mut h, 3, grouped(&[1, 2])).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    for id in [1, 2] {
        let group = h.handle.kernel_fdb_nh_id(vni(100), mac(id)).unwrap();
        assert!(h.handle.nexthop_ops().contains_key(&group));
    }
    assert_eq!(h.handle.nexthop_ops().len(), 3, "two members, one group");
    h.shutdown().await;

    let mut h = lost_install(false).await;
    publish(&mut h, 3, grouped(&[])).await;
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "the group of an install that never landed leaked: {:?}",
        h.handle.nexthop_ops()
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn install_replaced_by_another_owner_is_released() {
    let mut h = lost_install(true).await;
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    publish(&mut h, 3, grouped(&[])).await;
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
    assert!(h.handle.nexthop_ops().is_empty());
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
}

/// A drift repair of an owned row does not lose the reference that the
/// owned row already held.
#[tokio::test(start_paused = true)]
async fn missing_repair_keeps_the_owned_reference() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    let group = h.handle.kernel_fdb_nh_id(vni(100), mac(1));
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    h.handle.inject_lost_reply(install(1, false), false);
    let report = publish(&mut h, 2, grouped(&[1])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    let report = publish(&mut h, 3, grouped(&[1])).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), group);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn conversion_from_a_plain_row_settles_either_way() {
    for (lost, applied) in [
        (remove(1), true),
        (remove(1), false),
        (install(1, true), true),
        (install(1, true), false),
    ] {
        let mut h = spawn();
        let mut plain = RemoteMacTable::builder();
        plain
            .insert(vni(100), mac(1), entry(VTEPS[0], None))
            .unwrap();
        publish(&mut h, 1, plain.build()).await;
        h.handle.inject_lost_reply(lost.clone(), applied);
        let report = publish(&mut h, 2, grouped(&[1])).await;
        assert_eq!(report.failed.len(), 1, "{lost:?} {applied}");
        let report = publish(&mut h, 3, grouped(&[1])).await;
        assert!(report.failed.is_empty(), "{lost:?} {applied}: {report:?}");
        let group = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();
        assert!(h.handle.nexthop_ops().contains_key(&group));
        publish(&mut h, 4, grouped(&[])).await;
        assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
        assert!(h.handle.nexthop_ops().is_empty(), "{lost:?} {applied}");
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn applied_remove_releases_the_group() {
    let mut h = lost_remove(true).await;
    publish(&mut h, 3, grouped(&[])).await;
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "{:?}",
        h.handle.nexthop_ops()
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn missing_remove_is_retried_or_cancelled_by_intent() {
    let mut h = lost_remove(false).await;
    publish(&mut h, 3, grouped(&[])).await;
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;

    let mut h = lost_remove(false).await;
    let group = h.handle.kernel_fdb_nh_id(vni(100), mac(1));
    let report = publish(&mut h, 3, grouped(&[1])).await;
    assert!(report.applied.is_empty(), "{:?}", report.applied);
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), group);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn remove_replaced_by_another_owner_spares_its_row() {
    let mut h = lost_remove(true).await;
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    publish(&mut h, 3, grouped(&[])).await;
    assert_eq!(
        h.handle.kernel_fdb_nh_id(vni(100), mac(1)),
        Some(77),
        "the retry deleted another owner's row"
    );
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn skipped_row_after_a_lost_remove_is_still_deleted() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1, 2])).await;
    let group = h.handle.kernel_fdb_nh_id(vni(100), mac(2));
    h.handle.inject_lost_reply(remove(1), false);
    let report = publish(&mut h, 2, grouped(&[2])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    publish_with_skipped_row(&mut h, 3, grouped(&[2]), 1).await;
    publish(&mut h, 4, grouped(&[2])).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "one incomplete dump ended the delete of a live row"
    );
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), group);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn skipped_row_after_a_lost_install_is_still_owned() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[2])).await;
    let group = h.handle.kernel_fdb_nh_id(vni(100), mac(2));
    h.handle.inject_lost_reply(install(1, false), true);
    let report = publish(&mut h, 2, grouped(&[1, 2])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    publish_with_skipped_row(&mut h, 3, grouped(&[2]), 1).await;
    publish(&mut h, 4, grouped(&[2])).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "one incomplete dump ended the claim on a live row"
    );
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), group);
    h.shutdown().await;
}

/// The claim that a lost install leaves behind keeps its group, so every
/// retry uses the same nexthop IDs.
#[tokio::test(start_paused = true)]
async fn repeated_lost_installs_reuse_their_group() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[])).await;
    for generation in 2..12 {
        h.handle.inject_lost_reply(install(1, false), false);
        let report = publish(&mut h, generation, grouped(&[1])).await;
        assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    }
    assert_eq!(h.handle.nexthop_ops().len(), 3, "two members, one group");
    let report = publish(&mut h, 12, grouped(&[1])).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.shutdown().await;
}

/// The plain row a lost conversion left in place keeps its own claim.
#[tokio::test(start_paused = true)]
async fn plain_row_kept_by_a_lost_conversion_is_removed_on_withdrawal() {
    let mut h = spawn();
    let mut plain = RemoteMacTable::builder();
    plain
        .insert(vni(100), mac(1), entry(VTEPS[0], None))
        .unwrap();
    publish(&mut h, 1, plain.build()).await;
    h.handle.inject_lost_reply(remove(1), false);
    let report = publish(&mut h, 2, grouped(&[1])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    publish(&mut h, 3, grouped(&[])).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "the plain row lost its claim"
    );
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "{:?}",
        h.handle.nexthop_ops()
    );
    h.shutdown().await;
}

/// A withdrawal deletes our group row, not one that another controller
/// put at the same key.
#[tokio::test(start_paused = true)]
async fn withdrawal_spares_a_row_on_another_nexthop() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    publish(&mut h, 2, grouped(&[])).await;
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "{:?}",
        h.handle.nexthop_ops()
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn scalar_conversion_spares_a_group_that_arrived_after_the_dump() {
    let mut h = spawn();
    let ours = extern_learn_row(mac(1), "10.0.0.2");
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    h.handle
        .edit_next_dump(move |dump| dump.insert_fdb(vni(100), ours));
    publish(&mut h, 1, grouped(&[1])).await;
    publish(&mut h, 2, grouped(&[1])).await;
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn lost_repair_spares_the_replacement_on_withdrawal() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    h.handle.inject_lost_reply(install(1, false), false);
    let report = publish(&mut h, 2, grouped(&[1])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    publish(&mut h, 3, grouped(&[])).await;
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "{:?}",
        h.handle.nexthop_ops()
    );
    h.shutdown().await;
}

/// The claim a lost install leaves on an unseen key must not delete the
/// row that another controller has there.
#[tokio::test(start_paused = true)]
async fn lost_install_spares_an_unseen_foreign_group_row() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[2])).await;
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    h.handle.inject_lost_reply(install(1, false), false);
    let report = publish(&mut h, 2, grouped(&[1, 2])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    publish_with_skipped_row(&mut h, 3, grouped(&[2]), 1).await;
    publish(&mut h, 4, grouped(&[2])).await;
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn repeated_lost_conversions_collect_their_groups() {
    let mut h = spawn();
    let mut plain = RemoteMacTable::builder();
    plain
        .insert(vni(100), mac(1), entry(VTEPS[0], None))
        .unwrap();
    publish(&mut h, 1, plain.build()).await;
    for generation in 2..12 {
        h.handle.inject_lost_reply(remove(1), false);
        let report = publish(&mut h, generation, grouped(&[1])).await;
        assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    }
    assert_eq!(h.handle.nexthop_ops().len(), 3, "two members, one group");
    let report = publish(&mut h, 12, grouped(&[1])).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(h.handle.nexthop_ops().len(), 3);
    assert!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)).is_some());
    h.shutdown().await;
}

/// Our group row without its bridge half.
fn vxlan_half(h: &Harness, id: u8) -> KernelFdbEntry {
    let mut row = other_group_row(id);
    row.nh_id = h.handle.kernel_fdb_nh_id(vni(100), mac(id));
    row.flags.master = false;
    row.flags.self_flag = true;
    row
}

fn has_bridge_half(h: &Harness, id: u8) -> bool {
    h.handle
        .kernel_snapshot()
        .iter_fdb()
        .any(|((_, row_mac), row)| row_mac == mac(id) && row.flags.master)
}

#[tokio::test(start_paused = true)]
async fn group_row_without_its_bridge_half_is_repaired() {
    // With a confirmed install, and with one whose reply was lost.
    for lost in [false, true] {
        let mut h = if lost {
            lost_install(true).await
        } else {
            spawn()
        };
        if !lost {
            publish(&mut h, 2, grouped(&[1, 2])).await;
        }
        let half = vxlan_half(&h, 1);
        h.handle.pre_load_fdb(vni(100), half);
        publish(&mut h, 3, grouped(&[1, 2])).await;
        publish(&mut h, 4, grouped(&[1, 2])).await;
        assert!(has_bridge_half(&h, 1), "lost reply: {lost}");
        publish(&mut h, 5, grouped(&[])).await;
        assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
        assert!(h.handle.nexthop_ops().is_empty());
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn partial_dump_does_not_surrender_a_still_owned_group() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    let mut bridge = other_group_row(1);
    bridge.nh_id = None;
    bridge.protocol = Some(186);
    h.handle
        .edit_next_dump(move |dump| dump.insert_fdb(vni(100), bridge));
    publish(&mut h, 2, grouped(&[1])).await;
    publish(&mut h, 3, grouped(&[])).await;
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;
}

/// Giving up a group row cancels the rest of the conversion, including
/// the plain Add that Linux would reject over another writer's NHID.
#[tokio::test(start_paused = true)]
async fn conversion_to_plain_spares_a_row_on_another_nexthop() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    h.handle.pre_load_fdb(vni(100), other_group_row(1));
    let mut plain = RemoteMacTable::builder();
    plain
        .insert(vni(100), mac(1), entry(VTEPS[0], None))
        .unwrap();
    let plain = plain.build();
    for generation in 2..=3 {
        let report = publish(&mut h, generation, plain.clone()).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(77));
    }
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;
}

/// The plain row a lost conversion left in place is still ours, even when
/// the settling dump misses it.
#[tokio::test(start_paused = true)]
async fn skipped_plain_row_after_a_lost_conversion_is_still_deleted() {
    let mut h = spawn();
    let mut plain = RemoteMacTable::builder();
    plain
        .insert(vni(100), mac(1), entry(VTEPS[0], None))
        .unwrap();
    publish(&mut h, 1, plain.build()).await;
    h.handle.inject_lost_reply(remove(1), false);
    let report = publish(&mut h, 2, grouped(&[1])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    publish_with_skipped_row(&mut h, 3, grouped(&[]), 1).await;
    publish(&mut h, 4, grouped(&[])).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "one incomplete dump ended the claim on our plain row"
    );
    h.shutdown().await;
}

/// The same for a plain row that an earlier run left behind.
#[tokio::test(start_paused = true)]
async fn skipped_adopted_row_after_a_lost_conversion_is_still_reaped() {
    let grace = Duration::from_secs(30);
    let mut h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: grace,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), VTEPS[0]));
    h.handle.inject_lost_reply(remove(1), false);
    let report = publish(&mut h, 1, grouped(&[1])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    publish_with_skipped_row(&mut h, 2, grouped(&[]), 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    tokio::time::advance(grace).await;
    publish(&mut h, 3, grouped(&[])).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "one incomplete dump ended the claim on the adopted row"
    );
    h.shutdown().await;
}

/// The grace ends before the dump that misses the adopted row, so the
/// cleanup itself has to find the row again.
#[tokio::test(start_paused = true)]
async fn adopted_row_skipped_after_the_grace_and_a_lost_conversion_is_still_reaped() {
    let grace = Duration::from_secs(30);
    let mut h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: grace,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), VTEPS[0]));
    h.handle.inject_lost_reply(remove(1), false);
    let report = publish(&mut h, 1, grouped(&[1])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);

    // Withdraw, and let the grace end before the next dump runs.
    let lookups = h.handle.remote_fdb_lookup_calls();
    let row = h
        .handle
        .kernel_snapshot()
        .find_fdb(vni(100), mac(1))
        .cloned();
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    let (dumped, resume) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent(2, instances(), grouped(&[])))
        .unwrap();
    tokio::time::advance(grace).await;
    dumped.await.unwrap();
    h.handle
        .pre_load_fdb(vni(100), row.expect("the row is live"));
    resume.send(()).unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups, 1);
    assert_eq!(report.fdb_nhg_drift_counters.single_dst_reaped, 1);
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "one incomplete dump ended the claim on the adopted row"
    );
    h.shutdown().await;
}

/// A dump that shows only the bridge half of the row must not settle the
/// lost write as a takeover.
#[tokio::test(start_paused = true)]
async fn half_skipped_row_after_a_lost_write_is_still_deleted() {
    for op in ["remove", "install"] {
        let mut h = spawn();
        publish(&mut h, 1, grouped(&[2])).await;
        if op == "remove" {
            publish(&mut h, 2, grouped(&[1, 2])).await;
            h.handle.inject_lost_reply(remove(1), false);
            publish(&mut h, 3, grouped(&[2])).await;
        } else {
            h.handle.inject_lost_reply(install(1, false), true);
            publish(&mut h, 3, grouped(&[1, 2])).await;
        }
        h.handle
            .omit_remote_self_in_next_dump(vni(100), None, mac(1));
        publish(&mut h, 4, grouped(&[2])).await;
        for g in 5..10 {
            publish(&mut h, g, grouped(&[2])).await;
        }
        let left = h.handle.kernel_has_fdb(vni(100), mac(1));
        let handle = h.handle.clone();
        h.shutdown().await;
        assert!(!left, "lost {op}: withdrawn row stayed in the kernel");
        assert!(!handle.kernel_has_fdb(vni(100), mac(1)));
    }
}

/// A failed lookup leaves the lost write unsettled: the dump that shows only
/// the bridge half of the row must not end the claim.
#[tokio::test(start_paused = true)]
async fn failed_lookup_of_a_half_skipped_row_keeps_the_lost_write_pending() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1, 2])).await;
    h.handle.inject_lost_reply(remove(1), false);
    publish(&mut h, 2, grouped(&[2])).await;

    h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
    h.handle.set_remote_fdb_lookup_failing_mac(Some(mac(1)));
    let dumps = h.handle.snapshot_dump_calls();
    publish(&mut h, 3, grouped(&[2])).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        (3..30).contains(&(h.handle.snapshot_dump_calls() - dumps)),
        "a failing lookup must retry with the backoff of a failed dump"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.handle.set_remote_fdb_lookup_failing_mac(None);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "a failed lookup ended the claim on the withdrawn row"
    );
    h.shutdown().await;
}

/// A VNI whose VXLAN device is gone must settle the write, not stop the passes.
#[tokio::test(start_paused = true)]
async fn missing_vxlan_device_does_not_keep_the_lost_write_pending() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1, 2])).await;
    h.handle.inject_lost_reply(remove(1), true);
    publish(&mut h, 2, grouped(&[2])).await;
    h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
    publish(&mut h, 3, grouped(&[2, 3])).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(3)));
    h.shutdown().await;
}

/// At shutdown the lookup for the lost write comes after the deletes, so a
/// kernel that does not answer it strands only that one row.
#[tokio::test(start_paused = true)]
async fn shutdown_deletes_proved_rows_before_the_lookup_of_a_lost_write() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1, 2, 3])).await;
    h.handle.inject_lost_reply(remove(1), false);
    publish(&mut h, 2, grouped(&[2, 3])).await;
    h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_secs(60)));
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(!handle.kernel_has_fdb(vni(100), mac(2)));
    assert!(!handle.kernel_has_fdb(vni(100), mac(3)));
}

/// The lookup of a lost write still runs at shutdown: without it the write
/// stays unsettled and every nexthop object stays in the kernel.
#[tokio::test(start_paused = true)]
async fn shutdown_settles_a_lost_delete_before_the_nexthop_cleanup() {
    let mut h = spawn();
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry(VTEPS[0], None))
        .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        entry_multi_homed(VTEPS[0], &[VTEPS[1]], 7),
    )
    .unwrap();
    publish(&mut h, 1, macs.build()).await;
    let plain = DataplaneOp::RemoveRemoteFdb {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        dst: Some("10.0.0.2".parse().unwrap()),
        nh_id: None,
    };
    h.handle.inject_lost_reply(plain, true);
    let report = publish(&mut h, 2, grouped(&[2])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    assert!(!h.handle.nexthop_ops().is_empty());
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(!handle.kernel_has_fdb(vni(100), mac(2)));
    assert!(handle.nexthop_ops().is_empty(), "nexthops left at shutdown");
}

/// The row of a lost install that the shutdown read shows only in part is
/// deleted once its lookup has settled the write.
#[tokio::test(start_paused = true)]
async fn shutdown_deletes_a_lost_install_that_the_read_skipped() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[2])).await;
    h.handle.inject_lost_reply(install(1, false), true);
    let report = publish(&mut h, 2, grouped(&[1, 2])).await;
    assert_eq!(report.failed.len(), 1, "{:?}", report.failed);
    h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(!handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(handle.nexthop_ops().is_empty(), "nexthops left at shutdown");
}

/// A kernel without single-row reads gives the same answer every time, so
/// the dump has to settle the lost write.
#[tokio::test(start_paused = true)]
async fn unsupported_lookup_does_not_keep_the_lost_write_pending() {
    for errno in [libc::EOPNOTSUPP, libc::EINVAL] {
        let mut h = spawn();
        publish(&mut h, 1, grouped(&[1, 2])).await;
        h.handle.inject_lost_reply(remove(1), true);
        publish(&mut h, 2, grouped(&[2])).await;
        h.handle.set_remote_fdb_lookup_errno(Some(errno));
        publish(&mut h, 3, grouped(&[2, 3])).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(3)), "errno {errno}");
        h.shutdown().await;
    }
}

/// `macs` on a VXLAN device that this daemon manages, or removes if `device`
/// is false.
fn on_managed_device(generation: u64, macs: RemoteMacTable, device: bool) -> Arc<DataplaneIntent> {
    let mut vxlans = BTreeMap::new();
    if device {
        let spec = rustbgpd_evpn::ManagedVxlanNetdevSpec {
            vni: 100,
            local_ip: ipa("10.0.0.1"),
            dstport: 4789,
            bridge: "br100".to_string(),
        };
        vxlans.insert("vxlan100".to_string(), spec);
    }
    let table = ManagedNetdevTable::from_maps("leaf-1".to_string(), BTreeMap::new(), vxlans);
    let mut intent = Arc::unwrap_or_clone(intent(generation, instances(), macs));
    intent.managed_netdevs = Arc::new(table);
    Arc::new(intent)
}

/// The withdrawal of a group row fails once and the VXLAN device goes away,
/// in the retry pass or already in the same one. The group is released
/// either way, and a retry that is due runs before the device is removed.
#[tokio::test(start_paused = true)]
async fn failed_withdrawal_releases_its_group_when_the_device_is_removed() {
    use rustbgpd_evpn::DataplaneOpKind::{RemoveFdbNhg, RemoveManagedVxlan};
    for in_retry_pass in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            // Longer than the first backoff, so that the retry comes first.
            coalesce_window: Duration::from_secs(1),
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        h.handle.set_links(BTreeMap::from([(
            "br100".to_string(),
            managed_link("br100", 10, true, Vec::new()),
        )]));
        h.intent_tx
            .send(on_managed_device(1, grouped(&[1]), true))
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(h.handle.kernel_snapshot().vxlans.contains_key("vxlan100"));
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
        h.try_drain_reports().await;

        h.handle
            .inject_failure_unanswered(Some(remove(1)), "silent");
        h.intent_tx
            .send(on_managed_device(2, grouped(&[]), in_retry_pass))
            .unwrap();
        while h.report_rx.recv().await.unwrap().failed.is_empty() {}
        h.intent_tx
            .send(on_managed_device(3, grouped(&[]), false))
            .unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;

        let reports = h.try_drain_reports().await;
        assert!(!h.handle.kernel_snapshot().vxlans.contains_key("vxlan100"));
        assert!(
            h.handle.nexthop_ops().is_empty(),
            "in_retry_pass={in_retry_pass}: {reports:?}"
        );
        if in_retry_pass {
            let applied: Vec<_> = reports.iter().flat_map(|r| &r.applied).collect();
            assert!(
                matches!(applied[0].kind, RemoveFdbNhg { .. })
                    && matches!(applied[1].kind, RemoveManagedVxlan { .. }),
                "{applied:?}"
            );
        }
        h.shutdown().await;
    }
}

/// A single-row lookup without an answer ends the FDB cleanup at shutdown:
/// the rows and nexthops that are left must not cost another wait.
#[tokio::test(start_paused = true)]
async fn shutdown_waits_once_for_a_silent_lookup() {
    for lost_write in [false, true] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            drain_timeout: Duration::from_secs(600),
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let table = |group: bool| {
            let mut macs = RemoteMacTable::builder();
            let plain = entry(VTEPS[0], None);
            let shared = entry_multi_homed(VTEPS[0], &[VTEPS[1]], 7);
            for (id, entry) in [(1, plain.clone()), (2, plain), (3, shared)] {
                if id != 3 || group {
                    macs.insert(vni(100), mac(id), entry).unwrap();
                }
            }
            macs.build()
        };
        publish(&mut h, 1, table(true)).await;
        if lost_write {
            h.handle.inject_lost_reply(remove(3), false);
            h.handle.omit_remote_self_persistent(vni(100), None, mac(3));
        } else {
            h.handle.inject_fdb_nexthop_references_failure(
                rustbgpd_evpn_linux::DataplaneError::Other("busy".into()),
            );
        }
        publish(&mut h, 2, table(false)).await;
        assert!(!h.handle.nexthop_ops().is_empty());

        for id in [1, 2] {
            h.handle
                .omit_remote_self_persistent(vni(100), None, mac(id));
        }
        h.handle.set_silent_removals(Some((vni(100), false)));
        let references = h.handle.fdb_nexthop_references_calls();
        h.shutdown.cancel();
        h.actor_join.await.unwrap();
        assert_eq!(h.handle.silent_waits().len(), 1, "lost_write={lost_write}");
        assert_eq!(
            h.handle.fdb_nexthop_references_calls(),
            references,
            "the nexthop cleanup read the kernel again"
        );
    }
}

/// Two MACs on two segments that share both VTEPs.
fn two_segments() -> RemoteMacTable {
    let mut table = RemoteMacTable::builder();
    for (id, segment) in [(1, 7), (2, 8)] {
        let entry = entry_multi_homed(VTEPS[0], &[VTEPS[1]], segment);
        table.insert(vni(100), mac(id), entry).unwrap();
    }
    table.build()
}

/// What `ip nexthop flush` leaves: no nexthops and no VXLAN rows using them.
fn flush_nexthops(h: &Harness, macs: &[u8]) {
    for &id in macs {
        h.handle.force_remove_fdb(vni(100), None, mac(id));
    }
    for id in h.handle.nexthop_ops().into_keys() {
        h.handle.force_remove_nexthop_op(id).unwrap();
    }
}

/// Let this much time pass without a new intent. A drift check runs every
/// 60 seconds.
async fn wait(h: &mut Harness, seconds: u64) -> Vec<rustbgpd_evpn::DataplaneReport> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut reports = Vec::new();
    while let Ok(Some(report)) = tokio::time::timeout_at(deadline, h.report_rx.recv()).await {
        reports.push(report);
    }
    reports
}

/// The VTEPs the kernel forwards this MAC to.
fn kernel_vteps(h: &Harness, id: u8) -> Vec<IpAddr> {
    let nexthops = h.handle.nexthop_ops();
    let kind = |id: u32| nexthops.get(&id).map(|nexthop| &nexthop.kind);
    let group = h.handle.kernel_fdb_nh_id(vni(100), mac(id));
    let Some(KernelNexthopKind::Group { member_ids }) = group.and_then(kind) else {
        return Vec::new();
    };
    let gateway = |id: &u32| match kind(*id) {
        Some(KernelNexthopKind::Member { gateway }) => Some(*gateway),
        _ => None,
    };
    let mut vteps: Vec<IpAddr> = member_ids.iter().filter_map(gateway).collect();
    vteps.sort();
    vteps
}

/// A joining MAC is refused, then the last MAC that holds the group leaves
/// before the drift check. Nothing tracks the lost group any more, but a
/// retry can create a new one.
#[tokio::test(start_paused = true)]
async fn joining_mac_returns_after_the_last_group_holder_left() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    flush_nexthops(&h, &[1]);
    let failed = publish(&mut h, 2, grouped(&[1, 3])).await.failed;
    assert_eq!(failed.len(), 2, "{failed:?}");
    publish(&mut h, 3, grouped(&[3])).await;
    wait(&mut h, 65).await;
    assert_eq!(kernel_vteps(&h, 3), VTEPS.map(ipa));
    h.shutdown().await;
}

/// A repair whose reply was lost, or another program, put the group back:
/// the check finds it in place and repairs nothing.
#[tokio::test(start_paused = true)]
async fn mac_returns_when_the_check_finds_its_group_in_place() {
    let mut h = spawn();
    let (id, _) = install_and_settle_multihomed(&mut h).await;
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    let group = h.handle.force_remove_nexthop_op(id).unwrap();
    assert_eq!(publish(&mut h, 2, grouped(&[1])).await.failed.len(), 1);
    h.handle.pre_load_nexthop_op(group);
    wait(&mut h, 65).await;
    assert_eq!(kernel_vteps(&h, 1), VTEPS.map(ipa));
    h.shutdown().await;
}

/// A new segment shares VTEPs whose nexthops the kernel lost.
#[tokio::test(start_paused = true)]
async fn new_segment_installs_after_its_members_return() {
    let mut h = spawn();
    publish(&mut h, 1, grouped(&[1])).await;
    flush_nexthops(&h, &[1]);
    let failed = publish(&mut h, 2, two_segments()).await.failed;
    assert_eq!(failed.len(), 2, "{failed:?}");
    wait(&mut h, 65).await;
    for id in 1..=2 {
        assert_eq!(kernel_vteps(&h, id), VTEPS.map(ipa), "MAC {id}");
    }
    h.shutdown().await;
}

/// A VTEP leaves the segment while the member that stays is missing. The
/// drift check restores the old set, so the change must run again.
#[tokio::test(start_paused = true)]
async fn group_drops_a_withdrawn_vtep_after_a_lost_member_returns() {
    for flush_all in [false, true] {
        let mut h = spawn();
        let (id, members) = install_and_settle_multihomed(&mut h).await;
        if flush_all {
            flush_nexthops(&h, &[1]);
        } else {
            h.handle.force_remove_nexthop_op(members[0]).unwrap();
            h.handle
                .force_set_group_members(id, vec![members[1]])
                .unwrap();
        }
        let mut wanted = RemoteMacTable::builder();
        let entry = entry_multi_homed(VTEPS[0], &["10.0.0.4"], 7);
        wanted.insert(vni(100), mac(1), entry).unwrap();
        let failed = publish(&mut h, 2, wanted.build()).await.failed;
        assert!(!failed.is_empty());
        wait(&mut h, 65).await;
        assert_eq!(
            kernel_vteps(&h, 1),
            [ipa(VTEPS[0]), ipa("10.0.0.4")],
            "flush_all: {flush_all}"
        );
        h.shutdown().await;
    }
}

/// One MAC fails while the daemon starts, and another program flushes the
/// nexthops before its retry. Both writes are then refused with startup
/// adoption still open.
#[tokio::test(start_paused = true)]
async fn macs_refused_during_startup_return() {
    let mut h = spawn();
    h.handle.inject_failure_io(Some(install(2, false)));
    let failed = publish(&mut h, 1, grouped(&[1, 2])).await.failed;
    assert_eq!(failed.len(), 1, "{failed:?}");
    flush_nexthops(&h, &[1]);
    let refused = h.next_report().await.failed;
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(refused.iter().all(|failure| failure.retry_in_ms == 0));
    wait(&mut h, 125).await;
    for id in 1..=2 {
        assert_eq!(kernel_vteps(&h, id), VTEPS.map(ipa), "MAC {id}");
    }
    h.shutdown().await;
}

/// Preload MAC 1 with the one-member group of an earlier run and return the
/// VTEP it forwards to.
fn preload_earlier_group(h: &Harness, member: u32, group: u32) -> IpAddr {
    let gateway = ipa(VTEPS[0]);
    for (id, kind) in [
        (member, KernelNexthopKind::Member { gateway }),
        (
            group,
            KernelNexthopKind::Group {
                member_ids: vec![member],
            },
        ),
    ] {
        let nexthop = rustbgpd_evpn_linux::dataplane::KernelNexthop { id, kind };
        h.handle.pre_load_nexthop_op(nexthop);
    }
    let mut row = other_group_row(1);
    row.nh_id = Some(group);
    h.handle.pre_load_fdb(vni(100), row);
    gateway
}

/// A refused MAC still forwards through the group of an earlier run. That
/// group stays until the MAC has moved to a new one.
#[tokio::test(start_paused = true)]
async fn refused_mac_keeps_the_group_of_an_earlier_run() {
    use rustbgpd_evpn_linux::nh_id_alloc::{NHG_TAG, VTEP_NH_TAG};
    let mut h = spawn();
    let (member, group) = (VTEP_NH_TAG | 1, NHG_TAG | 1);
    let gateway = preload_earlier_group(&h, member, group);
    for _ in 0..3 {
        let op = install(1, false);
        h.handle.inject_failure_permission_denied(Some(op));
    }
    let failed = publish(&mut h, 1, grouped(&[1])).await.failed;
    assert_eq!(failed.len(), 1, "{failed:?}");
    // One pass ends startup adoption, then two checks are refused again.
    for _ in 0..3 {
        wait(&mut h, 60).await;
        assert_eq!(kernel_vteps(&h, 1), [gateway]);
    }
    wait(&mut h, 125).await;
    assert_eq!(kernel_vteps(&h, 1), VTEPS.map(ipa));
    let nexthops = h.handle.nexthop_ops();
    assert!(!nexthops.contains_key(&group) && !nexthops.contains_key(&member));
    h.shutdown().await;
}

/// A check clears the refusal, and the retry fails for another reason. The
/// earlier run's group stays even if no dump shows its row, until the MAC has
/// moved to a new group or is withdrawn.
#[tokio::test(start_paused = true)]
async fn failed_retry_keeps_the_group_of_an_earlier_run() {
    use rustbgpd_evpn_linux::nh_id_alloc::{NHG_TAG, VTEP_NH_TAG};
    for withdraw in [false, true] {
        let mut h = spawn();
        let (member, group) = (VTEP_NH_TAG | 1, NHG_TAG | 1);
        preload_earlier_group(&h, member, group);
        let op = install(1, false);
        h.handle.inject_failure_permission_denied(Some(op.clone()));
        let failed = publish(&mut h, 1, grouped(&[1])).await.failed;
        assert_eq!(failed.len(), 1, "{failed:?}");
        // One pass ends startup adoption, the next check clears the refusal,
        // and from then on each retry fails until the errors are used up.
        for _ in 0..60 {
            h.handle.inject_failure_io(Some(op.clone()));
        }
        wait(&mut h, 125).await;
        // Like a row that no dump shows any more.
        h.handle.force_remove_fdb(vni(100), None, mac(1));
        wait(&mut h, 65).await;
        assert!(h.handle.nexthop_ops().contains_key(&group));

        if withdraw {
            publish(&mut h, 2, grouped(&[])).await;
            wait(&mut h, 65).await;
        } else {
            wait(&mut h, 400).await;
            assert_eq!(kernel_vteps(&h, 1), VTEPS.map(ipa));
        }
        let nexthops = h.handle.nexthop_ops();
        assert!(!nexthops.contains_key(&group) && !nexthops.contains_key(&member));
        h.shutdown().await;
    }
}
