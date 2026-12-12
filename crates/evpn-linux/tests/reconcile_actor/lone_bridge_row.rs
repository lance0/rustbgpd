//! Wanted MACs that find only a bridge row in the kernel. The bridge row can
//! be another program's, so it is never written or deleted.

use super::*;

const DST: &str = "10.0.0.2";

/// The bridge row as the kernel dumps it: no destination, no state.
fn bridge_row(id: u8, vlan: Option<u16>) -> KernelFdbEntry {
    KernelFdbEntry {
        vlan,
        dst: None,
        ..extern_learn_row(mac(id), DST)
    }
}

fn static_row(id: u8, vlan: Option<u16>) -> KernelFdbEntry {
    let mut row = bridge_row(id, vlan);
    row.flags.noarp = true;
    row
}

fn rows(h: &Harness) -> Vec<KernelFdbEntry> {
    let snapshot = h.handle.kernel_snapshot();
    snapshot.iter_fdb().map(|(_, row)| row.clone()).collect()
}

fn harness(preload: &[KernelFdbEntry]) -> Harness {
    let h = Harness::spawn(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    for row in preload {
        h.handle.pre_load_fdb(vni(100), row.clone());
    }
    h
}

/// Publish MAC 1 as wanted through `entry`, or nothing, and return what
/// happened to foreign rows: blocked and relinquished.
async fn want(h: &mut Harness, generation: u64, entry: Option<RemoteMacEntry>) -> (u64, u64) {
    let mut macs = RemoteMacTable::builder();
    if let Some(entry) = entry {
        macs.insert(vni(100), mac(1), entry).unwrap();
    }
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(generation, instances, macs.build()))
        .unwrap();
    let counters = wait_for_generation(h, generation)
        .await
        .foreign_state_counters;
    (counters.replaces_blocked, counters.owned_relinquished)
}

fn single() -> Option<RemoteMacEntry> {
    Some(entry(DST, None))
}

#[tokio::test(start_paused = true)]
async fn only_the_vxlan_row_is_added_and_removed() {
    let mut h = harness(&[bridge_row(1, None)]);
    assert_eq!(want(&mut h, 1, single()).await, (0, 0));
    let row = rows(&h).remove(0);
    assert!(row.is_repaired_self() && row.dst == Some(ipa(DST)));
    // The receipt holds: no more writes, and the VTEP can change.
    let writes = h.handle.apply_count();
    assert_eq!(want(&mut h, 2, single()).await, (0, 0));
    assert_eq!(h.handle.apply_count(), writes);
    let moved = entry("10.0.0.9", None);
    assert_eq!(want(&mut h, 3, Some(moved)).await, (0, 0));
    assert_eq!(rows(&h)[0].dst, Some(ipa("10.0.0.9")));
    assert_eq!(want(&mut h, 4, None).await, (0, 0));
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    h.shutdown().await;
}

/// These rows still block the MAC, and the operator is told.
#[tokio::test(start_paused = true)]
async fn other_foreign_rows_still_block() {
    let grouped = entry_multi_homed(DST, &["10.0.0.3"], 7);
    for (case, preload, wanted) in [
        ("static", vec![static_row(1, None)], single()),
        (
            "static row in VLAN 1",
            vec![bridge_row(1, None), static_row(1, Some(1))],
            single(),
        ),
        ("only VLAN 1", vec![bridge_row(1, Some(1))], single()),
        ("nexthop group", vec![bridge_row(1, None)], Some(grouped)),
    ] {
        let mut h = harness(&preload);
        assert_eq!(want(&mut h, 1, wanted).await, (1, 0), "{case}");
        assert_eq!(rows(&h), preload, "{case}");
        assert_eq!(h.handle.apply_count(), 0, "{case}");
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_instance_that_is_not_ready_gets_no_row() {
    let mut h = harness(&[bridge_row(1, None)]);
    let reason = "down".to_string();
    h.handle
        .set_probe(vni(100), InstanceProbe::NotReady { reason });
    assert_eq!(want(&mut h, 1, single()).await, (0, 0));
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    assert_eq!(h.handle.remote_fdb_lookup_calls(), 0);
    h.shutdown().await;
}

/// The first read after a restart can skip the VXLAN row of a full pair. The
/// lookup finds it, so the pair is claimed as usual.
#[tokio::test(start_paused = true)]
async fn a_pair_with_a_skipped_vxlan_row_is_claimed_whole() {
    let mut h = harness(&[extern_learn_row(mac(1), "10.0.0.9")]);
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    assert_eq!(want(&mut h, 1, single()).await, (0, 0));
    assert_eq!(h.handle.remote_fdb_lookup_calls(), 1);
    assert_eq!(rows(&h), [extern_learn_row(mac(1), DST)]);
    h.shutdown().await;
}

/// Without an answer the bridge row proves nothing: no write, no report,
/// and the lookup runs again after its pause.
#[tokio::test(start_paused = true)]
async fn a_failed_lookup_postpones_the_write() {
    let mut h = harness(&[bridge_row(1, None)]);
    h.handle.inject_remote_fdb_lookup_failure();
    assert_eq!(want(&mut h, 1, single()).await, (0, 0));
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(rows(&h)[0].is_repaired_self());
    assert_eq!(want(&mut h, 2, single()).await, (0, 0));
    h.shutdown().await;
}

/// Kernels before 4.20 cannot read one row, so the table read decides.
#[tokio::test(start_paused = true)]
async fn a_kernel_without_single_row_reads_gets_the_row() {
    for errno in [libc::EOPNOTSUPP, libc::EINVAL] {
        let mut h = harness(&[bridge_row(1, None)]);
        h.handle.set_remote_fdb_lookup_errno(Some(errno));
        assert_eq!(want(&mut h, 1, single()).await, (0, 0));
        assert!(rows(&h)[0].is_repaired_self());
        assert_eq!(want(&mut h, 2, None).await, (0, 0));
        assert_eq!(rows(&h), [bridge_row(1, None)]);
        h.shutdown().await;
    }
}

/// A refused write leaves no receipt. The row is reported as blocking.
#[tokio::test(start_paused = true)]
async fn a_refused_write_is_reported_and_leaves_no_receipt() {
    let mut h = harness(&[bridge_row(1, None)]);
    want(&mut h, 1, None).await;
    h.handle.inject_failure_kernel_too_old(None);
    assert_eq!(want(&mut h, 2, single()).await, (1, 0));
    let writes = h.handle.apply_count();
    assert_eq!(want(&mut h, 3, None).await, (0, 0));
    assert_eq!(h.handle.apply_count(), writes);
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    h.shutdown().await;
}

/// The kernel added the row but its reply was lost: the row is still ours.
#[tokio::test(start_paused = true)]
async fn a_lost_reply_settles_as_our_vxlan_row() {
    let mut h = harness(&[bridge_row(1, None)]);
    h.handle.inject_self_lost_reply(true);
    assert_eq!(want(&mut h, 1, single()).await, (0, 0));
    assert_eq!(want(&mut h, 2, single()).await, (0, 0));
    assert!(rows(&h)[0].is_repaired_self());
    assert_eq!(want(&mut h, 3, None).await, (0, 0));
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    h.shutdown().await;
}

/// MACs that need a nexthop group stay blocked. They get no lookups, which
/// above the cap of one pass would also report every row again each round.
#[tokio::test(start_paused = true)]
async fn blocked_group_macs_are_reported_once_without_lookups() {
    const N: u32 = 1_100;
    let mut h = harness(&[]);
    let mut macs = RemoteMacTable::builder();
    for i in 1..=N {
        let row = KernelFdbEntry {
            mac: numbered_mac(i),
            ..bridge_row(1, None)
        };
        h.handle.pre_load_fdb(vni(100), row);
        let entry = entry_multi_homed(DST, &["10.0.0.3"], 7);
        macs.insert(vni(100), numbered_mac(i), entry).unwrap();
    }
    let macs = macs.build();
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut blocked = 0;
    for generation in 1..=3 {
        h.intent_tx
            .send(intent(generation, instances.clone(), macs.clone()))
            .unwrap();
        let end = tokio::time::Instant::now() + Duration::from_secs(10);
        while let Ok(Some(report)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
            blocked += report.foreign_state_counters.replaces_blocked;
        }
    }
    assert_eq!(blocked, u64::from(N));
    assert_eq!(h.handle.remote_fdb_lookup_calls(), 0);
    h.shutdown().await;
}

/// The shutdown read can skip the VXLAN row whose reply was lost. The lookup
/// finds it, and it goes like any other VXLAN row of ours.
#[tokio::test(start_paused = true)]
async fn shutdown_removes_a_skipped_vxlan_row_after_a_lost_reply() {
    let mut h = harness(&[bridge_row(1, None)]);
    h.handle.inject_self_lost_reply(true);
    want(&mut h, 1, single()).await;
    assert!(rows(&h)[0].is_repaired_self());
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    let handle = h.handle.clone();
    h.shutdown().await;
    let left = handle.kernel_snapshot();
    assert_eq!(left.find_fdb(vni(100), mac(1)), Some(&bridge_row(1, None)));
}

/// The VXLAN row is lost and the MAC moves before the repair: the repair
/// goes straight to the new VTEP.
#[tokio::test(start_paused = true)]
async fn a_lost_vxlan_row_is_repaired_to_the_new_vtep() {
    let mut h = harness(&[]);
    want(&mut h, 1, single()).await;
    h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
    let moved = entry("10.0.0.9", None);
    assert_eq!(want(&mut h, 2, Some(moved)).await, (0, 0));
    assert_eq!(rows(&h)[0].dst, Some(ipa("10.0.0.9")));
    h.shutdown().await;
}
