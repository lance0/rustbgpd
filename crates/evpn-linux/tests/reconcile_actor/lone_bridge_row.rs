//! MACs that have only a bridge row in the kernel. The bridge row can be
//! another program's, so it is never written or deleted.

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

/// The MAC on a multihomed segment: a nexthop group of two VTEPs.
fn grouped() -> Option<RemoteMacEntry> {
    Some(entry_multi_homed(DST, &["10.0.0.3"], 7))
}

/// The one nexthop group in the kernel.
fn group_id(h: &Harness) -> u32 {
    let (_, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(groups.len(), 1, "{groups:?}");
    groups[0].id
}

/// The bridge row is as it was, and the VXLAN row is our own on the group.
fn assert_on_group(h: &Harness) {
    let row = rows(h).remove(0);
    assert!(row.is_repaired_self(), "{row:?}");
    assert_eq!((row.dst, row.nh_id), (None, Some(group_id(h))));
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
    for (case, preload, wanted) in [
        ("static", vec![static_row(1, None)], single()),
        ("static, group", vec![static_row(1, None)], grouped()),
        (
            "static row in VLAN 1",
            vec![bridge_row(1, None), static_row(1, Some(1))],
            single(),
        ),
        ("only VLAN 1", vec![bridge_row(1, Some(1))], single()),
        (
            "only VLAN 1, group",
            vec![bridge_row(1, Some(1))],
            grouped(),
        ),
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

/// MAC 1 has only its bridge row. The first pass is over and a nexthop group
/// already exists, so the next failure hits the write of the VXLAN row.
async fn next_write_is_the_vxlan_row(wanted: &Option<RemoteMacEntry>) -> Harness {
    let mut h = harness(&[]);
    let first = wanted.clone().filter(|_| *wanted == grouped());
    want(&mut h, 1, first).await;
    h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
    h
}

/// Another program was faster. The refused write counts as failed. The next
/// try reads the MAC again and finds the reason.
#[tokio::test(start_paused = true)]
async fn a_refused_write_is_reported_as_blocked_one_try_later() {
    for wanted in [single(), grouped()] {
        let mut h = next_write_is_the_vxlan_row(&wanted).await;
        let writes = h.handle.apply_count();
        h.handle.inject_failure_other(None, "File exists");
        assert_eq!(want(&mut h, 3, wanted.clone()).await, (0, 0));
        // An intent in between does not skip the backoff.
        assert_eq!(want(&mut h, 4, wanted).await, (0, 0));
        assert_eq!(h.handle.apply_count(), writes + 1);
        let foreign = foreign_fdb_entry(mac(1), "10.0.0.8");
        h.handle.pre_load_fdb(vni(100), foreign.clone());
        // The normal backoff starts the next try, not a new intent.
        let report = h.next_report().await;
        assert_eq!(report.intent_generation, 4);
        assert_eq!(report.foreign_state_counters.replaces_blocked, 1);
        assert_eq!(rows(&h), [foreign]);
        h.shutdown().await;
    }
}

/// Each later pass still looks the MAC up, but writes nothing.
#[tokio::test(start_paused = true)]
async fn a_write_that_can_never_work_runs_once() {
    for (wanted, denied) in [
        (single(), false),
        (single(), true),
        (grouped(), false),
        (grouped(), true),
    ] {
        let mut h = next_write_is_the_vxlan_row(&wanted).await;
        let writes = h.handle.apply_count();
        if denied {
            h.handle.inject_failure_permission_denied(None);
        } else {
            h.handle.inject_failure_kernel_too_old(None);
        }
        for generation in 3..7 {
            assert_eq!(want(&mut h, generation, wanted.clone()).await, (0, 0));
        }
        assert_eq!(h.handle.apply_count(), writes + 1);
        assert_eq!(want(&mut h, 7, None).await, (0, 0));
        assert_eq!(rows(&h), [bridge_row(1, None)]);
        h.shutdown().await;
    }
}

/// `bridge fdb flush` on the VXLAN device removes the VXLAN row of a
/// multihomed MAC. It comes back on the same group, and from then on only that
/// row is ours.
#[tokio::test(start_paused = true)]
async fn a_group_mac_survives_a_flush() {
    let mut h = harness(&[]);
    want(&mut h, 1, grouped()).await;
    let group = group_id(&h);
    let pair = rows(&h);
    assert!(!pair[0].is_repaired_self());
    h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
    assert_eq!(want(&mut h, 2, grouped()).await, (0, 0));
    assert_on_group(&h);
    assert_eq!(group_id(&h), group);
    // New members change the group, not the row.
    let writes = h.handle.apply_count();
    let grown = entry_multi_homed(DST, &["10.0.0.3", "10.0.0.4"], 7);
    assert_eq!(want(&mut h, 3, Some(grown)).await, (0, 0));
    assert_eq!((group_id(&h), h.handle.apply_count()), (group, writes));
    assert_eq!(h.handle.nexthop_ops().len(), 4);
    assert_on_group(&h);
    // Another segment is another group.
    let moved = entry_multi_homed(DST, &["10.0.0.3"], 8);
    assert_eq!(want(&mut h, 4, Some(moved)).await, (0, 0));
    assert_on_group(&h);
    assert_ne!(group_id(&h), group);
    assert_eq!(want(&mut h, 5, None).await, (0, 0));
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    assert!(h.handle.nexthop_ops().is_empty());
    // Wanted again, then a clean stop.
    assert_eq!(want(&mut h, 6, grouped()).await, (0, 0));
    assert_on_group(&h);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(
        handle.kernel_snapshot().find_fdb(vni(100), mac(1)),
        Some(&bridge_row(1, None))
    );
    assert!(handle.nexthop_ops().is_empty());
}

/// The VXLAN row went away just before the MAC was withdrawn.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_group_mac_leaves_the_bridge_row() {
    let mut h = harness(&[]);
    want(&mut h, 1, grouped()).await;
    h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
    assert_eq!(want(&mut h, 2, None).await, (0, 0));
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;
}

/// The periodic nexthop check runs in the same pass as the withdrawal. It must
/// not see our VXLAN row as a normal pair, or it deletes the bridge row.
#[tokio::test(start_paused = true)]
async fn the_nexthop_check_leaves_the_bridge_row() {
    let mut h = harness(&[bridge_row(1, None)]);
    want(&mut h, 1, grouped()).await;
    assert_on_group(&h);
    let checks = h.handle.owned_nexthops_dump_calls();
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(2, instances, RemoteMacTable::new()))
        .unwrap();
    tokio::time::advance(Duration::from_secs(600)).await;
    wait_for_generation(&mut h, 2).await;
    assert_eq!(h.handle.owned_nexthops_dump_calls(), checks + 1);
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    h.shutdown().await;
}

/// When both rows are gone, the MAC gets a normal pair again.
#[tokio::test(start_paused = true)]
async fn a_group_mac_without_any_row_gets_a_normal_pair() {
    let mut h = harness(&[bridge_row(1, None)]);
    want(&mut h, 1, grouped()).await;
    assert_on_group(&h);
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    assert_eq!(want(&mut h, 2, grouped()).await, (0, 0));
    let row = rows(&h).remove(0);
    assert!(row.nh_id == Some(group_id(&h)) && !row.is_repaired_self());
    assert_eq!(want(&mut h, 3, None).await, (0, 0));
    assert_eq!(rows(&h), []);
    h.shutdown().await;
}

/// Another program's VXLAN row over ours wins, also on another group.
#[tokio::test(start_paused = true)]
async fn a_replaced_group_row_is_given_up() {
    let mut h = harness(&[bridge_row(1, None)]);
    want(&mut h, 1, grouped()).await;
    let mut theirs = rows(&h).remove(0);
    theirs.nh_id = Some(99);
    h.handle.pre_load_fdb(vni(100), theirs.clone());
    assert_eq!(want(&mut h, 2, grouped()).await, (1, 1));
    assert_eq!(want(&mut h, 3, None).await, (0, 0));
    assert_eq!(rows(&h), [theirs]);
    h.shutdown().await;
}

/// The kernel cannot turn a VTEP row into a group row or back, so the row is
/// deleted and added. Any of the two replies can get lost.
#[tokio::test(start_paused = true)]
async fn lost_replies_between_a_vtep_row_and_a_group_row() {
    for (from, to) in [(single(), grouped()), (grouped(), single())] {
        for lost in [
            [None, None],
            [Some(true), None],
            [Some(false), None],
            [Some(true), Some(true)],
            [Some(true), Some(false)],
            [Some(false), Some(true)],
            [Some(false), Some(false)],
        ] {
            let case = format!("to group {}, {lost:?}", to == grouped());
            let mut h = harness(&[bridge_row(1, None)]);
            want(&mut h, 1, from.clone()).await;
            for (generation, reply) in (2..).zip(lost) {
                if let Some(applied) = reply {
                    h.handle.inject_self_lost_reply(applied);
                }
                assert_eq!(want(&mut h, generation, to.clone()).await, (0, 0), "{case}");
                // Without a lost reply, one pass does both.
                if lost == [None, None] {
                    assert_eq!(rows(&h)[0].nh_id.is_some(), to == grouped());
                }
            }
            for generation in 4..6 {
                assert_eq!(want(&mut h, generation, to.clone()).await, (0, 0), "{case}");
            }
            let row = rows(&h).remove(0);
            assert!(row.is_repaired_self(), "{case}: {row:?}");
            if to == grouped() {
                assert_on_group(&h);
            } else {
                assert_eq!((row.dst, row.nh_id), (Some(ipa(DST)), None), "{case}");
                assert!(h.handle.nexthop_ops().is_empty(), "{case}");
            }
            assert_eq!(want(&mut h, 6, None).await, (0, 0), "{case}");
            assert_eq!(rows(&h), [bridge_row(1, None)], "{case}");
            assert!(h.handle.nexthop_ops().is_empty(), "{case}");
            h.shutdown().await;
        }
    }
}

/// The add after the delete can also fail. The MAC stays wanted and is retried.
#[tokio::test(start_paused = true)]
async fn a_failed_add_between_a_vtep_row_and_a_group_row_is_retried() {
    for (from, to) in [(single(), grouped()), (grouped(), single())] {
        let mut h = harness(&[bridge_row(1, None)]);
        want(&mut h, 1, from).await;
        h.handle.inject_self_lost_reply(true);
        assert_eq!(want(&mut h, 2, to.clone()).await, (0, 0));
        assert_eq!(rows(&h), [bridge_row(1, None)]);
        // From a group, its delete runs again first and is what fails.
        h.handle.inject_failure_io(None);
        assert_eq!(want(&mut h, 3, to.clone()).await, (0, 0));
        assert_eq!(rows(&h), [bridge_row(1, None)]);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(rows(&h)[0].is_repaired_self());
        assert_eq!(rows(&h)[0].nh_id.is_some(), to == grouped());
        h.shutdown().await;
    }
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

/// Publish 1,100 wanted MACs, more than one pass looks up, for a few intents.
/// Returns how many rows were reported as blocked or relinquished.
async fn want_many(h: &mut Harness, generations: std::ops::RangeInclusive<u64>) -> u64 {
    let mut macs = RemoteMacTable::builder();
    for i in 1..=MANY {
        let entry = grouped().unwrap();
        macs.insert(vni(100), numbered_mac(i), entry).unwrap();
    }
    let macs = macs.build();
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut foreign = 0;
    for generation in generations {
        h.intent_tx
            .send(intent(generation, instances.clone(), macs.clone()))
            .unwrap();
        let end = tokio::time::Instant::now() + Duration::from_secs(10);
        while let Ok(Some(report)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
            let counters = report.foreign_state_counters;
            foreign += counters.replaces_blocked + counters.owned_relinquished;
        }
    }
    foreign
}

const MANY: u32 = 1_100;

fn load_many(h: &Harness, row: &KernelFdbEntry) {
    for i in 1..=MANY {
        let mac = numbered_mac(i);
        h.handle
            .pre_load_fdb(vni(100), KernelFdbEntry { mac, ..row.clone() });
    }
}

/// Rows that block a MAC get no lookups. Above the cap of one pass, those
/// would also report every row again each round.
#[tokio::test(start_paused = true)]
async fn blocked_macs_are_reported_once_without_lookups() {
    let mut h = harness(&[]);
    load_many(&h, &static_row(1, None));
    assert_eq!(want_many(&mut h, 1..=3).await, u64::from(MANY));
    assert_eq!(h.handle.remote_fdb_lookup_calls(), 0);
    h.shutdown().await;
}

/// A flush can hit more MACs of one group than one pass looks up. The MACs
/// that still wait must not hold back the others, and each is read once.
#[tokio::test(start_paused = true)]
async fn many_flushed_macs_share_one_group() {
    let mut h = harness(&[]);
    assert_eq!(want_many(&mut h, 1..=1).await, 0);
    load_many(&h, &bridge_row(1, None));
    assert_eq!(want_many(&mut h, 2..=4).await, 0);
    let group = Some(group_id(&h));
    let repaired = rows(&h)
        .iter()
        .filter(|row| row.is_repaired_self() && row.nh_id == group)
        .count();
    assert_eq!(repaired, MANY as usize);
    assert_eq!(h.handle.remote_fdb_lookup_calls(), u64::from(MANY));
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

async fn publish(
    h: &mut Harness,
    generation: u64,
    macs: &[(u8, RemoteMacEntry)],
) -> rustbgpd_evpn::DataplaneReport {
    let mut table = RemoteMacTable::builder();
    for (id, entry) in macs {
        table.insert(vni(100), mac(*id), entry.clone()).unwrap();
    }
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(generation, instances, table.build()))
        .unwrap();
    wait_for_generation(h, generation).await
}

fn group_size(h: &Harness) -> usize {
    let (_, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    match &groups[0].kind {
        rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Group { member_ids } => member_ids.len(),
        other => panic!("{other:?}"),
    }
}

/// Two MACs of one single-active segment can name different active PEs. Both
/// then get a VTEP row, also after a flush, and it stays.
#[tokio::test(start_paused = true)]
async fn a_flushed_mac_on_a_disputed_segment_keeps_its_row() {
    let mut h = harness(&[]);
    let macs = [
        (1, entry_single_active("10.0.0.2", "10.0.0.3", 7)),
        (2, entry_single_active("10.0.0.3", "10.0.0.2", 7)),
    ];
    publish(&mut h, 1, &macs).await;
    h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
    publish(&mut h, 2, &macs).await;
    publish(&mut h, 3, &macs).await;
    let writes = h.handle.apply_count();
    for generation in 4..7 {
        publish(&mut h, generation, &macs).await;
    }
    assert_eq!(h.handle.apply_count(), writes);
    let row = h.handle.kernel_snapshot();
    let row = row.find_fdb(vni(100), mac(1)).unwrap();
    assert!(
        row.is_repaired_self() && row.dst == Some(ipa(DST)),
        "{row:?}"
    );
    // Once the MACs agree, both share a group.
    let agreed = [1, 2].map(|id| (id, macs[0].1.clone()));
    publish(&mut h, 7, &agreed).await;
    publish(&mut h, 8, &agreed).await;
    for id in [1, 2] {
        let group = h.handle.kernel_fdb_nh_id(vni(100), mac(id));
        assert_eq!(group, Some(group_id(&h)), "MAC {id}");
    }
    publish(&mut h, 9, &[]).await;
    assert_eq!(rows(&h), [bridge_row(1, None)]);
    assert!(h.handle.nexthop_ops().is_empty());
    h.shutdown().await;
}

/// A MAC that waits for its lookup must not hold back a member change of its
/// group.
#[tokio::test(start_paused = true)]
async fn a_waiting_mac_does_not_hold_back_its_group() {
    for owned in [false, true] {
        for lookup_fails in [true, false] {
            let mut h = harness(&[]);
            let both = [1, 2].map(|id| (id, grouped().unwrap()));
            publish(&mut h, 1, if owned { &both } else { &both[..1] }).await;
            h.handle.pre_load_fdb(vni(100), bridge_row(2, None));
            if lookup_fails {
                h.handle.set_remote_fdb_lookup_failing_mac(Some(mac(2)));
            } else {
                h.handle.inject_failure_io(None);
            }
            publish(&mut h, 2, &both).await;
            let shrunk = [1, 2].map(|id| (id, entry_multi_homed(DST, &[], 7)));
            publish(&mut h, 3, &shrunk).await;
            assert_eq!(group_size(&h), 1, "owned {owned}, lookup {lookup_fails}");
            assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), None);
            h.shutdown().await;
        }
    }
}

/// A MAC joins a group in the same intent that changes its members. The plan
/// carries an install and a member change, but the group is written once.
#[tokio::test(start_paused = true)]
async fn a_joining_mac_and_a_member_change_write_the_group_once() {
    let mut h = harness(&[]);
    publish(&mut h, 1, &[(1, grouped().unwrap())]).await;
    let writes = h.handle.add_nexthop_group_calls();
    let shrunk = [1, 2].map(|id| (id, entry_multi_homed(DST, &[], 7)));
    publish(&mut h, 2, &shrunk).await;
    assert_eq!(group_size(&h), 1);
    assert_eq!(h.handle.add_nexthop_group_calls(), writes + 1);
    h.shutdown().await;
}

/// The reply to our delete is lost, and another program's VXLAN row is there
/// by the next pass. Nothing of ours is left, so later the MAC gets a normal
/// pair again.
#[tokio::test(start_paused = true)]
async fn a_lost_delete_under_a_replacement_leaves_no_receipt() {
    let mut h = harness(&[bridge_row(1, None)]);
    want(&mut h, 1, grouped()).await;
    let mut theirs = rows(&h).remove(0);
    theirs.nh_id = Some(99);
    h.handle.inject_self_lost_reply(true);
    want(&mut h, 2, None).await;
    h.handle.pre_load_fdb(vni(100), theirs.clone());
    want(&mut h, 3, None).await;
    assert_eq!(rows(&h), [theirs]);
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    want(&mut h, 4, grouped()).await;
    want(&mut h, 5, grouped()).await;
    assert!(!rows(&h)[0].is_repaired_self());
    want(&mut h, 6, None).await;
    assert_eq!(rows(&h), []);
    h.shutdown().await;
}

/// An operator makes a bridge row of our own pair static, then the VXLAN row
/// is lost. The static row blocks this MAC like any other: it is given up and
/// reported, not repaired.
#[tokio::test(start_paused = true)]
async fn a_static_row_also_blocks_a_mac_that_was_ours() {
    for wanted in [single(), grouped()] {
        for left in [
            vec![static_row(1, None)],
            vec![bridge_row(1, None), static_row(1, Some(1))],
        ] {
            let mut h = harness(&[]);
            want(&mut h, 1, wanted.clone()).await;
            for row in &left {
                h.handle.pre_load_fdb(vni(100), row.clone());
            }
            let mut reports = (0, 0);
            for generation in 2..=6 {
                if left.len() == 2 {
                    h.handle.edit_next_dump(|snapshot| {
                        snapshot.vlan_copies.insert((vni(100), mac(1), 1));
                    });
                }
                let (blocked, given_up) = want(&mut h, generation, wanted.clone()).await;
                reports = (reports.0 + blocked, reports.1 + given_up);
            }
            assert_eq!(reports, (1, 1));
            assert_eq!(rows(&h), left);
            assert_eq!(want(&mut h, 7, None).await, (0, 0));
            assert_eq!(rows(&h), left);
            h.shutdown().await;
        }
    }
}

/// Another program writes a full pair over our VXLAN row, with the same
/// target. Its rows and the bridge row survive the withdrawal, also when the
/// reply to our own write was lost before.
#[tokio::test(start_paused = true)]
async fn a_pair_over_our_vxlan_row_is_not_ours() {
    for wanted in [single(), grouped()] {
        // A lost reply is settled in the pass that withdraws the MAC.
        for (lost, passes) in [(false, 0), (false, 1), (true, 0)] {
            let mut h = harness(&[bridge_row(1, None)]);
            if lost {
                h.handle.inject_self_lost_reply(true);
            }
            want(&mut h, 1, wanted.clone()).await;
            let mut theirs = rows(&h).remove(0);
            theirs.flags.self_repair = false;
            theirs.flags.permanent = true;
            h.handle.pre_load_fdb(vni(100), theirs.clone());
            for _ in 0..passes {
                assert_eq!(want(&mut h, 2, wanted.clone()).await, (0, 1));
            }
            want(&mut h, 3, None).await;
            let case = format!("{wanted:?}, lost {lost}, passes {passes}");
            assert_eq!(rows(&h), [theirs], "{case}");
            // The group goes once no row uses it.
            h.handle.force_remove_fdb(vni(100), None, mac(1));
            tokio::time::sleep(Duration::from_secs(1200)).await;
            assert!(h.handle.nexthop_ops().is_empty(), "{case}");
            h.shutdown().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn surrendered_pair_survives_reannouncement_until_both_legs_are_gone() {
    for wanted in [single(), grouped()] {
        for lost in [false, true] {
            let mut h = harness(&[bridge_row(1, None)]);
            if lost {
                h.handle.inject_self_lost_reply(true);
            }
            want(&mut h, 1, wanted.clone()).await;
            let mut theirs = rows(&h).remove(0);
            theirs.flags.self_repair = false;
            theirs.flags.permanent = true;
            h.handle.pre_load_fdb(vni(100), theirs.clone());
            for generation in 2..=4 {
                want(&mut h, generation, wanted.clone()).await;
            }
            want(&mut h, 5, None).await;
            assert_eq!(
                rows(&h),
                std::slice::from_ref(&theirs),
                "still wanted, lost={lost}"
            );
            h.handle
                .omit_remote_fdb_in_next_dump(vni(100), None, mac(1));
            want(&mut h, 6, wanted.clone()).await;
            want(&mut h, 7, None).await;
            assert_eq!(rows(&h), [theirs], "reannounced, lost={lost}");

            h.handle.force_remove_fdb(vni(100), None, mac(1));
            want(&mut h, 8, wanted.clone()).await;
            assert_eq!(rows(&h).len(), 1, "confirmed vacancy");
            want(&mut h, 9, None).await;
            assert!(rows(&h).is_empty(), "our new pair was not removed");
            h.shutdown().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn surrendered_pair_needs_positive_vacancy_or_scope_removal() {
    for case in ["unsupported", "timeout", "device", "vni", "local"] {
        let mut h = harness(&[bridge_row(1, None)]);
        want(&mut h, 1, single()).await;
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), DST));
        assert_eq!(want(&mut h, 2, single()).await.1, 1);
        h.handle.force_remove_fdb(vni(100), None, mac(1));
        match case {
            "unsupported" => h.handle.set_remote_fdb_lookup_errno(Some(libc::EOPNOTSUPP)),
            "timeout" => h.handle.set_remote_fdb_lookup_errno(Some(libc::ETIMEDOUT)),
            "device" => h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true),
            "local" => {
                let mut row = bridge_row(1, None);
                row.flags = KernelFdbFlags::default();
                h.handle.pre_load_local_fdb(vni(100), 12, row);
            }
            _ => {}
        }
        if case == "vni" {
            h.intent_tx
                .send(intent(
                    3,
                    EvpnInstanceTable::new(),
                    RemoteMacTable::default(),
                ))
                .unwrap();
            wait_for_generation(&mut h, 3).await;
        } else {
            want(&mut h, 3, single()).await;
            assert!(rows(&h).is_empty(), "{case}: no proof yet");
        }
        h.handle.set_remote_fdb_lookup_missing_vni(vni(100), false);
        h.handle.set_remote_fdb_lookup_errno(Some(libc::EOPNOTSUPP));
        h.handle.force_remove_local_fdb(vni(100), None, mac(1));
        want(&mut h, 4, single()).await;
        assert_eq!(
            rows(&h).is_empty(),
            matches!(case, "unsupported" | "timeout" | "local"),
            "{case}"
        );
        h.shutdown().await;
    }
}

/// A marked replacement at another VTEP survives a normal full-pair
/// withdrawal, and reannouncing the route must not overwrite it.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_full_pair_leaves_a_marked_replacement_in_place() {
    let mut h = harness(&[]);
    assert_eq!(want(&mut h, 1, single()).await, (0, 0));
    let theirs = extern_learn_row(mac(1), "10.0.0.9");
    h.handle.pre_load_fdb(vni(100), theirs.clone());
    assert_eq!(want(&mut h, 2, None).await, (0, 0));
    assert_eq!(
        rows(&h),
        std::slice::from_ref(&theirs),
        "the guarded delete skipped it"
    );
    // The replacement carries our markers, but neither pass makes it ours.
    want(&mut h, 3, single()).await;
    assert_eq!(
        rows(&h),
        std::slice::from_ref(&theirs),
        "reannouncement overwrote it"
    );
    want(&mut h, 4, None).await;
    assert_eq!(rows(&h), std::slice::from_ref(&theirs));
    // A confirmed vacancy lets the route take the pair again.
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    want(&mut h, 5, single()).await;
    let row = rows(&h).remove(0);
    assert_eq!(row.dst, Some(ipa(DST)));
    assert!(!row.is_repaired_self());
    h.shutdown().await;
}

/// A normal group pair is removed through the nexthop coordinator, not
/// the scalar delete. Both the next plan and a later announcement must
/// respect the guarded delete's decision.
#[tokio::test(start_paused = true)]
async fn preserved_group_replacement_survives_conversion_and_readvertisement() {
    for convert in [false, true] {
        let mut h = harness(&[]);
        want(&mut h, 1, grouped()).await;
        let old = rows(&h).remove(0);
        assert_eq!(old.nh_id, Some(group_id(&h)));
        assert!(!old.is_repaired_self());
        let theirs = extern_learn_row(mac(1), "10.0.0.9");
        h.handle.pre_load_fdb(vni(100), theirs.clone());
        if convert {
            // Plan the group-to-scalar pair before the replacement arrives.
            h.handle.edit_next_dump(move |dump| {
                dump.insert_fdb(vni(100), old);
            });
        }
        want(&mut h, 2, if convert { single() } else { None }).await;
        assert_eq!(rows(&h), std::slice::from_ref(&theirs), "convert={convert}");
        want(&mut h, 3, single()).await;
        assert_eq!(rows(&h), [theirs], "reannouncement, convert={convert}");
        h.handle.force_remove_fdb(vni(100), None, mac(1));
        want(&mut h, 4, grouped()).await;
        assert_eq!(rows(&h)[0].nh_id, Some(group_id(&h)));
        h.shutdown().await;
    }
}

/// A target that cannot resolve proves nothing. A fixed-VNI VXLAN detached
/// from its bridge keeps its SELF row, so the surrender record must outlive
/// the failed read and keep the replacement from being overwritten after the
/// device returns.
#[tokio::test(start_paused = true)]
async fn a_surrendered_pair_survives_a_target_resolution_failure() {
    let mut h = harness(&[]);
    want(&mut h, 1, single()).await;
    let theirs = extern_learn_row(mac(1), "10.0.0.9");
    h.handle.pre_load_fdb(vni(100), theirs.clone());
    assert_eq!(want(&mut h, 2, None).await, (0, 0));
    assert_eq!(rows(&h), std::slice::from_ref(&theirs));
    // A full read skips the live row, and the detached device does not
    // resolve a keyed target either.
    let mut detached = managed_vxlan_link("vx100", 11, vec![], 100);
    detached.bridge = None;
    detached.master = None;
    h.handle.set_vxlans([("vx100".into(), detached)].into());
    h.handle
        .omit_remote_fdb_in_next_dump(vni(100), None, mac(1));
    h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
    want(&mut h, 3, single()).await;
    assert_eq!(rows(&h), std::slice::from_ref(&theirs));
    // The device is readable again with the replacement still on it.
    h.handle.set_remote_fdb_lookup_missing_vni(vni(100), false);
    want(&mut h, 4, single()).await;
    assert_eq!(rows(&h), [theirs], "a failed read cleared the record");
    h.shutdown().await;
}

/// Releasing the last group reference leaves the replacement's row pointing
/// at an untracked tagged nexthop ID. Periodic drift must not delete it as a
/// crash leftover.
#[tokio::test(start_paused = true)]
async fn drift_cleanup_leaves_a_surrendered_group_replacement() {
    let mut h = harness(&[bridge_row(1, None)]);
    want(&mut h, 1, grouped()).await;
    let mut theirs = rows(&h).remove(0);
    theirs.nh_id = Some(group_id(&h));
    theirs.flags.self_repair = false;
    theirs.flags.permanent = true;
    h.handle.pre_load_fdb(vni(100), theirs.clone());
    assert_eq!(want(&mut h, 2, grouped()).await.1, 1);
    assert_eq!(want(&mut h, 3, None).await, (0, 0));
    assert_eq!(rows(&h), std::slice::from_ref(&theirs));
    // The last reference is gone; the next periodic pass sees a tagged row
    // that neither the group map nor the receipt set tracks.
    h.intent_tx
        .send(intent(
            4,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            RemoteMacTable::new(),
        ))
        .unwrap();
    tokio::time::advance(Duration::from_secs(600)).await;
    wait_for_generation(&mut h, 4).await;
    assert_eq!(rows(&h), [theirs], "drift cleanup deleted the replacement");
    h.shutdown().await;
}

/// A lost group install that left no row leaves no trace. The normal pair that
/// follows is ours, also when its own reply gets lost.
#[tokio::test(start_paused = true)]
async fn a_lost_install_without_a_row_does_not_disown_the_next_pair() {
    let mut h = harness(&[extern_learn_row(mac(1), DST)]);
    want(&mut h, 1, None).await;
    h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
    h.handle.inject_self_lost_reply(false);
    want(&mut h, 2, grouped()).await;
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    want(&mut h, 3, None).await;
    let lost = DataplaneOp::InstallFdbNhg {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        group_key: rustbgpd_evpn_linux::group_state::AliasGroupKey::new(
            vni(100),
            EthernetSegmentIdentifier::new([7; 10]),
            EthernetTagId(0),
        ),
        members: vec![],
        standby: None,
        convert_from_dst: false,
    };
    h.handle.inject_lost_reply(lost, true);
    want(&mut h, 4, grouped()).await;
    assert!(rows(&h)[0].nh_id.is_some());
    want(&mut h, 5, None).await;
    assert_eq!(rows(&h), []);
    h.shutdown().await;
}

/// The same when the MAC was on the group before the flush, and the reply to
/// the repair is lost.
#[tokio::test(start_paused = true)]
async fn a_pair_over_a_lost_repair_is_not_ours() {
    for applied in [false, true] {
        let mut h = harness(&[]);
        want(&mut h, 1, grouped()).await;
        h.handle.pre_load_fdb(vni(100), bridge_row(1, None));
        h.handle.inject_self_lost_reply(applied);
        want(&mut h, 2, grouped()).await;
        let mut theirs = bridge_row(1, None);
        theirs.nh_id = Some(group_id(&h));
        theirs.flags.self_flag = true;
        theirs.flags.permanent = true;
        h.handle.pre_load_fdb(vni(100), theirs.clone());
        assert_eq!(want(&mut h, 3, None).await, (0, 1), "applied {applied}");
        assert_eq!(rows(&h), [theirs], "applied {applied}");
        // The group goes once no row uses it.
        h.handle.force_remove_fdb(vni(100), None, mac(1));
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert!(h.handle.nexthop_ops().is_empty(), "applied {applied}");
        h.shutdown().await;
    }
}

/// The kernel refuses for good to delete our VXLAN row when the instance moves
/// to another VLAN. The normal pair in the new VLAN is ours and goes at
/// shutdown, also after another MAC's write lost its reply.
#[tokio::test(start_paused = true)]
async fn a_refused_delete_before_a_vlan_move_leaves_no_marker() {
    let mut h = harness(&[bridge_row(1, Some(10))]);
    h.handle.inject_lost_reply(
        DataplaneOp::AddRemoteFdb {
            vni: vni(100),
            mac: mac(2),
            vlan: Some(20),
            dst: ipa(DST),
        },
        true,
    );
    for (generation, vlan, macs) in [(1, 10, 1), (2, 20, 1), (3, 20, 2), (4, 20, 2)] {
        if generation == 2 {
            h.handle.inject_failure_permission_denied(None);
        }
        let mut table = RemoteMacTable::builder();
        table.insert(vni(100), mac(1), grouped().unwrap()).unwrap();
        if macs == 2 {
            table.insert(vni(100), mac(2), single().unwrap()).unwrap();
        }
        let instances =
            one_instance_table(instance_with_bridge_vlan(100, "br100", vlan, "10.0.0.1"));
        h.intent_tx
            .send(intent(generation, instances, table.build()))
            .unwrap();
        wait_for_generation(&mut h, generation).await;
    }
    let handle = h.handle.clone();
    h.shutdown().await;
    let left = handle.kernel_snapshot();
    assert!(left.iter_fdb().all(|(_, row)| row.vlan == Some(10)));
}
