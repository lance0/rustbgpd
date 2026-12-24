//! A reload deletes an instance or moves it to another VLAN. Its rows must go
//! before the probe takes over the new VLANs: after that, the kernel's dump no
//! longer says which instance they belong to.

use super::*;

const WARNING: &str = "could not be removed from their";

fn instances(rows: &[(u32, u16)]) -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    for &(n, vlan) in rows {
        let instance = instance_with_bridge_vlan(n, "br100", vlan, "10.0.0.1");
        table.insert(instance).unwrap();
    }
    table
}

/// `count` MACs and one flood destination in each VNI.
fn wanted(vnis: &[u32], count: u32) -> RemoteMacTable {
    let mut table = RemoteMacTable::builder();
    for &n in vnis {
        for mac in 0..count {
            let entry = entry("10.0.0.2", None);
            table.insert(vni(n), numbered_mac(mac), entry).unwrap();
        }
    }
    let flood = vnis.iter().map(|&n| (vni(n), [ipa("10.0.0.2")].into()));
    table.build().with_flood_vteps(flood.collect())
}

/// An actor that has installed `macs` in the instances `rows`.
async fn installed(rows: &[(u32, u16)], macs: RemoteMacTable) -> Harness {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    for &(n, _) in rows {
        h.handle.set_probe(vni(n), InstanceProbe::Ready);
    }
    h.intent_tx.send(intent(1, instances(rows), macs)).unwrap();
    wait_for_generation(&mut h, 1).await;
    h
}

fn unicast(h: &InMemoryHandle, n: u32) -> usize {
    let kernel = h.kernel_snapshot();
    kernel
        .iter_fdb()
        .filter(|((it, _), _)| *it == vni(n))
        .count()
}

fn flood(h: &InMemoryHandle, n: u32) -> usize {
    h.kernel_flood_dsts(vni(n)).len()
}

/// From the next dump on, no dump or lookup shows the rows of VNI 100, as on a
/// kernel once its VLAN is not configured any more.
async fn reload(h: &mut Harness, rows: &[(u32, u16)], macs: RemoteMacTable) {
    let resume = reload_until_dump(h, rows, macs).await;
    resume.send(()).unwrap();
    wait_for_generation(h, 3).await;
}

async fn reload_until_dump(
    h: &mut Harness,
    rows: &[(u32, u16)],
    macs: RemoteMacTable,
) -> tokio::sync::oneshot::Sender<()> {
    for _ in 0..30 {
        h.handle.edit_next_dump(|dump| {
            for n in 0..10 {
                dump.remove_fdb_in_vlan(vni(100), numbered_mac(n), Some(10));
            }
            dump.remove_flood_row(vni(100), ipa("10.0.0.2"));
        });
    }
    let (started, resume) = h.handle.gate_next_snapshot();
    h.intent_tx.send(intent(3, instances(rows), macs)).unwrap();
    started.await.unwrap();
    h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
    resume
}

fn warnings(capture: &Capture) -> usize {
    let lines = capture.lines.lock().unwrap();
    let warned =
        |(level, line): &&(_, String)| *level == tracing::Level::WARN && line.contains(WARNING);
    lines.iter().filter(warned).count()
}

/// The kernel refuses one delete: once, or each time. The other instance gets
/// its rows either way, and what is left is not left silently.
#[tokio::test(start_paused = true)]
async fn refused_delete_is_tried_again_and_does_not_block_the_reload() {
    let unicast_row = DataplaneOp::RemoveRemoteFdb {
        vni: vni(100),
        mac: numbered_mac(0),
        vlan: Some(10),
        dst: Some(ipa("10.0.0.2")),
        nh_id: None,
    };
    let flood_row = DataplaneOp::RemoveFloodFdb {
        vni: vni(100),
        dst: ipa("10.0.0.2"),
    };
    for refused in [unicast_row, flood_row] {
        for refusals in [1, 20] {
            let (capture, _guards) = capture_logs("message");
            let mut h = installed(&[(100, 10)], wanted(&[100], 3)).await;
            h.handle.set_probe(vni(200), InstanceProbe::Ready);
            for _ in 0..refusals {
                let refused = Some(refused.clone());
                h.handle.inject_failure_permission_denied(refused);
            }
            let started = tokio::time::Instant::now();
            reload(&mut h, &[(200, 10)], wanted(&[200], 3)).await;
            assert!(started.elapsed() < Duration::from_secs(2));
            let left = unicast(&h.handle, 100) + flood(&h.handle, 100);
            let case = format!("{refused:?}, {refusals} refusals");
            assert_eq!(left, usize::from(refusals > 1), "{case}");
            assert_eq!(warnings(&capture), left, "{case}");
            assert_eq!(unicast(&h.handle, 200), 3, "{case}");
            h.shutdown().await;
        }
    }
}

/// The same for a VXLAN row that the daemon put back under a bridge row of
/// unknown origin. That bridge row stays.
#[tokio::test(start_paused = true)]
async fn refused_delete_of_a_repaired_self_row_is_tried_again() {
    for refusals in [1, 20] {
        let (capture, _guards) = capture_logs("message");
        let table = || wanted(&[100], 1);
        let mut h = installed(&[(100, 10)], table()).await;
        let mut master = extern_learn_row(numbered_mac(0), "10.0.0.2");
        master.vlan = Some(10);
        master.dst = None;
        h.handle.pre_load_fdb(vni(100), master);
        h.intent_tx
            .send(intent(2, instances(&[(100, 10)]), table()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        let row = |h: &Harness| {
            let kernel = h.handle.kernel_snapshot();
            let row = kernel.find_fdb_in_vlan(vni(100), numbered_mac(0), Some(10));
            row.expect("the bridge row must stay").clone()
        };
        assert!(row(&h).is_repaired_self());
        for _ in 0..refusals {
            h.handle.inject_failure_permission_denied(None);
        }
        let (started, resume) = h.handle.gate_next_snapshot();
        h.intent_tx
            .send(intent(3, EvpnInstanceTable::new(), RemoteMacTable::new()))
            .unwrap();
        started.await.unwrap();
        assert_eq!(row(&h).dst.is_some(), refusals > 1);
        assert_eq!(warnings(&capture), usize::from(refusals > 1));
        h.handle.clear_injected_failures();
        resume.send(()).unwrap();
        h.shutdown().await;
    }
}

/// Another program replaced the row of a MAC behind a nexthop group. The row
/// stays, and the group goes.
#[tokio::test(start_paused = true)]
async fn replaced_group_row_releases_the_group() {
    for learned in [true, false] {
        let mut table = RemoteMacTable::builder();
        let entry = skipped_row_nhg_entry("10.0.0.2", "10.0.0.3");
        table.insert(vni(100), numbered_mac(0), entry).unwrap();
        let mut h = installed(&[(100, 10)], table.build()).await;
        assert_eq!(h.handle.nexthop_ops().len(), 3);
        let mut other = extern_learn_row(numbered_mac(0), "10.9.9.9");
        other.vlan = Some(10);
        other.flags.extern_learn = learned;
        h.handle.pre_load_fdb(vni(100), other);
        reload(&mut h, &[], RemoteMacTable::new()).await;
        drain_reports_for(&mut h, 120).await;
        assert_eq!(h.handle.nexthop_ops().len(), 0);
        assert_eq!(unicast(&h.handle, 100), 1);
        h.shutdown().await;
    }
}

/// Two instances leave, and the device of the first one doesn't answer.
#[tokio::test(start_paused = true)]
async fn silent_instance_does_not_hold_up_another() {
    let (capture, _guards) = capture_logs("message");
    let rows = [(100, 10), (200, 20), (300, 30)];
    let h = installed(&rows, wanted(&[100, 200], 5)).await;
    h.handle.set_silent_removals(Some((vni(100), false)));
    let (started, resume) = h.handle.gate_next_snapshot();
    let sent = tokio::time::Instant::now();
    h.intent_tx
        .send(intent(2, instances(&rows[2..]), wanted(&[300], 1)))
        .unwrap();
    started.await.unwrap();
    assert!(sent.elapsed() < Duration::from_secs(8));
    assert_eq!(unicast(&h.handle, 200) + flood(&h.handle, 200), 0);
    assert_eq!(unicast(&h.handle, 100), 5);
    assert_eq!(warnings(&capture), 1);
    h.handle.set_silent_removals(None);
    resume.send(()).unwrap();
    h.shutdown().await;
}

/// A device that doesn't answer delays a reload by 5 s at most.
#[tokio::test(start_paused = true)]
async fn silent_removal_has_a_time_limit() {
    let h = installed(&[(100, 10), (300, 30)], wanted(&[100], 5)).await;
    h.handle.set_silent_removals(Some((vni(100), false)));
    let (started, resume) = h.handle.gate_next_snapshot();
    let sent = tokio::time::Instant::now();
    h.intent_tx
        .send(intent(2, instances(&[(300, 30)]), wanted(&[300], 1)))
        .unwrap();
    started.await.unwrap();
    assert!(sent.elapsed() < Duration::from_secs(6));
    h.handle.set_silent_removals(None);
    resume.send(()).unwrap();
    h.shutdown().await;
}

/// A stop does not wait for such a device, and the shutdown drain still finds
/// the rows: no probe has taken over the new VLANs.
#[tokio::test(start_paused = true)]
async fn stop_during_a_silent_removal_reaches_the_drain() {
    let h = installed(&[(100, 10), (300, 30)], wanted(&[100], 5)).await;
    h.handle.set_silent_removals(Some((vni(100), false)));
    let dumps = h.handle.snapshot_dump_calls();
    h.intent_tx
        .send(intent(2, instances(&[(300, 30)]), wanted(&[300], 1)))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(h.handle.silent_waits().len(), 1);
    h.handle.set_silent_removals(None);
    let (handle, stopped) = (h.handle.clone(), tokio::time::Instant::now());
    h.shutdown().await;
    assert!(stopped.elapsed() < Duration::from_secs(1));
    assert_eq!(handle.snapshot_dump_calls(), dumps + 1);
    assert_eq!(unicast(&handle, 100) + flood(&handle, 100), 0);
}

async fn installed_fixed(macs: RemoteMacTable) -> Harness {
    let mut h = mapping_harness(false, false);
    h.intent_tx
        .send(intent(1, instances(&[(100, 10)]), macs))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    h
}

/// A fixed device's flood row has no VLAN, so it stays while only the VLAN changes.
#[tokio::test(start_paused = true)]
async fn vlan_change_keeps_the_flood_row() {
    let mut h = installed_fixed(wanted(&[100], 5)).await;
    let (started, resume) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent(2, instances(&[(100, 20)]), wanted(&[100], 5)))
        .unwrap();
    started.await.unwrap();
    assert_eq!(unicast(&h.handle, 100), 0);
    assert_eq!(flood(&h.handle, 100), 1);
    resume.send(()).unwrap();
    wait_for_generation(&mut h, 2).await;
    assert_eq!(unicast(&h.handle, 100), 5);
    h.shutdown().await;
}

/// A partial read preserves a known binding but says nothing about a
/// different VLAN on the same bridge. Check before the new probe can add
/// the flood entry back.
#[tokio::test(start_paused = true)]
async fn a_vlan_change_does_not_inherit_the_old_ports_kind() {
    let mut h = installed_fixed(wanted(&[100], 0)).await;
    h.handle.set_links(std::collections::BTreeMap::new());
    h.handle.set_link_dump_incomplete(true);
    for (generation, vlan, kept) in [(2, 10, 1), (3, 20, 1), (4, 30, 0)] {
        let (started, resume) = h.handle.gate_next_snapshot();
        h.intent_tx
            .send(intent(
                generation,
                instances(&[(100, vlan)]),
                wanted(&[100], 0),
            ))
            .unwrap();
        started.await.unwrap();
        assert_eq!(flood(&h.handle, 100), kept, "generation {generation}");
        resume.send(()).unwrap();
        wait_for_generation(&mut h, generation).await;
        assert_eq!(flood(&h.handle, 100), 1);
    }
    h.shutdown().await;
}

/// The reply to a write is lost, and the next thing is a reload that deletes
/// the instance. What the write left in the kernel must go too.
#[tokio::test(start_paused = true)]
async fn write_with_a_lost_reply_is_removed_too() {
    let (mac, vlan) = (numbered_mac(0), Some(10));
    let one = |dst| {
        let mut table = RemoteMacTable::builder();
        table.insert(vni(100), mac, entry(dst, None)).unwrap();
        table.build()
    };
    let mut group = RemoteMacTable::builder();
    let members = skipped_row_nhg_entry("10.0.0.2", "10.0.0.3");
    group.insert(vni(100), mac, members).unwrap();
    let (vni, dst) = (vni(100), ipa("10.0.0.2"));
    let cases = [
        (
            one("10.0.0.2"),
            DataplaneOp::AddRemoteFdb {
                vni,
                mac,
                vlan,
                dst,
            },
        ),
        (
            one("10.0.0.2"),
            DataplaneOp::UpdateRemoteFdb {
                vni,
                mac,
                vlan,
                dst,
            },
        ),
        (
            group.build(),
            DataplaneOp::InstallFdbNhg {
                vni,
                mac,
                vlan,
                group_key: rustbgpd_evpn_linux::group_state::AliasGroupKey::new(
                    vni,
                    EthernetSegmentIdentifier::new([7; 10]),
                    EthernetTagId(0),
                ),
                members: vec![],
                standby: None,
                convert_from_dst: false,
            },
        ),
    ];
    for (table, op) in cases {
        for unreadable in [false, true] {
            let case = format!("{op:?}, unreadable {unreadable}");
            let (capture, _guards) = capture_logs("message");
            let before = match op {
                DataplaneOp::UpdateRemoteFdb { .. } => one("10.0.0.4"),
                _ => RemoteMacTable::new(),
            };
            let mut h = installed(&[(100, 10)], before).await;
            h.handle.inject_lost_reply(op.clone(), true);
            h.intent_tx
                .send(intent(2, instances(&[(100, 10)]), table.clone()))
                .unwrap();
            wait_for_generation(&mut h, 2).await;
            assert_eq!(unicast(&h.handle, 100), 1, "{case}");
            if unreadable {
                h.handle.set_remote_fdb_lookup_failing_mac(Some(mac));
            }
            reload(&mut h, &[], RemoteMacTable::new()).await;
            let left = unicast(&h.handle, 100);
            assert_eq!(left, usize::from(unreadable), "{case}");
            assert_eq!(warnings(&capture), left, "{case}");
            if !unreadable {
                drain_reports_for(&mut h, 120).await;
                assert_eq!(h.handle.nexthop_ops().len(), 0, "{case}");
            }
            h.shutdown().await;
        }
    }
}

/// The same for the row of a MAC synchronized from a multihoming peer: its
/// write or its delete got no reply. Another program's row at the key stays.
#[tokio::test(start_paused = true)]
async fn peer_sync_write_with_a_lost_reply_is_removed_too() {
    let (mac, vlan, ifindex) = (mac(1), Some(10), 12);
    let key = (vni(100), vlan, mac);
    let table = |synchronized: bool| {
        let mut table = RemoteMacTable::new();
        if synchronized {
            table.set_peer_sync_fdb(vni(100), mac, "es0".into());
        }
        table
    };
    // (delete, applied, another program's row, VLAN after the reload)
    for (remove, applied, foreign, moved_to) in [
        (false, true, false, None),
        (false, true, false, Some(20)),
        (false, false, false, None),
        (false, false, true, None),
        (true, true, false, None),
        (true, true, false, Some(20)),
        (true, false, false, None),
    ] {
        let case = format!("{remove} {applied} {foreign} {moved_to:?}");
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        let vlans = [10, 20].map(|vid| KernelBridgeVlanInfo {
            vid,
            flags: KernelBridgeVlanFlags::default(),
        });
        setup_peer_sync_vlans(&h, ifindex, vlans.into());
        let present = |h: &Harness| h.handle.kernel_snapshot().local_fdb.contains_key(&key);
        h.intent_tx
            .send(intent(1, instances(&[(100, 10)]), table(remove)))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        assert_eq!(present(&h), remove, "{case}");
        let vni = vni(100);
        let op = if remove {
            DataplaneOp::RemovePeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            }
        } else {
            DataplaneOp::AddPeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            }
        };
        h.handle.inject_lost_reply(op, applied);
        h.intent_tx
            .send(intent(2, instances(&[(100, 10)]), table(!remove)))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert_eq!(present(&h), applied != remove, "{case}");
        if foreign {
            let row = peer_sync_row(mac, vlan, false);
            h.handle.pre_load_local_fdb(vni, ifindex, row);
        }
        let (started, resume) = h.handle.gate_next_snapshot();
        let rows: Vec<_> = moved_to.map(|vlan| (100, vlan)).into_iter().collect();
        h.intent_tx
            .send(intent(3, instances(&rows), table(false)))
            .unwrap();
        started.await.unwrap();
        assert_eq!(present(&h), foreign, "{case}");
        resume.send(()).unwrap();
        h.shutdown().await;
    }
}

/// The same for a VXLAN row that the daemon puts back under a bridge row of
/// unknown origin. That bridge row stays.
#[tokio::test(start_paused = true)]
async fn repaired_self_row_with_a_lost_reply_is_removed_too() {
    for applied in [true, false] {
        let table = || wanted(&[100], 1);
        let mut h = installed(&[(100, 10)], table()).await;
        let mut master = extern_learn_row(numbered_mac(0), "10.0.0.2");
        master.vlan = Some(10);
        master.dst = None;
        h.handle.pre_load_fdb(vni(100), master);
        h.handle.inject_self_lost_reply(applied);
        h.intent_tx
            .send(intent(2, instances(&[(100, 10)]), table()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        let dst = |h: &Harness| {
            let kernel = h.handle.kernel_snapshot();
            let row = kernel.find_fdb_in_vlan(vni(100), numbered_mac(0), Some(10));
            row.expect("the bridge row must stay").dst
        };
        assert_eq!(dst(&h).is_some(), applied);
        let (started, resume) = h.handle.gate_next_snapshot();
        h.intent_tx
            .send(intent(3, EvpnInstanceTable::new(), RemoteMacTable::new()))
            .unwrap();
        started.await.unwrap();
        assert_eq!(dst(&h), None);
        resume.send(()).unwrap();
        h.shutdown().await;
    }
}

/// An instance comes back while its rows are being removed: the rows that are
/// left stay. The rows of an instance that is gone for good still go.
#[tokio::test(start_paused = true)]
async fn restored_instance_keeps_its_rows() {
    let rows = [(100, 10), (200, 20)];
    let mut h = installed(&rows, wanted(&[100, 200], 5)).await;
    h.handle.set_silent_removals(Some((vni(100), false)));
    let (started, resume) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent(2, instances(&[]), RemoteMacTable::new()))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(h.handle.silent_waits().len(), 1);
    h.handle.set_silent_removals(None);
    h.intent_tx
        .send(intent(3, instances(&rows[..1]), wanted(&[100], 5)))
        .unwrap();
    started.await.unwrap();
    assert_eq!((unicast(&h.handle, 100), flood(&h.handle, 100)), (5, 1));
    assert_eq!((unicast(&h.handle, 200), flood(&h.handle, 200)), (0, 0));
    resume.send(()).unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!((unicast(&h.handle, 100), flood(&h.handle, 100)), (5, 1));
    h.shutdown().await;
}

/// Changes to other instances don't start the removal again, so its time limit
/// holds.
#[tokio::test(start_paused = true)]
async fn other_instance_changes_do_not_prolong_a_removal() {
    let h = installed(&[(100, 10), (200, 20)], wanted(&[100, 200], 5)).await;
    h.handle.set_silent_removals(Some((vni(100), false)));
    let (mut started, _resume) = h.handle.gate_next_snapshot();
    let sent = tokio::time::Instant::now();
    for (generation, rows) in (2..).zip([&[(300, 30)][..], &[]].into_iter().cycle()) {
        h.intent_tx
            .send(intent(generation, instances(rows), RemoteMacTable::new()))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        if started.try_recv().is_ok() {
            break;
        }
        assert!(sent.elapsed() < Duration::from_secs(8));
    }
    assert_eq!(unicast(&h.handle, 200) + flood(&h.handle, 200), 0);
}

/// A shared port can lose its mapping and a fixed port can leave its
/// bridge. Both keep their entries.
#[tokio::test(start_paused = true)]
async fn row_of_a_lost_tunnel_mapping_is_not_left_silently() {
    check_lost_mapping(false).await;
}

#[tokio::test(start_paused = true)]
async fn lost_mapping_after_an_incomplete_first_link_dump() {
    check_lost_mapping(true).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Flood,
    Unicast,
    Repaired,
    RepairedGroup,
    Unconfirmed,
    LostBeforeCheck,
}

async fn check_lost_mapping(incomplete: bool) {
    for shared in [true, false] {
        for row in [
            Row::RepairedGroup,
            Row::LostBeforeCheck,
            Row::Flood,
            Row::Unicast,
            Row::Repaired,
            Row::Unconfirmed,
        ] {
            check_lost_row(incomplete, shared, row).await;
        }
    }
}

fn mapping_harness(incomplete: bool, shared: bool) -> Harness {
    let h = Harness::spawn(ReconcileActorConfig::for_tests());
    let mut link = managed_link("br100", 5, true, vec![]);
    if shared && !incomplete {
        link.svd_vxlan_ports
            .push(rustbgpd_evpn_linux::snapshot::KernelSvdVxlanInfo {
                ifindex: 8,
                up: true,
                vnifilter: true,
                local_ip: None,
                learning_disabled: Some(true),
            });
    } else if !shared {
        link.vxlan = Some(KernelVxlanInfo {
            ifindex: 8,
            up: true,
            vni: 100,
            local_ip: ipa("10.0.0.1"),
            learning_disabled: Some(true),
        });
    }
    h.handle.set_links([("br100".into(), link)].into());
    let mut device = managed_vxlan_link("vx100", 8, vec![], 100);
    if shared {
        device.collect_metadata = true;
        device.vni = None;
    }
    h.handle.set_vxlans([("vx100".into(), device)].into());
    h.handle.set_link_dump_incomplete(incomplete);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h
}

/// An incomplete list or an unknown initial binding cannot prove deletion.
#[tokio::test(start_paused = true)]
async fn a_detached_port_keeps_its_mac_but_a_deleted_device_does_not() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Change {
        Detached,
        Deleted,
        PartialList,
        DeletedAfterLostReply,
    }
    use Change::{Deleted, DeletedAfterLostReply, Detached, PartialList};
    for (shared, incomplete, change) in [
        (false, false, Detached),
        (true, false, Detached),
        (true, true, Detached),
        (false, false, PartialList),
        (false, false, Deleted),
        (false, false, DeletedAfterLostReply),
        (true, true, Deleted),
    ] {
        let deleted = change != Detached;
        let partial = change == PartialList;
        let (capture, _guards) = capture_logs("message");
        let mut h = mapping_harness(incomplete, shared);
        let mut macs = RemoteMacTable::builder();
        macs.insert(vni(100), numbered_mac(0), entry("10.0.0.2", None))
            .unwrap();
        let macs = macs.build();
        let active = |generation| intent(generation, instances(&[(100, 10)]), macs.clone());
        if change == DeletedAfterLostReply {
            h.handle.inject_lost_reply(
                DataplaneOp::AddRemoteFdb {
                    vni: vni(100),
                    mac: numbered_mac(0),
                    vlan: Some(10),
                    dst: ipa("10.0.0.2"),
                },
                true,
            );
        }
        h.intent_tx.send(active(1)).unwrap();
        wait_for_generation(&mut h, 1).await;
        assert_eq!(unicast(&h.handle, 100), 1);
        h.handle
            .omit_remote_fdb_in_next_dump(vni(100), Some(10), numbered_mac(0));
        h.handle.set_link_dump_incomplete(partial);
        h.handle.set_links(BTreeMap::new());
        let mut devices = h.handle.kernel_snapshot().vxlans;
        if deleted {
            devices.clear();
            h.handle
                .force_remove_fdb(vni(100), Some(10), numbered_mac(0));
        } else {
            let device = devices.get_mut("vx100").unwrap();
            device.bridge = None;
            device.master = None;
        }
        h.handle.set_vxlans(devices);
        h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
        h.handle.set_probe(
            vni(100),
            InstanceProbe::NotReady {
                reason: "port detached".into(),
            },
        );
        h.intent_tx.send(active(2)).unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(!lost_write_warning(&capture), "{change:?}");
        let resume = reload_until_dump(&mut h, &[], RemoteMacTable::new()).await;
        assert_eq!(unicast(&h.handle, 100), usize::from(!deleted));
        assert_eq!(
            warnings(&capture),
            usize::from(!deleted || partial || incomplete),
            "shared {shared}, incomplete {incomplete}, deleted {deleted}, partial {partial}"
        );
        resume.send(()).unwrap();
        wait_for_generation(&mut h, 3).await;
        h.shutdown().await;
    }
}

fn lost_write_warning(capture: &Capture) -> bool {
    capture.lines.lock().unwrap().iter().any(|(level, line)| {
        *level == tracing::Level::WARN
            && line.contains("unconfirmed FDB write lost its VXLAN mapping")
    })
}

/// The daemon stops before a pass can check a write that got no reply. Only the
/// drain's own complete list can prove that the device was deleted meanwhile.
#[tokio::test(start_paused = true)]
async fn drain_takes_a_device_deletion_from_its_own_dump() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Dump {
        Deleted,
        Detached,
        Partial,
        Failed,
        /// Deleted, but no dump ever showed which device carried the VNI.
        UnknownDevice,
    }
    for dump in [
        Dump::Deleted,
        Dump::Detached,
        Dump::Partial,
        Dump::Failed,
        Dump::UnknownDevice,
    ] {
        let (capture, _guards) = capture_logs("message");
        let unknown = dump == Dump::UnknownDevice;
        let mut h = mapping_harness(unknown, unknown);
        h.handle.inject_lost_reply(
            DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: numbered_mac(0),
                vlan: Some(10),
                dst: ipa("10.0.0.2"),
            },
            true,
        );
        let mut macs = RemoteMacTable::builder();
        macs.insert(vni(100), numbered_mac(0), entry("10.0.0.2", None))
            .unwrap();
        h.intent_tx
            .send(intent(1, instances(&[(100, 10)]), macs.build()))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        h.handle.set_links(BTreeMap::new());
        let mut devices = h.handle.kernel_snapshot().vxlans;
        if dump == Dump::Detached {
            let device = devices.get_mut("vx100").unwrap();
            device.bridge = None;
            device.master = None;
        } else {
            devices.clear();
        }
        h.handle.set_vxlans(devices);
        h.handle.set_link_dump_incomplete(dump == Dump::Partial);
        h.handle
            .omit_remote_fdb_in_next_dump(vni(100), Some(10), numbered_mac(0));
        h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
        if dump == Dump::Failed {
            h.handle.inject_snapshot_dump_failure();
        }
        let handle = h.handle.clone();
        let (dumps, lookups) = (
            handle.snapshot_dump_calls(),
            handle.remote_fdb_lookup_calls(),
        );
        h.shutdown().await;
        assert_eq!(handle.snapshot_dump_calls(), dumps + 1, "{dump:?}");
        // Without a dump the drain checks nothing and says so itself.
        let checked = dump != Dump::Failed;
        assert_eq!(
            handle.remote_fdb_lookup_calls() > lookups,
            checked,
            "{dump:?}"
        );
        let failed = (capture.lines.lock().unwrap().iter())
            .any(|(_, line)| line.contains("shutdown snapshot dump failed"));
        assert_eq!(failed, !checked, "{dump:?}");
        let warned = !matches!(dump, Dump::Deleted | Dump::Failed);
        assert_eq!(lost_write_warning(&capture), warned, "{dump:?}");
    }
}

async fn check_lost_row(incomplete: bool, shared: bool, kind: Row) {
    let (capture, _guards) = capture_logs("message");
    let mut h = mapping_harness(incomplete, shared);
    let table = || {
        if kind == Row::Flood {
            return wanted(&[100], 0);
        }
        let mut table = RemoteMacTable::builder();
        let entry = if kind == Row::RepairedGroup {
            skipped_row_nhg_entry("10.0.0.2", "10.0.0.3")
        } else {
            entry("10.0.0.2", None)
        };
        table.insert(vni(100), numbered_mac(0), entry).unwrap();
        table.build()
    };
    if matches!(kind, Row::Unconfirmed | Row::LostBeforeCheck) {
        h.handle.inject_lost_reply(
            DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: numbered_mac(0),
                vlan: Some(10),
                dst: ipa("10.0.0.2"),
            },
            true,
        );
    }
    h.intent_tx
        .send(intent(1, instances(&[(100, 10)]), table()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    if matches!(kind, Row::Repaired | Row::RepairedGroup) {
        let mut master = extern_learn_row(numbered_mac(0), "10.0.0.2");
        master.vlan = Some(10);
        master.dst = None;
        h.handle.pre_load_fdb(vni(100), master);
        h.intent_tx
            .send(intent(2, instances(&[(100, 10)]), table()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        let kernel = h.handle.kernel_snapshot();
        let row = kernel
            .find_fdb_in_vlan(vni(100), numbered_mac(0), Some(10))
            .unwrap();
        assert!(row.is_repaired_self());
        assert_eq!(row.nh_id.is_some(), kind == Row::RepairedGroup);
    } else if kind == Row::Flood {
        assert_eq!(flood(&h.handle, 100), 1);
    } else {
        assert_eq!(unicast(&h.handle, 100), 1);
    }
    h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
    if kind == Row::LostBeforeCheck {
        h.handle.set_probe(
            vni(100),
            InstanceProbe::NotReady {
                reason: "mapping gone".into(),
            },
        );
        h.handle
            .omit_remote_fdb_in_next_dump(vni(100), Some(10), numbered_mac(0));
        h.intent_tx
            .send(intent(2, instances(&[(100, 10)]), table()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(
            lost_write_warning(&capture),
            "incomplete {incomplete}, shared {shared}"
        );
    }
    h.handle.set_link_dump_incomplete(false);
    // Inspect removal before the ordinary diff gets a second chance at flood rows.
    let resume = reload_until_dump(&mut h, &[], RemoteMacTable::new()).await;
    let case = format!("shared {shared}, {kind:?}, incomplete {incomplete}");
    if kind == Row::Flood {
        assert_eq!(flood(&h.handle, 100), 1, "{case}");
    } else {
        let kernel = h.handle.kernel_snapshot();
        let row = kernel.find_fdb_in_vlan(vni(100), numbered_mac(0), Some(10));
        if kind == Row::RepairedGroup {
            assert!(row.is_some_and(|r| r.nh_id.is_some()), "{case}");
        } else {
            assert_eq!(row.and_then(|r| r.dst), Some(ipa("10.0.0.2")), "{case}");
        }
    }
    let expected = usize::from(kind != Row::LostBeforeCheck);
    assert_eq!(warnings(&capture), expected, "{case}");
    resume.send(()).unwrap();
    wait_for_generation(&mut h, 3).await;
    let lookups = h.handle.remote_fdb_lookup_calls();
    drain_reports_for(&mut h, 600).await;
    // At most one for each periodic pass.
    let lookups = h.handle.remote_fdb_lookup_calls() - lookups;
    assert!(lookups <= 10, "{lookups} lookups, {case}");
    assert_eq!(warnings(&capture), expected, "{case}");
    h.shutdown().await;
}

/// One of two deleted instances comes back while the other one's delete is
/// unanswered. The other one is still removed, without a further change.
#[tokio::test(start_paused = true)]
async fn restored_instance_does_not_drop_the_removal_of_another() {
    let rows = [(100, 10), (200, 20)];
    let mut h = installed(&rows, wanted(&[100, 200], 5)).await;
    h.handle.set_silent_removals(Some((vni(200), false)));
    h.intent_tx
        .send(intent(2, instances(&[]), RemoteMacTable::new()))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(h.handle.silent_waits().len(), 1);
    assert!(unicast(&h.handle, 200) + flood(&h.handle, 200) > 0);
    h.handle.set_silent_removals(None);
    h.intent_tx
        .send(intent(3, instances(&rows[..1]), wanted(&[100], 5)))
        .unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!((unicast(&h.handle, 200), flood(&h.handle, 200)), (0, 0));
    assert_eq!((unicast(&h.handle, 100), flood(&h.handle, 100)), (5, 1));
    h.shutdown().await;
}
