//! Lose the reply after admission, then change intent before the retry.
//! The fake only logs writes that reached the kernel, not failed attempts.
use super::*;
use rustbgpd_evpn_linux::L3RowKey;
use rustbgpd_evpn_linux::group_state::L3NhgKey;
use rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget;
use std::net::Ipv4Addr;

const HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

fn prefixes(hop: IpAddr, mac: MacAddress) -> RemoteIpPrefixTable {
    let mut routes = RemoteIpPrefixTable::new();
    routes.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(l3_prefix(), hop, 101, mac),
    );
    routes
}

fn two() -> RemoteIpPrefixTable {
    let mut routes = l3_single_prefix(mac(0xee), "10.0.0.9");
    routes.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(l3_prefix(), HOP, 101, l3_router_mac()),
    );
    routes
}

// Select the physical operations by kind rather than relying on plan order.
fn scalar_ops(routes: &RemoteIpPrefixTable, vrfs: &IpVrfTable, delete: bool) -> [DataplaneOp; 3] {
    use DataplaneOp::{AddL3Neighbor, AddRemoteIpRoute, RemoveL3Neighbor, RemoveRemoteIpRoute};
    use rustbgpd_evpn_linux::l3_diff::{L3OwnedState, compute_l3_diff, record_l3_success};
    let ready = [(l3_vrf_id(), L3_IFINDEX)].into();
    let groups = rustbgpd_evpn_linux::group_state::L3FdbNhgOwnedMap::new();
    let plan = |routes: &RemoteIpPrefixTable, owned: &L3OwnedState| {
        compute_l3_diff(routes, owned, &groups, &ready, vrfs).ops
    };
    let mut owned = L3OwnedState::default();
    let mut ops = plan(routes, &owned);
    if delete {
        for op in &ops {
            record_l3_success(&mut owned, op);
        }
        ops = plan(&RemoteIpPrefixTable::new(), &owned);
    }
    ops.sort_by_key(|op| match op {
        AddRemoteIpRoute { .. } | RemoveRemoteIpRoute { .. } => 0,
        AddL3Neighbor { .. } | RemoveL3Neighbor { .. } => 1,
        _ => 2,
    });
    ops.try_into().unwrap()
}
fn adds(next_hop: IpAddr, router_mac: MacAddress) -> [DataplaneOp; 3] {
    scalar_ops(&prefixes(next_hop, router_mac), &l3_ip_vrfs(), false)
}
fn removes() -> [DataplaneOp; 3] {
    scalar_ops(&prefixes(HOP, l3_router_mac()), &l3_ip_vrfs(), true)
}

async fn send(h: &mut Harness, generation: u64, routes: RemoteIpPrefixTable) {
    publish_l3(h, generation, &l3_ip_vrfs(), routes).await;
}

fn empty(h: &InMemoryHandle) -> bool {
    h.l3_routes().is_empty() && h.l3_neighbors().is_empty() && h.l3_vxlan_fdb().is_empty()
}

fn take_over(h: &InMemoryHandle, row: usize) {
    match row {
        0 => h.pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.9.9.9"), false),
        1 => h.pre_load_l3_neighbor(L3_IFINDEX, HOP, mac(9), false),
        _ => h.pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.9.9.9"), false),
    }
}

fn assert_foreign(h: &InMemoryHandle, row: usize) {
    match row {
        0 => assert!(!h.l3_routes()[&(L3_TABLE_ID, l3_prefix())].marked),
        1 => assert!(!h.l3_neighbors()[&(L3_IFINDEX, HOP)].marked),
        _ => assert!(!h.l3_vxlan_fdb()[&(L3_IFINDEX, l3_router_mac())].marked),
    }
}

#[tokio::test(start_paused = true)]
async fn lost_add_or_delete_stops_at_that_row_and_preserves_foreign_takeover() {
    for delete in [false, true] {
        let ops = if delete {
            removes()
        } else {
            adds(HOP, l3_router_mac())
        };
        for (row, op) in ops.into_iter().enumerate() {
            for (landed, foreign) in [(true, false), (false, false), (true, true)] {
                let mut h = spawn_l3_harness();
                if delete {
                    send(&mut h, 1, two()).await;
                }
                h.handle.inject_lost_reply(op.clone(), landed);
                let routes = (!delete).then(two).unwrap_or_default();
                send(&mut h, 2, routes).await;
                let (r, n, f) = l3_kernel_rows(&h.handle);
                assert_eq!([r, n, f][row], landed != delete, "{op:?}");
                // The second prefix sorts after this one in every phase.
                let second = [
                    h.handle.l3_routes().keys().any(|k| k.1 != l3_prefix()),
                    h.handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.9")),
                    h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac(0xee)),
                ];
                assert_eq!(second[row], delete, "continued after {op:?}");
                if foreign {
                    take_over(&h.handle, row);
                }
                send(&mut h, 3, RemoteIpPrefixTable::new()).await;
                if foreign {
                    assert_foreign(&h.handle, row);
                } else {
                    assert!(empty(&h.handle), "{op:?}");
                }
                h.shutdown().await;
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn lost_replacement_replans_from_the_actual_value() {
    for row in 0..3 {
        let (hop, router) = if row == 1 {
            (HOP, mac(8))
        } else {
            (OTHER, l3_router_mac())
        };
        for (landed, foreign) in [(true, false), (false, false), (true, true)] {
            let (mut h, _) = spawn_l3_ready(prefixes(HOP, l3_router_mac())).await;
            let op = adds(hop, router)[row].clone();
            h.handle.inject_lost_reply(op.clone(), landed);
            send(&mut h, 2, prefixes(hop, router)).await;
            let log = h.handle.l3_op_log();
            assert_eq!(log.contains(&op), landed, "{op:?}");
            if landed {
                assert_eq!(log.last(), Some(&op), "continued after {op:?}");
            }
            if foreign {
                take_over(&h.handle, row);
            }
            send(&mut h, 3, prefixes(hop, router)).await;
            if foreign {
                assert_foreign(&h.handle, row);
            } else {
                let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
                let neighbor = h.handle.l3_neighbors()[&(L3_IFINDEX, hop)];
                let fdb = &h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, router)];
                assert_eq!((route.next_hop, neighbor.router_mac), (hop, router));
                assert_eq!(
                    fdb.target,
                    InMemoryL3VxlanFdbTarget::SingleDst { dst: hop.into() }
                );
                assert_eq!(h.handle.l3_op_log().iter().filter(|o| **o == op).count(), 1);
            }
            send(&mut h, 4, RemoteIpPrefixTable::new()).await;
            if foreign {
                assert_foreign(&h.handle, row);
            } else {
                assert!(empty(&h.handle));
            }
            h.shutdown().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn omitted_route_needs_proof_even_after_repeated_misses() {
    let mut h = spawn_l3_harness();
    h.handle
        .inject_lost_reply(adds(HOP, l3_router_mac())[0].clone(), true);
    send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
    let row = L3RowKey::Route((L3_TABLE_ID, l3_prefix()));
    let before = h.handle.l3_adoption_dump_calls();
    let since = h.progress.borrow().l3_held_since.unwrap();
    for g in 2..=11 {
        h.handle
            .set_l3_row_lookup_answer(Some(if g == 2 { Err(5) } else { Ok(false) }));
        h.handle
            .omit_l3_route_from_next_census(L3_TABLE_ID, l3_prefix());
        send(&mut h, g, RemoteIpPrefixTable::new()).await;
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
        assert_eq!(h.progress.borrow().l3_held_since, Some(since));
    }
    assert_eq!(h.handle.l3_adoption_dump_calls() - before, 10);
    assert_eq!(h.handle.l3_row_lookups(), vec![row; 10]);
    h.handle.set_l3_row_lookup_answer(None);
    h.handle
        .omit_l3_route_from_next_census(L3_TABLE_ID, l3_prefix());
    send(&mut h, 12, RemoteIpPrefixTable::new()).await;
    assert!(empty(&h.handle));
    assert_eq!(h.handle.l3_row_lookups(), vec![row; 11]);
    assert!(h.progress.borrow().l3_held_since.is_none());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn removed_vrf_retains_pending_scope_through_later_cleanup_passes() {
    for op in adds(HOP, l3_router_mac()) {
        let mut h = spawn_l3_harness();
        h.handle.inject_lost_reply(op.clone(), true);
        send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
        let before = h.handle.l3_op_log();
        assert!(before.contains(&op));
        for g in 2..=4 {
            if g == 2 {
                h.handle.inject_l3_adoption_dump_failure();
            }
            if g == 3 {
                h.handle.edit_next_l3_dump(|d| d.verified_scopes.clear());
            }
            publish_l3(&mut h, g, &IpVrfTable::new(), RemoteIpPrefixTable::new()).await;
            if g < 4 {
                assert_eq!(before, h.handle.l3_op_log());
            }
        }
        assert!(empty(&h.handle), "orphaned {op:?}");
        let calls = h.handle.l3_adoption_dump_calls();
        publish_l3(&mut h, 5, &IpVrfTable::new(), RemoteIpPrefixTable::new()).await;
        assert_eq!(h.handle.l3_adoption_dump_calls(), calls);
        assert!(h.handle.l3_row_lookups().is_empty());
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn intent_changes_after_the_settlement_read_starts() {
    let mut h = spawn_l3_harness();
    let [route, neighbor, _] = adds(HOP, l3_router_mac());
    h.handle.inject_lost_reply(neighbor.clone(), false);
    send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
    let (entered, resume) = h.handle.gate_next_l3_dump();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), prefixes(HOP, l3_router_mac())))
        .unwrap();
    entered.await.unwrap();
    h.intent_tx
        .send(l3_intent(3, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    resume.send(()).unwrap();
    wait_for_generation(&mut h, 3).await;
    let log = h.handle.l3_op_log();
    assert!(
        !log.contains(&neighbor) && !log.contains(&route),
        "wrote from stale intent"
    );
    assert_eq!(
        h.handle.l3_row_lookups(),
        [L3RowKey::Neighbor((L3_IFINDEX, HOP))]
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn same_prefix_table_move_needs_proof_of_old_delete() {
    use super::lost_rows::{routes_to, v6_prefix};
    for (prefix, local) in [(l3_prefix(), "10.0.0.1"), (v6_prefix(), "fd00::1")] {
        let old = l3_ip_vrfs_with(l3_local_mac(), ipa(local));
        let status = |table_id| IpVrfStatus::Ready {
            vrf_ifindex: 41,
            l3vxlan_ifindex: L3_IFINDEX,
            table_id,
            local_vtep_ip: ipa(local),
            router_mac: l3_local_mac(),
        };
        let mut v = old.get("vrf101").unwrap().clone();
        v.table_id = 301;
        let mut vrfs = IpVrfTable::new();
        vrfs.insert(v).unwrap();
        let routes = || routes_to(prefix, false);
        for applied in [false, true] {
            let mut h = spawn_l3_harness();
            h.handle.set_ip_vrf_status(l3_vrf_id(), status(L3_TABLE_ID));
            publish_l3(&mut h, 1, &old, routes()).await;
            h.handle.set_ip_vrf_status(l3_vrf_id(), status(301));
            let [remove, ..] = scalar_ops(&routes(), &old, true);
            h.handle.inject_lost_reply(remove, applied);
            publish_l3(&mut h, 2, &vrfs, routes()).await;
            assert!(!h.handle.kernel_has_l3_route(301, prefix));
            assert_eq!(h.handle.kernel_has_l3_route(L3_TABLE_ID, prefix), !applied);
            publish_l3(&mut h, 3, &vrfs, routes()).await;
            assert!(!h.handle.kernel_has_l3_route(L3_TABLE_ID, prefix));
            assert_eq!(h.handle.kernel_has_l3_route(301, prefix), !applied);
            assert_eq!(h.progress.borrow().l3_held_since.is_some(), applied);
            h.shutdown().await;
        }
    }
}

fn group_op(install: bool) -> DataplaneOp {
    let (vrf_id, prefix, table_id) = (l3_vrf_id(), l3_prefix(), L3_TABLE_ID);
    let (l3vxlan_ifindex, router_mac) = (L3_IFINDEX, l3_router_mac());
    let group_key = L3NhgKey::new(vrf_id, l3vxlan_ifindex, router_mac);
    if install {
        DataplaneOp::InstallL3FdbNhg {
            vrf_id,
            prefix,
            table_id,
            l3vxlan_ifindex,
            router_mac,
            group_key,
            members: vec![HOP, OTHER],
        }
    } else {
        DataplaneOp::RemoveL3FdbNhg {
            vrf_id,
            prefix,
            table_id,
            l3vxlan_ifindex,
            router_mac,
            group_key,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn foreign_route_at_another_metric_does_not_release_dependencies() {
    let mut h = spawn_l3_harness();
    send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
    h.handle.inject_lost_reply(removes()[0].clone(), false);
    send(&mut h, 2, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    h.handle.pre_load_l3_route_with_metric(
        L3_TABLE_ID,
        l3_prefix(),
        L3_IFINDEX,
        OTHER,
        false,
        17,
        0,
    );
    send(&mut h, 3, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    take_over(&h.handle, 0);
    send(&mut h, 4, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    assert_foreign(&h.handle, 0);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h.handle.force_remove_l3_route(L3_TABLE_ID, l3_prefix());
    send(&mut h, 5, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_none());
    assert!(empty(&h.handle));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn lost_restart_claim_keeps_adopted_group_through_withdrawal() {
    let ecmp = || l3_all_active_prefixes(vec![HOP, OTHER]);
    let mut first = spawn_l3_harness();
    send(&mut first, 1, ecmp()).await;
    let prior = first.crash();
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    copy_l3_kernel_state(&prior, &h.handle);
    h.handle.inject_lost_reply(group_op(true), true);
    send(&mut h, 1, ecmp()).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    assert_eq!(h.handle.nexthop_ops(), prior.nexthop_ops());
    send(&mut h, 2, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_none());
    assert_eq!(h.handle.l3_vxlan_fdb().len(), 0, "untracked Router MAC");
    assert!(empty(&h.handle));
    assert!(h.handle.nexthop_ops().is_empty(), "unreaped group");
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn unknown_group_write_pins_group_and_members_through_read_failure() {
    for install in [true, false] {
        for landed in [true, false] {
            let mut h = spawn_l3_harness();
            let ecmp = || l3_all_active_prefixes(vec![HOP, OTHER]);
            if !install {
                send(&mut h, 1, ecmp()).await;
            }
            h.handle.inject_lost_reply(group_op(install), landed);
            let routes = install.then(ecmp).unwrap_or_default();
            send(&mut h, 2, routes).await;
            let pinned = h.handle.nexthop_ops();
            assert_eq!(pinned.len(), 3);
            assert_eq!(l3_kernel_rows(&h.handle), (false, true, landed == install));
            h.handle.inject_l3_adoption_dump_failure();
            // L2 and L3 share bitmap slots but use different high tag bits.
            h.handle.set_probe(vni(100), InstanceProbe::Ready);
            let mut macs = RemoteMacTable::builder();
            let remote = entry_multi_homed("10.0.0.4", &["10.0.0.5"], 7);
            macs.insert(vni(100), mac(1), remote).unwrap();
            let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
            h.intent_tx.send(intent(3, inst, macs.build())).unwrap();
            wait_for_generation(&mut h, 3).await;
            let nh = h.handle.nexthop_ops();
            assert!(pinned.iter().all(|(id, row)| nh.get(id) == Some(row)));
            let slots: std::collections::BTreeSet<_> =
                nh.keys().map(|id| id & 0x0fff_ffff).collect();
            assert_eq!(slots.len(), 6);
            h.handle.inject_l3_adoption_dump_failure();
            send(&mut h, 4, RemoteIpPrefixTable::new()).await;
            assert_eq!(h.handle.nexthop_ops(), pinned);
            if install {
                send(&mut h, 5, ecmp()).await;
                assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
                assert_eq!(
                    h.handle.install_l3_fdb_nhg_row_calls(),
                    if landed { 1 } else { 2 }
                );
            }
            send(&mut h, 6, RemoteIpPrefixTable::new()).await;
            assert!(h.handle.nexthop_ops().is_empty() && empty(&h.handle));
            h.shutdown().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn switch_delete_is_not_an_acknowledged_group_install() {
    for landed in [false, true] {
        let mut h = spawn_l3_harness();
        h.handle
            .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), HOP, true);
        h.handle.inject_lost_reply(group_op(false), landed);
        send(&mut h, 1, l3_all_active_prefixes(vec![HOP, OTHER])).await;
        assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), 0);
        assert_eq!(l3_kernel_rows(&h.handle), (false, true, !landed));
        let pinned = h.handle.nexthop_ops();
        assert_eq!(pinned.len(), 3);
        h.handle.inject_l3_adoption_dump_failure();
        send(&mut h, 2, RemoteIpPrefixTable::new()).await;
        assert_eq!(h.handle.nexthop_ops(), pinned);
        send(&mut h, 3, l3_all_active_prefixes(vec![HOP, OTHER])).await;
        assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), 1);
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
        send(&mut h, 4, RemoteIpPrefixTable::new()).await;
        assert!(empty(&h.handle) && h.handle.nexthop_ops().is_empty());
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_requires_proof_for_pending_and_newly_unanswered_writes() {
    for confirmed in [false, true] {
        let mut h = spawn_l3_harness();
        h.handle
            .inject_lost_reply(adds(HOP, l3_router_mac())[0].clone(), true);
        send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
        if !confirmed {
            h.handle.inject_l3_adoption_dump_failure();
        }
        let handle = h.handle.clone();
        h.shutdown().await;
        assert_eq!(
            l3_kernel_rows(&handle),
            (!confirmed, !confirmed, !confirmed)
        );
    }
    let (h, _) = spawn_l3_ready(prefixes(HOP, l3_router_mac())).await;
    let handle = h.handle.clone();
    handle.inject_lost_reply(removes()[0].clone(), true);
    h.shutdown().await;
    assert_eq!(l3_kernel_rows(&handle), (false, true, true));
}

#[tokio::test(start_paused = true)]
async fn managed_device_removal_settles_a_lost_write_after_the_link_disappears() {
    let mut h = spawn_l3_harness();
    h.handle
        .inject_lost_reply(adds(HOP, l3_router_mac())[0].clone(), true);
    send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    let name = "l3vxlan101";
    let link = managed_vxlan_link(
        name,
        L3_IFINDEX,
        vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan101"],
        101,
    );
    h.handle.set_vxlans([(name.into(), link)].into());
    let empty_plan = ManagedNetdevTable::from_bridge_map("leaf-1".into(), BTreeMap::new());
    h.handle.inject_l3_adoption_dump_failure();
    for generation in [2, 3] {
        h.intent_tx
            .send(intent_with_managed_netdevs(generation, empty_plan.clone()))
            .unwrap();
        wait_for_generation(&mut h, generation).await;
        assert!(!h.handle.kernel_snapshot().vxlans.contains_key(name));
        assert!(empty(&h.handle));
        assert_eq!(h.progress.borrow().l3_held_since.is_some(), generation == 2);
    }
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn edited_vxlan_does_not_hide_the_original_pending_neighbor() {
    let mut h = spawn_l3_harness();
    h.handle
        .inject_lost_reply(adds(HOP, l3_router_mac())[1].clone(), true);
    send(&mut h, 1, prefixes(HOP, l3_router_mac())).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    let mut vrf = l3_ip_vrfs().get_by_id(l3_vrf_id()).unwrap().clone();
    vrf.l3vxlan_device = "new".into();
    let mut changed = IpVrfTable::new();
    changed.insert(vrf).unwrap();
    let new = managed_vxlan_link("new", L3_IFINDEX + 1, vec![], 101);
    h.handle.set_vxlans([("new".into(), new)].into());
    publish_l3(&mut h, 2, &changed, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_none());
    send(&mut h, 3, RemoteIpPrefixTable::new()).await;
    assert!(empty(&h.handle));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn visible_own_route_settles_despite_foreign_backup() {
    let (mut h, _) = spawn_l3_ready(prefixes(HOP, l3_router_mac())).await;
    h.handle.inject_lost_reply(removes()[0].clone(), false);
    send(&mut h, 2, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_some());
    h.handle.edit_next_l3_dump(|d| {
        d.foreign_routes.insert((l3_vrf_id(), l3_prefix()));
        d.unconfirmed
            .insert(L3RowKey::Route((L3_TABLE_ID, l3_prefix())));
    });
    send(&mut h, 3, RemoteIpPrefixTable::new()).await;
    assert!(h.progress.borrow().l3_held_since.is_none());
    send(&mut h, 4, RemoteIpPrefixTable::new()).await;
    assert!(empty(&h.handle));
    h.shutdown().await;
}
