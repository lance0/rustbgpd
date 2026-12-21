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

fn adds(next_hop: IpAddr, router_mac: MacAddress) -> [DataplaneOp; 3] {
    let (vrf_id, l3vxlan_ifindex) = (l3_vrf_id(), L3_IFINDEX);
    [
        DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix: l3_prefix(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
        DataplaneOp::AddL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
        DataplaneOp::AddL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
    ]
}

fn removes() -> [DataplaneOp; 3] {
    let (vrf_id, l3vxlan_ifindex) = (l3_vrf_id(), L3_IFINDEX);
    [
        DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix: l3_prefix(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex,
            next_hop: HOP,
        },
        DataplaneOp::RemoveL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop: HOP,
        },
        DataplaneOp::RemoveL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            router_mac: l3_router_mac(),
        },
    ]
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
                send(
                    &mut h,
                    2,
                    if delete {
                        RemoteIpPrefixTable::new()
                    } else {
                        two()
                    },
                )
                .await;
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
                assert_eq!(
                    h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())].next_hop,
                    hop
                );
                assert_eq!(
                    h.handle.l3_neighbors()[&(L3_IFINDEX, hop)].router_mac,
                    router
                );
                assert_eq!(
                    h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, router)].target,
                    InMemoryL3VxlanFdbTarget::SingleDst { next_hop: hop }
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
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let before = h.handle.l3_adoption_dump_calls();
    for g in 2..=7 {
        h.handle
            .set_l3_row_lookup_answer(Some(if g == 2 { Err(5) } else { Ok(false) }));
        h.handle
            .omit_l3_route_from_next_census(L3_TABLE_ID, l3_prefix());
        let mut next = l3_intent(g, l3_ip_vrfs(), RemoteIpPrefixTable::new());
        let intent = Arc::get_mut(&mut next).unwrap();
        intent.instances = Arc::new(one_instance_table(instance(100, Some("br100"), "10.0.0.1")));
        if g == 2 {
            let mut macs = RemoteMacTable::builder();
            macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
                .unwrap();
            intent.remote_macs = Arc::new(macs.build());
        }
        h.intent_tx.send(next).unwrap();
        wait_for_generation(&mut h, g).await;
        assert_eq!(h.handle.kernel_has_fdb(vni(100), mac(1)), g == 2);
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    }
    assert_eq!(h.handle.l3_adoption_dump_calls() - before, 6);
    assert_eq!(h.handle.l3_row_lookups(), vec![row; 6]);
    h.handle.set_l3_row_lookup_answer(None);
    h.handle
        .omit_l3_route_from_next_census(L3_TABLE_ID, l3_prefix());
    send(&mut h, 8, RemoteIpPrefixTable::new()).await;
    assert!(empty(&h.handle));
    assert_eq!(h.handle.l3_row_lookups(), vec![row; 7]);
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
    h.handle
        .inject_lost_reply(adds(HOP, l3_router_mac())[1].clone(), false);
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
    assert!(h.handle.l3_op_log().is_empty(), "wrote from stale intent");
    assert_eq!(
        h.handle.l3_row_lookups(),
        [L3RowKey::Neighbor((L3_IFINDEX, HOP))]
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn same_prefix_table_move_settles_old_table_before_new_install() {
    for applied in [false, true] {
        let (mut h, _) = spawn_l3_ready(prefixes(HOP, l3_router_mac())).await;
        let mut v = l3_ip_vrfs().get("vrf101").unwrap().clone();
        v.table_id = 301;
        let mut vrfs = IpVrfTable::new();
        vrfs.insert(v).unwrap();
        let mut status = l3_ready_status();
        if let IpVrfStatus::Ready { table_id, .. } = &mut status {
            *table_id = 301;
        }
        h.handle.set_ip_vrf_status(l3_vrf_id(), status);
        h.handle.inject_lost_reply(removes()[0].clone(), applied);
        publish_l3(&mut h, 2, &vrfs, prefixes(HOP, l3_router_mac())).await;
        assert!(!h.handle.kernel_has_l3_route(301, l3_prefix()));
        assert_eq!(l3_kernel_rows(&h.handle).0, !applied);
        publish_l3(&mut h, 3, &vrfs, prefixes(HOP, l3_router_mac())).await;
        assert!(h.handle.kernel_has_l3_route(301, l3_prefix()) && !l3_kernel_rows(&h.handle).0);
        h.shutdown().await;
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
async fn unknown_group_write_pins_group_and_members_through_read_failure() {
    for install in [true, false] {
        for landed in [true, false] {
            let mut h = spawn_l3_harness();
            let ecmp = || l3_all_active_prefixes(vec![HOP, OTHER]);
            if !install {
                send(&mut h, 1, ecmp()).await;
            }
            h.handle.inject_lost_reply(group_op(install), landed);
            send(
                &mut h,
                2,
                if install {
                    ecmp()
                } else {
                    RemoteIpPrefixTable::new()
                },
            )
            .await;
            let pinned = h.handle.nexthop_ops();
            assert_eq!(pinned.len(), 3);
            assert_eq!(l3_kernel_rows(&h.handle), (false, true, landed == install));
            h.handle.inject_l3_adoption_dump_failure();
            send(&mut h, 3, RemoteIpPrefixTable::new()).await;
            assert_eq!(h.handle.nexthop_ops(), pinned);
            if install {
                send(&mut h, 4, ecmp()).await;
                assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
                assert_eq!(
                    h.handle.install_l3_fdb_nhg_row_calls(),
                    if landed { 1 } else { 2 }
                );
            }
            send(&mut h, 5, RemoteIpPrefixTable::new()).await;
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
