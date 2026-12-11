//! Withdrawing an all-active route must preserve a replacement FDB row
//! and any group still needed by a retained route in another table.

use super::*;

fn other_router_mac() -> MacAddress {
    MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02])
}

/// Desired projection with the one all-active test prefix under VRF
/// 101 and the given remote router MAC / member set.
fn all_active_prefixes(router_mac: MacAddress, next_hops: &[&str]) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    let entry = RemoteIpPrefixEntry::all_active(
        l3_prefix(),
        next_hops.iter().map(|hop| ipa(hop)).collect::<Vec<_>>(),
        101,
        router_mac,
    )
    .unwrap();
    table.insert_resolved(l3_vrf_id(), entry);
    table
}

fn members_of(h: &InMemoryHandle, group: u32) -> Vec<u32> {
    match &h.nexthop_ops()[&group].kind {
        rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Group { member_ids } => {
            member_ids.clone()
        }
        other => panic!("expected an L3 group NH, got {other:?}"),
    }
}

/// Install the all-active prefix and return `(group_id, member_ids)`.
async fn install_all_active(
    h: &mut Harness,
    router_mac: MacAddress,
    next_hops: &[&str],
) -> (u32, Vec<u32>) {
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            all_active_prefixes(router_mac, next_hops),
        ))
        .unwrap();
    let _ = wait_for_generation(h, 1).await;
    let group = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, router_mac)
        .expect("all-active install programs an L3VXLAN FDB-NHG row");
    let members = members_of(&h.handle, group);
    (group, members)
}

fn assert_group_present(h: &InMemoryHandle, group: u32, members: &[u32], what: &str) {
    let nhs = h.nexthop_ops();
    assert!(
        nhs.contains_key(&group),
        "{what}: group {group:#x} must stay while a retained route depends on it: {nhs:?}"
    );
    for member in members {
        assert!(
            nhs.contains_key(member),
            "{what}: group member {member:#x} must stay with the group: {nhs:?}"
        );
    }
}

/// An unverified original device withholds the route delete; the FDB
/// row and group must be withheld for the same reason instead of being
/// deleted underneath the retained route.
#[tokio::test(start_paused = true)]
async fn unverified_scope_spares_the_nhg_row_and_group() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (group, members) =
        install_all_active(&mut h, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;

    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    assert!(
        h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the unverified withdrawal must retain the kernel route"
    );
    assert!(
        h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
        "the retained route's L3VXLAN FDB-NHG row must not be deleted"
    );
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(group)
    );
    assert_group_present(&h.handle, group, &members, "unverified scope");
    h.shutdown().await;
}

/// A replacement row at the same `(ifindex, router_mac)` key that
/// names a different NHG is not ours: the router-mac key alone must
/// not authorize a delete.
#[tokio::test(start_paused = true)]
async fn replacement_nhg_row_with_a_different_id_is_not_deleted() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (_group, _members) =
        install_all_active(&mut h, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;

    // Another generation replaced the row under the same key with a
    // marked row that points at a different group.
    let replacement = 0x5000_00ff;
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, l3_router_mac(), replacement, true);
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the exact owned route row is still withdrawable"
    );
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(replacement),
        "the row naming a different NHG must survive the withdrawal"
    );
    h.shutdown().await;
}

/// Table migration with a new remote router MAC: the old-table route
/// receipt is unverifiable, so the old group must keep its route ref
/// when the new-table group installs. Once the old table is admitted,
/// the retained row and group must still be cleaned up exactly rather
/// than leaked.
#[tokio::test(start_paused = true)]
async fn table_migration_keeps_the_retained_group_ref_until_cleanup() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (old_group, old_members) =
        install_all_active(&mut h, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;

    // An unconfigured kernel VRF device still binds the old table, so
    // the census cannot admit the prior table and the old route
    // receipt stays unverifiable.
    h.handle.set_ip_vrf_status(
        IpVrfId::new(999).unwrap(),
        IpVrfStatus::Ready {
            vrf_ifindex: 77,
            l3vxlan_ifindex: 78,
            table_id: L3_TABLE_ID,
            local_vtep_ip: ipa("10.0.0.1"),
            router_mac: l3_local_mac(),
        },
    );
    let mut migrated = l3_ip_vrfs().get("vrf101").unwrap().clone();
    migrated.table_id = 301;
    let mut migrated_vrfs = IpVrfTable::new();
    migrated_vrfs.insert(migrated).unwrap();
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::Ready {
            vrf_ifindex: 41,
            l3vxlan_ifindex: L3_IFINDEX,
            table_id: 301,
            local_vtep_ip: ipa("10.0.0.1"),
            router_mac: l3_local_mac(),
        },
    );
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(
            2,
            migrated_vrfs.clone(),
            all_active_prefixes(other_router_mac(), &["10.0.0.4", "10.0.0.5"]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    let new_group = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, other_router_mac())
        .expect("the new-table group installs on its own receipt");
    assert_ne!(new_group, old_group);
    let new_members = members_of(&h.handle, new_group);
    assert!(
        new_members
            .iter()
            .all(|member| !old_members.contains(member)),
        "the new group must use its own member set: {new_members:?}"
    );
    assert!(
        h.handle.kernel_has_l3_route(301, l3_prefix()),
        "the new-table route must not be blocked by the retained old group"
    );
    assert!(
        h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the unverifiable old-table route stays"
    );
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(old_group),
        "the retained old route's resolution row must survive the replacement install"
    );
    assert_group_present(
        &h.handle,
        old_group,
        &old_members,
        "retained old group after replacement install",
    );

    // Clear the binding: the prior table is admitted and the retained
    // row must now be withdrawn exactly, group and members included.
    h.handle.set_ip_vrf_status(
        IpVrfId::new(999).unwrap(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(30)).await;
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        let _ = h.next_report().await;
    }
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the admitted old-table route must be withdrawn"
    );
    assert!(
        !h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
        "the old group's FDB row must be cleaned up, not leaked"
    );
    let nhs = h.handle.nexthop_ops();
    assert!(
        !nhs.contains_key(&old_group),
        "the old group must be reaped once its retained route is gone: {nhs:?}"
    );
    for member in &old_members {
        assert!(
            !nhs.contains_key(member),
            "the old group's member {member:#x} must be reaped: {nhs:?}"
        );
    }
    for member in &new_members {
        assert!(
            nhs.contains_key(member),
            "the new group's member {member:#x} must survive: {nhs:?}"
        );
    }
    assert!(
        h.handle.kernel_has_l3_route(301, l3_prefix()),
        "the new-table route must survive the old cleanup"
    );
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, other_router_mac()),
        Some(new_group),
        "the new-table group row must survive the old cleanup"
    );
    h.shutdown().await;
}

/// A graceful drain runs the L3 FDB-NHG coordinator, not the plain
/// `Dataplane::apply` path that rejects NHG ops: the row, group and
/// members must be gone after shutdown.
#[tokio::test(start_paused = true)]
async fn graceful_shutdown_cleans_up_all_active_nhg_and_group() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (group, members) =
        install_all_active(&mut h, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;
    let handle = h.handle.clone();

    h.shutdown().await;

    assert!(
        !handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the drain must withdraw the ECMP route"
    );
    assert!(
        !handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
        "the drain must remove the L3VXLAN FDB-NHG row"
    );
    let nhs = handle.nexthop_ops();
    assert!(
        !nhs.contains_key(&group),
        "the drain must reap the group: {nhs:?}"
    );
    for member in &members {
        assert!(
            !nhs.contains_key(member),
            "the drain must reap member {member:#x}: {nhs:?}"
        );
    }
}

/// Shutdown with an unverified scope must spare every row: a withheld
/// group may not be scheduled for pending-delete retries either.
#[tokio::test(start_paused = true)]
async fn shutdown_with_unverified_scope_spares_the_nhg_state() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (group, members) =
        install_all_active(&mut h, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    let handle = h.handle.clone();

    h.shutdown().await;

    assert!(
        handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "an unverified drain must not delete the route"
    );
    assert!(
        handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
        "an unverified drain must not delete the FDB-NHG row"
    );
    assert_group_present(&handle, group, &members, "unverified shutdown");
}

/// A transient group-delete failure is retried under the same
/// receipt; the row is released first and the group plus members are
/// reaped once the failure clears.
#[tokio::test(start_paused = true)]
async fn transient_group_delete_failure_retries_then_cleans_up() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (group, members) =
        install_all_active(&mut h, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;
    h.handle.inject_del_nexthop_failure_io(group);

    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert!(
        !h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
        "the row delete settles before the group GC retry"
    );
    let nhs = h.handle.nexthop_ops();
    assert!(
        nhs.contains_key(&group),
        "the failed group delete must leave the group for the retry: {nhs:?}"
    );

    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(30)).await;
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        let _ = h.next_report().await;
        if !h.handle.nexthop_ops().contains_key(&group) {
            break;
        }
    }
    let nhs = h.handle.nexthop_ops();
    assert!(!nhs.contains_key(&group), "group must be reaped: {nhs:?}");
    for member in &members {
        assert!(
            !nhs.contains_key(member),
            "member {member:#x} must be reaped: {nhs:?}"
        );
    }
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn removed_vrf_failed_nhg_row_delete_eventually_settles() {
    for keep_other_vrf in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        let mac = l3_router_mac();
        let (group, members) = install_all_active(&mut h, mac, &["10.0.0.2", "10.0.0.3"]).await;
        let mut remaining = IpVrfTable::new();
        if keep_other_vrf {
            let second = IpVrfId::new(202).unwrap();
            let mut vrf = l3_ip_vrfs().get_by_id(l3_vrf_id()).unwrap().clone();
            vrf.id = second;
            vrf.name = "vrf202".into();
            vrf.table_id = 202;
            vrf.vrf_device = "vrf202".into();
            vrf.l3vxlan_device = "l3vxlan202".into();
            remaining.insert(vrf).unwrap();
        }
        // The foreign replacement spares the route. The next write is the
        // NHG row delete, which fails once; its scope must survive pruning.
        h.handle
            .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.0.1.9"), false);
        h.handle.inject_failure_io(None);
        h.intent_tx
            .send(l3_intent(2, remaining, RemoteIpPrefixTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert_eq!(
            h.handle.kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, mac),
            Some(group)
        );

        for _ in 0..8 {
            tokio::time::advance(Duration::from_secs(30)).await;
            h.handle.push_event(KernelEvent::KernelStateChanged).await;
            h.next_report().await;
            if !h.handle.nexthop_ops().contains_key(&group) {
                break;
            }
        }
        assert!(
            !h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac),
            "row stranded after VRF removal (other VRF configured: {keep_other_vrf})"
        );
        let nhs = h.handle.nexthop_ops();
        assert!(!nhs.contains_key(&group));
        assert!(members.iter().all(|id| !nhs.contains_key(id)));
        assert!(h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));
        h.shutdown().await;
    }
}

async fn begin_router_mac_move_after_failed_delete() -> (Harness, u32) {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let hops = ["10.0.0.2", "10.0.0.3"];
    let (old, _) = install_all_active(&mut h, l3_router_mac(), &hops).await;
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveRemoteIpRouteEcmp {
            vrf_id: l3_vrf_id(),
            prefix: l3_prefix(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hops: hops.map(ipa).to_vec(),
        }));
    let vrfs = l3_ip_vrfs();
    publish_l3(
        &mut h,
        2,
        &vrfs,
        all_active_prefixes(other_router_mac(), &hops),
    )
    .await;
    (h, old)
}

#[tokio::test(start_paused = true)]
async fn displaced_fdb_row_survives_while_installed_route_uses_it() {
    let (mut h, old) = begin_router_mac_move_after_failed_delete().await;
    let moved = |h: &Harness| {
        h.handle.l3_op_log().iter().any(|op| match op {
            DataplaneOp::AddRemoteIpRouteEcmp { router_mac, .. } => {
                *router_mac == other_router_mac()
            }
            DataplaneOp::RemoveRemoteIpRouteEcmp { .. } => true,
            _ => false,
        })
    };
    assert!(!moved(&h), "the original route must still be installed");
    for _ in 0..40 {
        tokio::time::advance(Duration::from_millis(5)).await;
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        tokio::task::yield_now().await;
        let _ = h.try_drain_reports().await;
        if moved(&h) {
            break;
        }
        assert_eq!(
            h.handle
                .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
            Some(old),
            "deleting the displaced FDB row would strand the installed route"
        );
    }
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn router_mac_move_retires_old_fdb_group_after_route_delete_retry() {
    let (mut h, old) = begin_router_mac_move_after_failed_delete().await;
    let hops = ["10.0.0.2", "10.0.0.3"];
    let vrfs = l3_ip_vrfs();
    for generation in 3..=5 {
        publish_l3(
            &mut h,
            generation,
            &vrfs,
            all_active_prefixes(other_router_mac(), &hops),
        )
        .await;
        tokio::time::advance(Duration::from_secs(30)).await;
    }
    let new = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, other_router_mac())
        .unwrap();
    assert_ne!(old, new);
    assert!(h.handle.nexthop_ops().contains_key(&new));
    assert!(
        !h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac())
    );
    assert!(!h.handle.nexthop_ops().contains_key(&old));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn adopted_group_replaced_during_grace_retires_only_the_old_nexthops() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};

    let mut first = Harness::spawn(ReconcileActorConfig::for_tests());
    let (old, members) =
        install_all_active(&mut first, l3_router_mac(), &["10.0.0.2", "10.0.0.3"]).await;
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    copy_l3_kernel_state(&first.handle, &h.handle);
    first.shutdown().await;
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, RemoteIpPrefixTable::new()).await;
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(old)
    );

    let replacement = 300;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: 299,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.9"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: replacement,
        kind: KernelNexthopKind::Group {
            member_ids: vec![299],
        },
    });
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, l3_router_mac(), replacement, true);
    tokio::time::advance(Duration::from_secs(61)).await;
    for generation in 2..=3 {
        publish_l3(&mut h, generation, &vrfs, RemoteIpPrefixTable::new()).await;
    }
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(replacement)
    );
    let nhs = h.handle.nexthop_ops();
    assert!(nhs.contains_key(&replacement) && nhs.contains_key(&299));
    assert!(!nhs.contains_key(&old) && members.iter().all(|id| !nhs.contains_key(id)));
    h.shutdown().await;
}
