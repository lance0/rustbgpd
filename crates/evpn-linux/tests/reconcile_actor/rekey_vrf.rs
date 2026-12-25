//! Independent controls for #4233 finding 2: a VNI rekey that keeps
//! the VRF name and route table leaves the original-VNI install record
//! unverifiable, so it never retires and keeps blocking the clean-pass
//! adoption reap / shutdown drain.
//!
//! A rekey to VNI 202 with the same name and table makes the retained
//! 101 definition unrepresentable in the census scope (the table rejects
//! a duplicate name/table), while the 202 record claims the same kernel
//! row. A withdrawal without a successor install must delete the exact
//! old rows and retire the receipt; a replacement at the same physical
//! slot must be preserved.

use super::*;

/// One IP-VRF carrying `vni` under the operator name `name` and the
/// same L3VXLAN device the baseline used.
fn l3_vrf_with_vni(vni: u32, name: &str, table_id: u32, l3vxlan_device: &str) -> IpVrfTable {
    let mut table = IpVrfTable::new();
    table
        .insert(
            IpVrf::new(
                name.to_string(),
                IpVrfId::new(vni).unwrap(),
                format!("65000:{vni}").parse().unwrap(),
                vec![format!("65000:{vni}").parse().unwrap()],
                ipa("10.0.0.1"),
                l3_local_mac(),
                name.to_string(),
                l3vxlan_device.to_string(),
                table_id,
            )
            .unwrap(),
        )
        .unwrap();
    table
}

fn l3_ready_on(table_id: u32) -> IpVrfStatus {
    IpVrfStatus::Ready {
        vrf_ifindex: 41,
        l3vxlan_ifindex: L3_IFINDEX,
        table_id,
        local_vtep_ip: ipa("10.0.0.1"),
        router_mac: l3_local_mac(),
    }
}

/// Desired prefix projection owned by `vrf_id` (single next hop).
fn l3_prefixes_for(vrf_id: IpVrfId) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    let entry = RemoteIpPrefixEntry::single(
        l3_prefix(),
        ipa("10.0.0.2"),
        vrf_id.as_u32(),
        l3_router_mac(),
    );
    table.insert_resolved(vrf_id, entry);
    table
}

fn stale_install(report: &rustbgpd_evpn::DataplaneReport, vrf: IpVrfId) -> u32 {
    report
        .ip_vrf_installed_routes
        .get(&vrf)
        .copied()
        .unwrap_or(0)
}

#[tokio::test(start_paused = true)]
async fn rekeyed_vni_with_same_name_and_table_retires_the_original_install() {
    let vrf101 = l3_vrf_id();
    let vrf202 = IpVrfId::new(202).unwrap();

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(vrf101, l3_ready_status());
    h.handle.set_l3vxlan_ifindex(vrf101, L3_IFINDEX);

    // Baseline: install P under VNI 101.
    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_desired_prefixes(&l3_ip_vrfs()),
        ))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.ip_vrf_installed_routes.get(&vrf101), Some(&1));
    assert!(h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));

    // Rekey: same name and table, VNI 101 -> 202. The same kernel
    // L3VXLAN device stays Ready, and P re-lands under the new VNI.
    let rekeyed = l3_vrf_with_vni(202, "vrf101", L3_TABLE_ID, "l3vxlan101");
    h.handle.set_ip_vrf_status(vrf202, l3_ready_on(L3_TABLE_ID));
    h.handle.set_l3vxlan_ifindex(vrf202, L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(2, rekeyed.clone(), l3_prefixes_for(vrf202)))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        report.ip_vrf_installed_routes.get(&vrf202),
        Some(&1),
        "P must be confirmed installed under VNI 202: {:?}",
        report.ip_vrf_installed_routes
    );
    assert!(
        h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the rekey re-install must keep the kernel row"
    );

    // Withdraw every prefix while the VNI-202 VRF stays configured.
    h.intent_tx
        .send(l3_intent(3, rekeyed.clone(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "the 202 withdrawal must delete the kernel route"
    );
    assert_eq!(
        stale_install(&report, vrf101),
        0,
        "the original-VNI install record never retired after the kernel row was withdrawn: {:?}",
        report.ip_vrf_installed_routes
    );

    // The stale record must not linger across later passes either.
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let report = wait_for_generation(&mut h, 3).await;
    assert_eq!(
        stale_install(&report, vrf101),
        0,
        "a later clean pass still reports the retired VNI's install: {:?}",
        report.ip_vrf_installed_routes
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rekey_without_replacement_withdraws_old_rows() {
    let vrf101 = l3_vrf_id();
    let vrf202 = IpVrfId::new(202).unwrap();
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(vrf101, l3_ready_status());
    h.handle.set_l3vxlan_ifindex(vrf101, L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_desired_prefixes(&l3_ip_vrfs()),
        ))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    let rekeyed = l3_vrf_with_vni(202, "vrf101", L3_TABLE_ID, "l3vxlan101");
    h.handle.set_ip_vrf_status(vrf202, l3_ready_on(L3_TABLE_ID));
    h.handle.set_l3vxlan_ifindex(vrf202, L3_IFINDEX);
    // Rekey; VNI 202 imports nothing (P withdrawn at the same time).
    h.intent_tx
        .send(l3_intent(2, rekeyed.clone(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (false, false, false),
        "rekey without a successor install must withdraw the old route, neighbor and FDB rows"
    );
    assert_eq!(
        stale_install(&report, vrf101),
        0,
        "the rekeyed receipt must retire once its exact rows are gone: {:?}",
        report.ip_vrf_installed_routes
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rekey_with_replacement_keeps_the_successor_rows() {
    let vrf101 = l3_vrf_id();
    let vrf202 = IpVrfId::new(202).unwrap();
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(vrf101, l3_ready_status());
    h.handle.set_l3vxlan_ifindex(vrf101, L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_desired_prefixes(&l3_ip_vrfs()),
        ))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    // Rekey while the successor still wants the same prefix: its add
    // replaces the physical slot, so the old receipt must not delete it.
    let rekeyed = l3_vrf_with_vni(202, "vrf101", L3_TABLE_ID, "l3vxlan101");
    h.handle.set_ip_vrf_status(vrf202, l3_ready_on(L3_TABLE_ID));
    h.handle.set_l3vxlan_ifindex(vrf202, L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(2, rekeyed.clone(), l3_prefixes_for(vrf202)))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        report.ip_vrf_installed_routes.get(&vrf202),
        Some(&1),
        "the successor must own the re-installed prefix: {:?}",
        report.ip_vrf_installed_routes
    );
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (true, true, true),
        "a successor install must keep the route, neighbor and FDB rows"
    );

    // Withdrawing under the successor still cleans the rows up.
    h.intent_tx
        .send(l3_intent(3, rekeyed.clone(), RemoteIpPrefixTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rekey_with_a_changed_route_value_preserves_the_replacement() {
    let vrf101 = l3_vrf_id();
    let vrf202 = IpVrfId::new(202).unwrap();
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(vrf101, l3_ready_status());
    h.handle.set_l3vxlan_ifindex(vrf101, L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_desired_prefixes(&l3_ip_vrfs()),
        ))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    // The same physical route slot now carries a different gateway.
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.0.0.9"), true);
    let rekeyed = l3_vrf_with_vni(202, "vrf101", L3_TABLE_ID, "l3vxlan101");
    h.handle.set_ip_vrf_status(vrf202, l3_ready_on(L3_TABLE_ID));
    h.handle.set_l3vxlan_ifindex(vrf202, L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(2, rekeyed.clone(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    let (route, neighbor, fdb) = l3_kernel_rows(&h.handle);
    assert!(
        route,
        "a changed route value must be preserved, not deleted"
    );
    assert!(
        !neighbor && !fdb,
        "the exact resolution rows are still ours"
    );
    assert_eq!(
        stale_install(&report, vrf101),
        0,
        "the receipt retires even when the replacement is preserved: {:?}",
        report.ip_vrf_installed_routes
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn migration_then_rekey_withdraws_resolution_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let base = l3_ip_vrfs();
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    publish_l3(&mut h, 1, &base, l3_desired_prefixes(&base)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    let migrated = l3_vrf_with_vni(101, "vrf101", 301, "l3vxlan101");
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_on(301));
    publish_l3(&mut h, 2, &migrated, l3_desired_prefixes(&migrated)).await;
    assert!(h.handle.kernel_has_l3_route(301, l3_prefix()));
    assert_eq!(l3_kernel_rows(&h.handle), (false, true, true));

    let successor = IpVrfId::new(202).unwrap();
    h.handle.set_ip_vrf_status(successor, l3_ready_on(301));
    h.handle.set_l3vxlan_ifindex(successor, L3_IFINDEX);
    let rekeyed = l3_vrf_with_vni(202, "vrf101", 301, "l3vxlan101");
    publish_l3(&mut h, 3, &rekeyed, RemoteIpPrefixTable::new()).await;
    assert!(!h.handle.kernel_has_l3_route(301, l3_prefix()));
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

async fn adopt_rows(vrfs: &IpVrfTable) -> Harness {
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);
    publish_l3(&mut h, 1, vrfs, RemoteIpPrefixTable::new()).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h
}

#[tokio::test(start_paused = true)]
async fn removed_vrf_adoption_reaps_once_and_stops_redumping() {
    let remaining = l3_vrf_with_vni(102, "vrf102", 202, "l3vxlan102");
    let mut both = l3_ip_vrfs();
    both.insert(remaining.iter().next().unwrap().clone())
        .unwrap();
    let mut h = adopt_rows(&both).await;
    publish_l3(&mut h, 2, &remaining, RemoteIpPrefixTable::new()).await;
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveRemoteIpRoute {
            vrf_id: l3_vrf_id(),
            prefix: l3_prefix(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: ipa("10.0.0.2"),
        }));
    let before_reap = h.handle.apply_count();
    tokio::time::advance(Duration::from_secs(61)).await;
    h.next_report().await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    assert_eq!(h.handle.apply_count(), before_reap + 1);
    publish_l3(&mut h, 3, &remaining, RemoteIpPrefixTable::new()).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    let before = h.handle.l3_adoption_dump_calls();
    for generation in 4..14 {
        publish_l3(&mut h, generation, &remaining, RemoteIpPrefixTable::new()).await;
    }
    assert!(
        h.handle.l3_adoption_dump_calls() - before <= 10,
        "settled receipts must not force a second census per generation"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn adopted_route_replaced_before_reap_is_spared() {
    let vrfs = l3_ip_vrfs();
    let mut h = adopt_rows(&vrfs).await;
    let replacement = ipa("10.0.0.9");
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, replacement, true);
    tokio::time::advance(Duration::from_secs(61)).await;
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (true, false, false),
        "the reap ran"
    );
    assert_eq!(
        h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())].next_hop,
        replacement
    );
    h.shutdown().await;
}

/// The VNI changes, and the prefix goes to the VTEP that got the Router MAC.
/// Another program has the neighbor of the old VTEP. The successor replaces the
/// old route, so that route must not hold back the MAC for ever.
#[tokio::test(start_paused = true)]
async fn rekey_with_a_foreign_neighbor_does_not_hold_back_a_moved_router_mac() {
    let vrf101 = l3_vrf_id();
    let vrf202 = IpVrfId::new(202).unwrap();
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(150),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(vrf101, l3_ready_status());
    h.handle.set_l3vxlan_ifindex(vrf101, L3_IFINDEX);
    let prefixes = l3_desired_prefixes(&l3_ip_vrfs());
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), prefixes))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    let old_hop = ipa("10.0.0.2");
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, old_hop, l3_router_mac(), false);
    next_periodic_report(&mut h).await;

    let new_hop = ipa("10.0.0.3");
    let mut moved = RemoteIpPrefixTable::new();
    moved.insert_resolved(
        vrf202,
        RemoteIpPrefixEntry::single(l3_prefix(), new_hop, 202, l3_router_mac()),
    );
    h.handle.set_ip_vrf_status(vrf202, l3_ready_on(L3_TABLE_ID));
    h.handle.set_l3vxlan_ifindex(vrf202, L3_IFINDEX);
    let vrfs = l3_vrf_with_vni(202, "vrf101", L3_TABLE_ID, "l3vxlan101");
    h.intent_tx.send(l3_intent(2, vrfs, moved)).unwrap();
    wait_for_generation(&mut h, 2).await;
    for _ in 0..4 {
        next_periodic_report(&mut h).await;
    }
    let route = h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())].clone();
    assert_eq!(route.next_hop, new_hop);
    h.shutdown().await;
}
