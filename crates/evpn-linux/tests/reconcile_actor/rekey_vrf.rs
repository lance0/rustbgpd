//! Independent red controls for #4233 finding 2: a VNI rekey that keeps
//! the VRF name and route table leaves the original-VNI install record
//! unverifiable, so it never retires and keeps blocking the clean-pass
//! adoption reap / shutdown drain.
//!
//! A rekey to VNI 202 with the same name and table makes the retained
//! 101 definition unrepresentable in the census scope (the table rejects
//! a duplicate name/table), while the 202 record claims the same kernel
//! row. Withdrawing every prefix deletes the kernel row through the 202
//! identity, but the 101 install stays `route_installed` forever.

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
