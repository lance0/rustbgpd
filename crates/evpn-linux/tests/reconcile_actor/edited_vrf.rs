//! Same-ID IP-VRF edits while an L3 route is owned: withdraw the exact
//! row when its scope is still verified, otherwise leave it alone.

use super::*;

const TABLE_201: u32 = 201;
const TABLE_301: u32 = 301;
const IFINDEX_A: u32 = L3_IFINDEX;
const IFINDEX_B: u32 = 43;

fn hop() -> IpAddr {
    ipa("10.0.0.2")
}
fn edited_mac() -> MacAddress {
    MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02])
}
fn edited_vtep() -> IpAddr {
    ipa("10.0.0.99")
}
fn prefix_q() -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new(
        std::net::Ipv4Addr::new(198, 51, 102, 0),
        24,
    ))
}

/// Clone the shared VRF 101 fixture with one definition field edited.
fn edited_vrfs(edit: impl FnOnce(&mut IpVrf)) -> IpVrfTable {
    let mut vrf = l3_ip_vrfs().get("vrf101").unwrap().clone();
    edit(&mut vrf);
    let mut table = IpVrfTable::new();
    table.insert(vrf).unwrap();
    table
}

/// Stage the verdict that makes the census verify `(table, ifindex)`.
fn stage_ready(h: &Harness, ifindex: u32, table_id: u32) {
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::Ready {
            vrf_ifindex: 41,
            l3vxlan_ifindex: ifindex,
            table_id,
            local_vtep_ip: ipa("10.0.0.1"),
            router_mac: l3_local_mac(),
        },
    );
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), ifindex);
}

fn desired_one(
    vrfs: &IpVrfTable,
    prefix: EvpnIpPrefixValue,
    next_hop: IpAddr,
) -> RemoteIpPrefixTable {
    project_ip_prefix_routes(
        vrfs,
        vec![ProjectedIpPrefixRoute {
            rd: "65000:101".parse().unwrap(),
            prefix,
            next_hop,
            gateway: ipa("0.0.0.0"),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            l3vni: 101,
            route_targets: vec!["65000:101".parse().unwrap()],
            router_mac: Some(l3_router_mac()),
        }],
    )
}

async fn send_intent(
    h: &mut Harness,
    generation: u64,
    vrfs: IpVrfTable,
    desired: RemoteIpPrefixTable,
) {
    h.intent_tx
        .send(l3_intent(generation, vrfs, desired))
        .unwrap();
    wait_for_generation(h, generation).await;
}
async fn withdraw(h: &mut Harness, generation: u64, vrfs: IpVrfTable) {
    send_intent(h, generation, vrfs, RemoteIpPrefixTable::new()).await;
}

#[tokio::test(start_paused = true)]
async fn adopted_route_on_migrated_table_is_reaped() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    stage_ready(&h, IFINDEX_A, TABLE_201);
    pre_load_l3_marker_rows(&h.handle);
    withdraw(&mut h, 1, l3_ip_vrfs()).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    let migrated = edited_vrfs(|vrf| vrf.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_A, TABLE_301);
    withdraw(&mut h, 2, migrated.clone()).await;
    assert!(h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    tokio::time::advance(Duration::from_secs(61)).await;
    withdraw(&mut h, 3, migrated.clone()).await;
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "the adopted route must be reaped from the former table"
    );
    let settled = h.handle.l3_adoption_dump_calls();
    for generation in 4..9 {
        withdraw(&mut h, generation, migrated.clone()).await;
    }
    assert_eq!(h.handle.l3_adoption_dump_calls(), settled);
    h.shutdown().await;
}

/// Fresh actor with `P` installed at table 201 / ifindex 42.
async fn install_p() -> Harness {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    stage_ready(&h, IFINDEX_A, TABLE_201);
    let vrfs = l3_ip_vrfs();
    send_intent(&mut h, 1, vrfs.clone(), l3_desired_prefixes(&vrfs)).await;
    let _ = h.try_drain_reports().await;
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (true, true, true),
        "baseline install"
    );
    h
}

/// The read leaves out the route in the former table, which no lookup reaches.
/// The next reads show it.
#[tokio::test(start_paused = true)]
async fn skipped_route_of_the_former_table_is_removed_later() {
    let mut h = install_p().await;
    stage_ready(&h, IFINDEX_A, TABLE_301);
    h.handle
        .edit_next_l3_dump(|dump| dump.prior_table_routes.clear());
    let migrated = edited_vrfs(|vrf| vrf.table_id = TABLE_301);
    withdraw(&mut h, 2, migrated).await;
    assert!(h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    h.shutdown().await;
}

/// Applied route-delete ops for `prefix`, as `(table, ifindex)`.
fn route_removes(h: &InMemoryHandle, prefix: EvpnIpPrefixValue) -> Vec<(u32, u32)> {
    h.l3_op_log()
        .iter()
        .filter_map(|op| match op {
            DataplaneOp::RemoveRemoteIpRoute {
                prefix: p,
                table_id,
                l3vxlan_ifindex,
                ..
            }
            | DataplaneOp::RemoveRemoteIpRouteEcmp {
                prefix: p,
                table_id,
                l3vxlan_ifindex,
                ..
            } if *p == prefix => Some((*table_id, *l3vxlan_ifindex)),
            _ => None,
        })
        .collect()
}

fn assert_original_gone(h: &InMemoryHandle, what: &str) {
    assert!(
        !h.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "{what} edit must not block withdrawing the original table-201 row; \
         applied removes: {:?}",
        route_removes(h, l3_prefix())
    );
    assert_eq!(
        l3_kernel_rows(h),
        (false, false, false),
        "{what}: a definition edit changes nothing a delete uses"
    );
}

/// `(route, neighbor, FDB)` presence triple for Q on the new device.
fn q_state(h: &InMemoryHandle) -> (bool, bool, bool) {
    (
        h.kernel_has_l3_route(TABLE_201, prefix_q()),
        h.kernel_has_l3_neighbor(IFINDEX_B, hop()),
        h.kernel_has_l3_vxlan_fdb(IFINDEX_B, l3_router_mac()),
    )
}

/// Recreate the device at ifindex 43 and install `Q` with its
/// resolution rows there. The original netdev is destroyed first: the
/// kernel flushes every route, neighbor and FDB row attached to it.
async fn install_q_on_recreated_device(
    h: &mut Harness,
    generation: u64,
    vrfs: &IpVrfTable,
    what: &str,
) {
    h.handle.destroy_l3vxlan_link(IFINDEX_A);
    stage_ready(h, IFINDEX_B, TABLE_201);
    let q = desired_one(vrfs, prefix_q(), hop());
    assert_eq!(q.len(), 1, "{what}: Q must project into VRF 101");
    send_intent(h, generation, vrfs.clone(), q).await;
    assert_eq!(
        q_state(&h.handle),
        (true, true, true),
        "{what}: Q route/neighbor/FDB must install on the recreated device"
    );
}

#[tokio::test]
async fn router_mac_edit_still_withdraws_the_installed_route() {
    let mut h = install_p().await;
    withdraw(&mut h, 2, edited_vrfs(|v| v.router_mac = edited_mac())).await;
    assert_original_gone(&h.handle, "router_mac");
    h.shutdown().await;
}

#[tokio::test]
async fn local_vtep_ip_edit_still_withdraws_the_installed_route() {
    let mut h = install_p().await;
    withdraw(&mut h, 2, edited_vrfs(|v| v.local_vtep_ip = edited_vtep())).await;
    assert_original_gone(&h.handle, "local_vtep_ip");
    h.shutdown().await;
}

/// RD-only edit then recreated device: Q's verified receipt must be
/// withdrawable; the destroyed device's row is flushed by the kernel,
/// and P's vanished-ifindex receipt must retire without a delete.
#[tokio::test]
async fn rd_only_edit_then_recreated_device_withdraws_the_new_route() {
    let mut h = install_p().await;

    let edited = edited_vrfs(|v| v.rd = "65000:999".parse().unwrap());
    let still_p = l3_desired_prefixes(&edited);
    assert_eq!(still_p.len(), 1, "RD-only edit keeps P imported");
    send_intent(&mut h, 2, edited.clone(), still_p).await;
    assert!(
        h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "an RD-only edit must not spuriously remove the installed row"
    );

    install_q_on_recreated_device(&mut h, 3, &edited, "RD-only edit").await;
    withdraw(&mut h, 4, edited).await;
    assert_eq!(
        q_state(&h.handle),
        (false, false, false),
        "RD-only edit: Q route/neighbor/FDB must be withdrawn; applied removes: {:?}",
        route_removes(&h.handle, prefix_q())
    );
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "destroying the original device flushed P's row; re-adding or blind-deleting \
         it would both be wrong; applied removes: {:?}",
        route_removes(&h.handle, l3_prefix())
    );
    assert!(
        !route_removes(&h.handle, l3_prefix()).contains(&(TABLE_201, IFINDEX_A)),
        "the vanished original device's receipt must retire without a kernel delete"
    );
    h.shutdown().await;
}

/// Refused neighbor delete leaves an orphan on 42; recreate the
/// identical definition Ready on 43 with Q. Destroying the original
/// device flushes the orphan; its receipt must not delete blindly.
#[tokio::test]
async fn removed_vrf_readded_on_recreated_device_withdraws_new_rows() {
    let mut h = install_p().await;

    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveL3Neighbor {
            vrf_id: l3_vrf_id(),
            l3vxlan_ifindex: IFINDEX_A,
            next_hop: hop(),
        }));
    withdraw(&mut h, 2, IpVrfTable::new()).await;
    assert!(
        h.handle.kernel_has_l3_neighbor(IFINDEX_A, hop()),
        "the refused neighbor delete must leave the old row as the orphan"
    );
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "the route delete settles before the refused neighbor retry"
    );

    let readded = l3_ip_vrfs();
    install_q_on_recreated_device(&mut h, 3, &readded, "re-add").await;
    withdraw(&mut h, 4, readded).await;
    assert_eq!(
        q_state(&h.handle),
        (false, false, false),
        "re-add: Q route/neighbor/FDB must be withdrawn; applied removes: {:?}",
        route_removes(&h.handle, prefix_q())
    );
    assert!(
        !h.handle.kernel_has_l3_neighbor(IFINDEX_A, hop()),
        "destroying the original device flushed the orphaned neighbor row"
    );
    assert!(
        !h.handle.l3_op_log().iter().any(|op| matches!(
            op,
            DataplaneOp::RemoveL3Neighbor { l3vxlan_ifindex, .. }
                if *l3vxlan_ifindex == IFINDEX_A
        )),
        "the flushed orphan's receipt must retire without a kernel delete"
    );
    h.shutdown().await;
}

/// Edit while NotReady (retained ifindex None), then restore the same
/// Ready device: the exact row is verifiable again.
#[tokio::test]
async fn edit_while_not_ready_withdraws_once_readiness_returns() {
    let mut h = install_p().await;

    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let report = h.next_report().await;
    assert_eq!(report.intent_generation, 1, "NotReady pass");
    assert!(
        h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "NotReady must fail closed and keep the owned row"
    );

    withdraw(&mut h, 2, edited_vrfs(|v| v.router_mac = edited_mac())).await;
    assert!(
        h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "with no verified scope the row must survive"
    );

    stage_ready(&h, IFINDEX_A, TABLE_201);
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let report = h.next_report().await;
    assert_eq!(report.intent_generation, 2, "readiness-return pass");
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "edit while NotReady must not wedge the withdrawal after readiness \
         returns; applied removes: {:?}",
        route_removes(&h.handle, l3_prefix())
    );
    h.shutdown().await;
}

/// A migration with a verifiable old row leaves only the new table forwarding.
#[tokio::test]
async fn table_migration_does_not_forget_the_original_row() {
    let mut h = install_p().await;

    let migrated = edited_vrfs(|v| v.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_A, TABLE_301);
    let replacement = desired_one(&migrated, l3_prefix(), ipa("10.0.0.3"));
    assert_eq!(replacement.len(), 1, "P must still project after migration");
    send_intent(&mut h, 2, migrated.clone(), replacement).await;

    assert!(
        h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()),
        "the replacement must install in table 301"
    );
    assert!(!h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));

    withdraw(&mut h, 3, migrated).await;
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()),
        "the table-301 replacement must be withdrawn"
    );
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "the original table-201 row must not be forgotten when the install \
         record moved to table 301; applied removes: {:?}",
        route_removes(&h.handle, l3_prefix())
    );
    h.shutdown().await;
}

/// Migration with the old-table withdrawal refused: the new-table add
/// must not overwrite the failed receipt. Once the refusal clears, a
/// later pass retires the original 201 row; the replacement survives.
#[tokio::test(start_paused = true)]
async fn table_migration_refused_old_delete_retries_after_refusal_clears() {
    let mut h = install_p().await;

    let migrated = edited_vrfs(|v| v.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_A, TABLE_301);
    let replacement = desired_one(&migrated, l3_prefix(), hop());
    assert_eq!(replacement.len(), 1, "P must still project after migration");
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveRemoteIpRoute {
            vrf_id: l3_vrf_id(),
            prefix: l3_prefix(),
            table_id: TABLE_201,
            l3vxlan_ifindex: IFINDEX_A,
            next_hop: hop(),
        }));
    send_intent(&mut h, 2, migrated.clone(), replacement).await;

    assert!(
        h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "the refused old-table delete must leave the original row"
    );
    let routes = h.handle.l3_routes();
    let row = &routes[&(TABLE_301, l3_prefix())];
    assert_eq!((row.next_hop, row.l3vxlan_ifindex), (hop(), IFINDEX_A));
    // Advance past the failed write's backoff before expecting a retry.
    tokio::time::advance(Duration::from_secs(5)).await;
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    assert_eq!(h.next_report().await.intent_generation, 2, "retry pass");
    let replacement_row = h
        .handle
        .l3_routes()
        .get(&(TABLE_301, l3_prefix()))
        .cloned()
        .expect("the replacement must install once the refusal clears");
    assert_eq!(replacement_row.next_hop, hop());
    assert_eq!(replacement_row.l3vxlan_ifindex, IFINDEX_A);
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "after the refusal clears, the failed old-table withdrawal must be \
         retried under its original receipt, not forgotten by the new-table \
         add; applied removes: {:?}",
        route_removes(&h.handle, l3_prefix())
    );

    withdraw(&mut h, 3, migrated).await;
    assert!(!h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()));
    assert!(!h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    h.shutdown().await;
}

/// A foreign row at (table 301, P) must not suppress withdrawing our
/// owned table-201 row for the same `(vrf, prefix)`, and the foreign
/// 301 row must never be replaced.
#[tokio::test]
async fn table_migration_foreign_301_row_does_not_suppress_old_table_cleanup() {
    let mut h = install_p().await;

    let foreign_hop = ipa("10.9.9.9");
    h.handle
        .pre_load_l3_route(TABLE_301, l3_prefix(), IFINDEX_A, foreign_hop, false);
    let migrated = edited_vrfs(|v| v.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_A, TABLE_301);
    let replacement = desired_one(&migrated, l3_prefix(), hop());
    send_intent(&mut h, 2, migrated, replacement).await;

    let foreign = h
        .handle
        .l3_routes()
        .get(&(TABLE_301, l3_prefix()))
        .cloned()
        .expect("foreign 301 row untouched");
    assert_eq!(foreign.next_hop, foreign_hop);
    assert!(
        !foreign.marked,
        "the foreign 301 row must not be replaced by our add"
    );
    assert!(
        !h.handle.l3_op_log().iter().any(|op| matches!(
            op,
            DataplaneOp::AddRemoteIpRoute {
                table_id: TABLE_301,
                ..
            } | DataplaneOp::AddRemoteIpRouteEcmp {
                table_id: TABLE_301,
                ..
            }
        )),
        "no add may overwrite the foreign 301 row"
    );
    assert!(
        !h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()),
        "foreign evidence at (table 301, prefix P) must not suppress \
         cleanup of our old table-201 row; applied removes: {:?}",
        route_removes(&h.handle, l3_prefix())
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn migration_with_old_vrf_device_still_bound_installs_new_route() {
    let mut h = install_p().await;
    let migrated = edited_vrfs(|v| v.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_A, TABLE_301);
    // An unconfigured kernel VRF device still bound to the old table.
    h.handle.set_ip_vrf_status(
        IpVrfId::new(999).unwrap(),
        IpVrfStatus::Ready {
            vrf_ifindex: 77,
            l3vxlan_ifindex: 78,
            table_id: TABLE_201,
            local_vtep_ip: ipa("10.0.0.1"),
            router_mac: l3_local_mac(),
        },
    );
    let replacement = desired_one(&migrated, l3_prefix(), hop());
    send_intent(&mut h, 2, migrated.clone(), replacement).await;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(30)).await;
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        let _ = h.next_report().await;
    }
    assert!(
        h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()),
        "the old table binding must not block forwarding in the new table"
    );
    assert!(h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    h.handle.set_ip_vrf_status(
        IpVrfId::new(999).unwrap(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    h.next_report().await;
    assert!(!h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    assert!(h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn migration_with_recreated_device_installs_new_route() {
    let mut h = install_p().await;
    let migrated = edited_vrfs(|v| v.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_B, TABLE_301);
    let replacement = desired_one(&migrated, l3_prefix(), hop());
    send_intent(&mut h, 2, migrated.clone(), replacement).await;
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(30)).await;
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        let _ = h.next_report().await;
    }
    assert!(
        h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()),
        "a new device must not wait for the old route receipt"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn permanent_old_table_delete_failure_spares_new_table_forwarding() {
    let mut h = install_p().await;
    h.handle
        .inject_failure_kernel_too_old(Some(DataplaneOp::RemoveRemoteIpRoute {
            vrf_id: l3_vrf_id(),
            prefix: l3_prefix(),
            table_id: TABLE_201,
            l3vxlan_ifindex: IFINDEX_A,
            next_hop: hop(),
        }));
    let migrated = edited_vrfs(|v| v.table_id = TABLE_301);
    stage_ready(&h, IFINDEX_A, TABLE_301);
    let replacement = desired_one(&migrated, l3_prefix(), hop());
    send_intent(&mut h, 2, migrated.clone(), replacement).await;
    assert!(h.handle.kernel_has_l3_route(TABLE_201, l3_prefix()));
    assert!(h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()));
    withdraw(&mut h, 3, migrated).await;
    assert!(!h.handle.kernel_has_l3_route(TABLE_301, l3_prefix()));
    h.shutdown().await;
}

const WITNESS_TABLE: u32 = 202;
const WITNESS_IFINDEX: u32 = 44;

fn witness_vrf_id() -> IpVrfId {
    IpVrfId::new(202).unwrap()
}

/// VRF 101 (the receipt that goes stale) plus VRF 202 on a device that
/// stays live, where a crash-leftover neighbor waits for the reap.
fn witness_vrfs() -> IpVrfTable {
    let mut table = l3_ip_vrfs();
    table
        .insert(
            IpVrf::new(
                "vrf202".to_string(),
                witness_vrf_id(),
                "65000:202".parse().unwrap(),
                vec!["65000:202".parse().unwrap()],
                ipa("10.0.0.1"),
                l3_local_mac(),
                "vrf202".to_string(),
                "l3vxlan202".to_string(),
                WITNESS_TABLE,
            )
            .unwrap(),
        )
        .unwrap();
    table
}

fn witness_ready_status() -> IpVrfStatus {
    IpVrfStatus::Ready {
        vrf_ifindex: 45,
        l3vxlan_ifindex: WITNESS_IFINDEX,
        table_id: WITNESS_TABLE,
        local_vtep_ip: ipa("10.0.0.1"),
        router_mac: l3_local_mac(),
    }
}

/// Drive one blocked-receipt scenario and return the pass's report.
///
/// The receipt is a neighbor delete on ifindex 42 that a transient
/// failure left owned while the desired prefix was withdrawn. In
/// `destroyed` the device is really gone; in `live_reused_ifindex` an
/// unrelated link still holds the ifindex; in `failed_census` the
/// census cannot run. Only the first may settle as absent and let the
/// deferred adoption reap of the VRF-202 leftover run.
async fn blocked_receipt_pass(mode: &str) -> (Harness, rustbgpd_evpn::DataplaneReport) {
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), IFINDEX_A);
    h.handle
        .set_ip_vrf_status(witness_vrf_id(), witness_ready_status());
    h.handle
        .set_l3vxlan_ifindex(witness_vrf_id(), WITNESS_IFINDEX);
    let leftover_hop = ipa("10.0.0.9");
    h.handle
        .pre_load_l3_neighbor(WITNESS_IFINDEX, leftover_hop, l3_router_mac(), true);

    // Generation 1 adopts the leftover and installs P, but its route
    // add fails, so the zero deferral cannot reap yet.
    h.handle
        .inject_failure_io(Some(DataplaneOp::AddRemoteIpRoute {
            vrf_id: l3_vrf_id(),
            prefix: l3_prefix(),
            table_id: TABLE_201,
            l3vxlan_ifindex: IFINDEX_A,
            next_hop: hop(),
            router_mac: l3_router_mac(),
        }));
    let vrfs = witness_vrfs();
    let first = l3_desired_prefixes(&vrfs);
    h.intent_tx.send(l3_intent(1, vrfs.clone(), first)).unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(
        report.l3_adoption_counters.neighbors_adopted, 1,
        "{mode}: the crash-leftover neighbor must be adopted before the blockage"
    );
    assert!(
        h.handle
            .kernel_has_l3_neighbor(WITNESS_IFINDEX, leftover_hop)
    );

    // Generation 2 withdraws P and the refused neighbor delete leaves
    // the receipt under the original ifindex.
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveL3Neighbor {
            vrf_id: l3_vrf_id(),
            l3vxlan_ifindex: IFINDEX_A,
            next_hop: hop(),
        }));
    h.intent_tx
        .send(l3_intent(2, vrfs, RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    let _ = h.try_drain_reports().await;
    assert!(
        h.handle.kernel_has_l3_neighbor(IFINDEX_A, hop()),
        "{mode}: the refused delete must leave the receipt"
    );

    match mode {
        "destroyed" => h.handle.destroy_l3vxlan_link(IFINDEX_A),
        "live_reused_ifindex" => {
            h.handle.clear_l3vxlan_ifindex(l3_vrf_id());
            // An unrelated netdev now holds the old ifindex.
            h.handle.set_bridge_port("eth-old", IFINDEX_A, None);
        }
        "failed_census" => {
            h.handle.destroy_l3vxlan_link(IFINDEX_A);
            h.handle.inject_l3_adoption_dump_failure();
        }
        _ => unreachable!(),
    }
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let report = h.next_report().await;
    (h, report)
}

#[tokio::test(start_paused = true)]
async fn absent_receipt_device_settles_and_unblocks_adoption_reap() {
    let (h, report) = blocked_receipt_pass("destroyed").await;
    assert_eq!(
        report.l3_adoption_counters.neighbors_reaped, 1,
        "an absent receipt device must not fail the pass and block the reap"
    );
    assert!(
        !h.handle
            .kernel_has_l3_neighbor(WITNESS_IFINDEX, ipa("10.0.0.9")),
        "the unclaimed leftover must be reaped once the pass converges"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn live_reused_ifindex_or_failed_census_never_claims_absence() {
    for mode in ["live_reused_ifindex", "failed_census"] {
        let (h, report) = blocked_receipt_pass(mode).await;
        assert_eq!(
            report.l3_adoption_counters.neighbors_reaped, 0,
            "{mode}: no complete inventory proved the device absent"
        );
        assert!(
            h.handle
                .kernel_has_l3_neighbor(WITNESS_IFINDEX, ipa("10.0.0.9")),
            "{mode}: the reap must stay blocked while the receipt is unproven"
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_drains_applied_rows_with_vrf_removal_pending() {
    let h = install_p().await;
    // No yield between publication and cancellation. Both select branches
    // are ready when this current-thread runtime next polls the actor.
    h.intent_tx
        .send(l3_intent(2, IpVrfTable::new(), RemoteIpPrefixTable::new()))
        .unwrap();
    h.shutdown.cancel();
    h.actor_join.await.unwrap();
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
}
