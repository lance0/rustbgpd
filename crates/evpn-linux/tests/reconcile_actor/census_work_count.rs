//! Work-count evidence for the L3 cleanup census: a cleanup pass pays a
//! fixed number of dumps however many receipts it settles, and an
//! already-swept, idle config pays none.

use std::net::Ipv4Addr;

use super::*;

fn prefix(n: u8) -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100 + n, 0), 24))
}

fn hop(n: u8) -> IpAddr {
    Ipv4Addr::new(10, 0, 1, 1 + n).into()
}

fn router_mac(n: u8) -> MacAddress {
    MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1 + n])
}

/// One route / neighbor / FDB receipt per index `n`.
fn load_leftovers(handle: &InMemoryHandle, receipts: u8) {
    for n in 0..receipts {
        handle.pre_load_l3_route(L3_TABLE_ID, prefix(n), L3_IFINDEX, hop(n), true);
        handle.pre_load_l3_neighbor(L3_IFINDEX, hop(n), router_mac(n), true);
        handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, router_mac(n), hop(n), true);
    }
}

/// Count the staged identities still in the fake kernel.
fn present_rows(handle: &InMemoryHandle, receipts: u8) -> u64 {
    let mut present = 0;
    for n in 0..receipts {
        present += u64::from(handle.kernel_has_l3_route(L3_TABLE_ID, prefix(n)));
        present += u64::from(handle.kernel_has_l3_neighbor(L3_IFINDEX, hop(n)));
        present += u64::from(handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, router_mac(n)));
    }
    present
}

struct Run {
    adoption: u64,
    cleanup: u64,
    idle: u64,
}

/// Adopt `receipts` leftovers, reap them after the deferral, then keep
/// the VRF configured and idle for five more generations.
async fn cleanup_run(receipts: u8) -> Run {
    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(1),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    load_leftovers(&h.handle, receipts);

    // Pass 1: adopt with the VRF configured and no desired prefix.
    let before = h.handle.l3_adoption_dump_calls();
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let adoption = h.handle.l3_adoption_dump_calls() - before;
    assert_eq!(
        report.l3_adoption_counters.routes_adopted,
        u64::from(receipts)
    );

    // Pass 2: the deferral expired, so the pass census is followed by
    // the fresh census the reap takes after the apply phase.
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;
    let before = h.handle.l3_adoption_dump_calls();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let cleanup = h.handle.l3_adoption_dump_calls() - before;
    assert_eq!(
        present_rows(&h.handle, receipts),
        0,
        "the reap settles every row"
    );
    let counters = &report.l3_adoption_counters;
    assert_eq!(
        [
            counters.routes_reaped,
            counters.neighbors_reaped,
            counters.l3vxlan_fdb_reaped,
        ],
        [u64::from(receipts); 3]
    );

    // Passes 3..8: swept and idle with the VRF still configured. No
    // receipt needs the kernel view, so nothing is dumped.
    let before = h.handle.l3_adoption_dump_calls();
    for generation in 3..8 {
        h.intent_tx
            .send(l3_intent(
                generation,
                l3_ip_vrfs(),
                RemoteIpPrefixTable::new(),
            ))
            .unwrap();
        wait_for_generation(&mut h, generation).await;
    }
    let idle = h.handle.l3_adoption_dump_calls() - before;

    h.shutdown().await;
    Run {
        adoption,
        cleanup,
        idle,
    }
}

#[tokio::test(start_paused = true)]
async fn preserved_router_mac_is_retired_but_not_counted_as_reaped() {
    use rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::SingleDst;

    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::from_secs(1),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, router_mac(0), hop(0), true);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    tokio::time::advance(Duration::from_secs(2)).await;

    // The pass and reap dumps see the original destination. Only the
    // final targeted read sees that a different writer replaced it.
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, router_mac(0), hop(1), true);
    for _ in 0..2 {
        h.handle.edit_next_l3_dump(|dump| {
            dump.l3vxlan_fdb
                .get_mut(&(L3_IFINDEX, router_mac(0)))
                .unwrap()
                .target = SingleDst {
                dst: Some(hop(0).into()),
            };
        });
    }
    let reads = h.handle.l3_fdb_lookup_calls();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(h.handle.l3_fdb_lookup_calls(), reads + 1);
    assert!(h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, router_mac(0)));
    assert_eq!(report.l3_adoption_counters.l3vxlan_fdb_reaped, 0);
    let dumps = h.handle.l3_adoption_dump_calls();
    h.intent_tx
        .send(l3_intent(3, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!(h.handle.l3_adoption_dump_calls(), dumps);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn census_is_per_pass_not_per_receipt() {
    let one = cleanup_run(1).await;
    let many = cleanup_run(3).await;

    assert_eq!(one.adoption, many.adoption);
    assert_eq!(one.adoption, 1, "one census adopts any receipt count");
    assert_eq!(
        one.cleanup, many.cleanup,
        "dump count must not track receipts"
    );
    assert_eq!(one.cleanup, 2, "the pass census plus the fresh reap census");
    assert_eq!(
        one.idle, 0,
        "a swept config with nothing outstanding must not census"
    );
    assert_eq!(many.idle, 0);
}
