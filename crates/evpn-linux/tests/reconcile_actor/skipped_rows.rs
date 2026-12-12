//! A full read can leave out a live entry. The actor must neither forget the
//! entry nor report it as another program's.

use super::*;

const GRACE: Duration = Duration::from_secs(10);

fn config() -> ReconcileActorConfig {
    ReconcileActorConfig {
        l3_adoption_reap_deferral: GRACE,
        ..ReconcileActorConfig::for_tests()
    }
}

fn spawn_l3() -> Harness {
    let h = Harness::spawn(config());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h
}

/// The next L3 read leaves out every row.
fn skip_all_l3(h: &Harness) {
    h.handle.edit_next_l3_dump(|dump| {
        dump.routes.clear();
        dump.neighbors.clear();
        dump.l3vxlan_fdb.clear();
        dump.foreign_routes.clear();
        dump.foreign_neighbors.clear();
        dump.foreign_fdb.clear();
    });
}

async fn run_for(h: &mut Harness, time: Duration) -> Vec<rustbgpd_evpn::DataplaneReport> {
    let end = tokio::time::Instant::now() + time;
    let mut reports = Vec::new();
    while let Ok(Some(report)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
        reports.push(report);
    }
    reports
}

#[tokio::test(start_paused = true)]
async fn withdrawn_l3_rows_missing_from_the_read_are_removed() {
    for all_active in [false, true] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        let desired = if all_active {
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")])
        } else {
            l3_desired_prefixes(&vrfs)
        };
        publish_l3(&mut h, 1, &vrfs, desired).await;
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
        skip_all_l3(&h);
        publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
        run_for(&mut h, Duration::from_mins(3)).await;
        assert_eq!(
            l3_kernel_rows(&h.handle),
            (false, false, false),
            "all_active={all_active}"
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn adopted_l3_rows_missing_from_the_reap_read_are_removed() {
    let mut h = spawn_l3();
    pre_load_l3_marker_rows(&h.handle);
    publish_l3(&mut h, 1, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
    tokio::time::advance(GRACE).await;
    // The first read belongs to the pass, the second one to the reap.
    h.handle.edit_next_l3_dump(|_| {});
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_rows_missing_from_the_shutdown_read_are_removed() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    skip_all_l3(&h);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(l3_kernel_rows(&handle), (false, false, false));
}

/// Install the L3 rows and withdraw them with a read that shows none.
async fn withdraw_skipped_l3(h: &mut Harness) {
    let vrfs = l3_ip_vrfs();
    publish_l3(h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    skip_all_l3(h);
    publish_l3(h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_l3_lookup_keeps_the_records() {
    let mut h = spawn_l3();
    h.handle.set_l3_row_lookup_answer(Some(Err(5)));
    withdraw_skipped_l3(&mut h).await;
    assert_eq!(h.handle.l3_row_lookups().len(), 3);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    for _ in 0..20 {
        skip_all_l3(&h);
    }
    run_for(&mut h, Duration::from_secs(20)).await;
    // The retries back off to one every 5 s.
    let asked = h.handle.l3_row_lookups().len();
    assert!((9..=45).contains(&asked), "{asked}");
    h.handle.set_l3_row_lookup_answer(None);
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn three_reads_decide_when_no_lookup_can() {
    let mut h = spawn_l3();
    h.handle.set_l3_row_lookup_answer(Some(Ok(false)));
    withdraw_skipped_l3(&mut h).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    // The next read shows the rows.
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;

    let mut h = spawn_l3();
    h.handle.set_l3_row_lookup_answer(Some(Ok(false)));
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    for _ in 0..40 {
        skip_all_l3(&h);
    }
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    // Three rows, three reads: then the record goes without a delete.
    assert_eq!(h.handle.l3_row_lookups().len(), 9);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_finds_another_programs_l3_rows_leaves_them() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    let (hop, mac) = (ipa("10.0.0.2"), l3_router_mac());
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, hop, false);
    h.handle.pre_load_l3_neighbor(L3_IFINDEX, hop, mac, false);
    h.handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, mac, hop, false);
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(h.handle.l3_row_lookups().len(), 3);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn one_pass_looks_up_at_most_a_thousand_rows() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    let mut desired = RemoteIpPrefixTable::new();
    for n in 0..1_500_u32 {
        let prefix = Ipv4Prefix::new(std::net::Ipv4Addr::from(0xcb00_0000 + (n << 8)), 24);
        let entry = RemoteIpPrefixEntry::all_active(
            EvpnIpPrefixValue::V4(prefix),
            vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
            101,
            l3_router_mac(),
        );
        desired.insert_resolved(l3_vrf_id(), entry.unwrap());
    }
    publish_l3(&mut h, 1, &vrfs, desired).await;
    assert_eq!(h.handle.l3_routes().len(), 1_500);
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    assert_eq!(h.handle.l3_row_lookups().len(), 1_000);
    // The rest follows at once, not at the next periodic read.
    run_for(&mut h, Duration::from_secs(1)).await;
    assert!(h.handle.l3_routes().is_empty());
    h.shutdown().await;
}
