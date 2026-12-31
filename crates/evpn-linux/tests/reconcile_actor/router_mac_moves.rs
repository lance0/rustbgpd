//! A Router MAC goes from one VTEP to another. The neighbors that should no
//! longer name it leave it first, so no route sends packets to the wrong VTEP,
//! and a write that fails for the old VTEP does not hold back the new one.

use super::*;

const IFINDEX: u32 = VRFS[0].2;
const TABLE: u32 = VRFS[0].1;
const MOVED: u8 = 0x50;
const NEW: u8 = 0x51;

fn hop(at: usize, router_mac: u8) -> Hop {
    Hop {
        next_hop: vtep(at),
        router_mac: mac(router_mac),
        dst: vtep(at).into(),
    }
}

/// Prefix 0 at VTEP 0, which has the MAC that moves later.
fn before() -> Want {
    [((0, 0), hop(0, MOVED))].into()
}

/// The MAC is at VTEP 1 now, with prefix 1. VTEP 0 has a new MAC or is gone.
fn after(old_vtep_stays: bool) -> Want {
    let mut want = Want::from([((0, 1), hop(1, MOVED))]);
    if old_vtep_stays {
        want.insert((0, 0), hop(0, NEW));
    }
    want
}

async fn start(want: &Want) -> Harness {
    let mut h = spawn(150);
    h.intent_tx.send(intent(1, want)).unwrap();
    wait_for_generation(&mut h, 1).await;
    h
}

/// A new daemon on the rows of the old one.
fn restart(h: Harness) -> Harness {
    let kernel = h.crash();
    let h = spawn(150);
    copy_l3_kernel_state(&kernel, &h.handle);
    h
}

async fn change(h: &mut Harness, want: &Want) -> rustbgpd_evpn::DataplaneReport {
    h.intent_tx.send(intent(2, want)).unwrap();
    wait_for_generation(h, 2).await
}

/// The VTEP that gets the packets for a prefix. `None` if they are dropped.
fn sent_to(h: &Harness, i: usize) -> Option<IpAddr> {
    let rows = Rows::of(&h.handle);
    let (next_hop, _) = rows.routes.get(&(TABLE, prefix(i)))?;
    let (router_mac, _) = rows.neighbors.get(&(IFINDEX, *next_hop))?;
    let (dst, _) = rows.fdb.get(&(IFINDEX, *router_mac))?;
    Some(dst.vtep)
}

fn has_mac(h: &Harness, at: usize, router_mac: u8) -> bool {
    let row = h.handle.l3_neighbors().get(&(IFINDEX, vtep(at))).copied();
    row.is_some_and(|row| row.router_mac == mac(router_mac))
}

fn has_route(h: &Harness, i: usize) -> bool {
    h.handle.l3_routes().contains_key(&(TABLE, prefix(i)))
}

/// Routes that the report counts because they use the old MAC or drop packets.
fn counted(report: &rustbgpd_evpn::DataplaneReport) -> u64 {
    let key = ("vrf101".to_string(), "router_mac_not_updated".to_string());
    let count = report.ip_vrf_install_drop_counts.get(&key);
    count.copied().unwrap_or(0)
}

fn remove_route() -> DataplaneOp {
    DataplaneOp::RemoveRemoteIpRoute {
        vrf_id: vrf_id(0),
        prefix: prefix(0),
        table_id: TABLE,
        l3vxlan_ifindex: IFINDEX,
        next_hop: vtep(0),
    }
}

fn remove_neighbor() -> DataplaneOp {
    DataplaneOp::RemoveL3Neighbor {
        vrf_id: vrf_id(0),
        l3vxlan_ifindex: IFINDEX,
        next_hop: vtep(0),
    }
}

fn write_fdb(router_mac: u8, at: usize) -> DataplaneOp {
    DataplaneOp::AddL3VxlanFdb {
        vrf_id: vrf_id(0),
        l3vxlan_ifindex: IFINDEX,
        router_mac: mac(router_mac),
        dst: vtep(at).into(),
    }
}

/// How often the log warned about dropped packets.
fn warnings(log: &Capture) -> usize {
    let lines = log.lines.lock().unwrap();
    let warned = |(level, line): &&(tracing::Level, String)| {
        *level == tracing::Level::WARN && line.contains("drop their packets")
    };
    lines.iter().filter(warned).count()
}

/// The new daemon has no table entry for prefix 0 yet. Its route drops packets
/// until it is announced again or cleaned up, and that is reported.
#[tokio::test(start_paused = true)]
async fn after_a_restart_the_old_next_hop_leaves_the_mac_first() {
    let (log, _guards) = capture_logs("dropping");
    let mut h = restart(start(&before()).await);
    let mut report = change(&mut h, &after(false)).await;
    let ops = h.handle.l3_op_log();
    assert_eq!(ops[..2], [remove_neighbor(), write_fdb(MOVED, 1)]);
    for _ in 0..2 {
        assert!(has_route(&h, 0));
        assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (None, Some(vtep(1))));
        assert_eq!((counted(&report), warnings(&log)), (1, 1));
        report = next_periodic_report(&mut h).await;
    }
    h.intent_tx.send(intent(3, &after(true))).unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    let sent = (sent_to(&h, 0), sent_to(&h, 1));
    assert_eq!(sent, (Some(vtep(0)), Some(vtep(1))));
    assert_eq!(counted(&report), 0);
    h.shutdown().await;
}

/// The neighbor of the old VTEP is the row of another program now, with the MAC.
fn take_neighbor(h: &Harness) {
    h.handle
        .pre_load_l3_neighbor(IFINDEX, vtep(0), mac(MOVED), false);
}

/// The other program still has the neighbor of the old VTEP, as it wrote it.
fn neighbor_stays(h: &Harness) -> bool {
    let row = h.handle.l3_neighbors()[&(IFINDEX, vtep(0))];
    (row.router_mac, row.marked) == (mac(MOVED), false)
}

/// Another program has the neighbor entry of the old VTEP. It stays, and so
/// does the FDB row while the left-over route uses it. The cleanup removes that
/// route after the takeover time, so the MAC can move.
#[tokio::test(start_paused = true)]
async fn after_a_restart_a_foreign_neighbor_stays() {
    let (log, _guards) = capture_logs("example");
    let mut old = before();
    old.insert((0, 2), hop(2, 0x52));
    let mut h = restart(start(&old).await);
    take_neighbor(&h);
    let since = tokio::time::Instant::now();
    let mut report = change(&mut h, &after(false)).await;
    while !has_route(&h, 1) {
        assert!(since.elapsed() < Duration::from_secs(150 + 65));
        if has_route(&h, 0) {
            assert_eq!(sent_to(&h, 0), Some(vtep(0)));
            assert_eq!(counted(&report), 0);
        }
        report = h.report_rx.recv().await.unwrap();
    }
    assert!(since.elapsed() > Duration::from_secs(150));
    assert!(neighbor_stays(&h));
    assert_eq!((has_route(&h, 0), sent_to(&h, 1)), (false, Some(vtep(1))));
    let lines = log.lines.lock().unwrap().clone();
    let warned = lines
        .iter()
        .filter(|(level, line)| *level == tracing::Level::WARN && line.contains("routes wait"));
    assert_eq!(warned.count(), 1, "{lines:?}");
    next_periodic_report(&mut h).await;
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn lost_neighbor_reply_stops_adopted_route_cleanup() {
    let kernel = start(&before()).await.crash();
    let mut h = spawn(0);
    copy_l3_kernel_state(&kernel, &h.handle);
    take_neighbor(&h);
    let mut want = after(false);
    want.insert((0, 2), hop(2, NEW));
    h.handle.inject_lost_reply(
        DataplaneOp::AddL3Neighbor {
            vrf_id: vrf_id(0),
            l3vxlan_ifindex: IFINDEX,
            next_hop: vtep(2),
            router_mac: mac(NEW),
        },
        true,
    );
    change(&mut h, &want).await;
    assert!(has_mac(&h, 2, NEW));
    assert!(!has_route(&h, 2));
    assert!(
        has_route(&h, 0),
        "cleanup wrote past an unanswered neighbor"
    );
    next_periodic_report(&mut h).await;
    assert!(!has_route(&h, 0));
    assert!(neighbor_stays(&h));
    h.shutdown().await;
}

/// A new daemon that has adopted the neighbor before the other program took it.
async fn taken_after_adoption() -> Harness {
    let mut h = restart(start(&before()).await);
    h.intent_tx.send(intent(1, &Want::new())).unwrap();
    wait_for_generation(&mut h, 1).await;
    take_neighbor(&h);
    h
}

/// The removal of the row on record does not make its next hop a wanted one.
#[tokio::test(start_paused = true)]
async fn a_neighbor_that_is_taken_after_its_adoption_holds_back_the_mac() {
    let mut h = taken_after_adoption().await;
    change(&mut h, &after(false)).await;
    assert!(neighbor_stays(&h));
    assert_eq!((sent_to(&h, 0), has_route(&h, 1)), (Some(vtep(0)), false));
    for _ in 0..4 {
        next_periodic_report(&mut h).await;
    }
    assert_eq!((has_route(&h, 0), sent_to(&h, 1)), (false, Some(vtep(1))));
    h.shutdown().await;
}

/// The row on record is removed and written again with the new MAC of the old
/// VTEP. That next hop is wanted, so the new VTEP does not wait.
#[tokio::test(start_paused = true)]
async fn a_neighbor_that_is_taken_after_its_adoption_and_wanted_holds_back_nothing() {
    let mut h = taken_after_adoption().await;
    change(&mut h, &after(true)).await;
    assert!(neighbor_stays(&h));
    assert_eq!(sent_to(&h, 1), Some(vtep(1)));
    h.shutdown().await;
}

/// The prefix goes to the new VTEP together with the MAC, but its old route
/// stays for now. Its packets already belong to the new VTEP, so nothing waits.
#[tokio::test(start_paused = true)]
async fn an_old_route_that_goes_along_does_not_hold_back_the_mac() {
    for restarted in [false, true] {
        for shared in [false, true] {
            let mut h = start(&before()).await;
            if restarted {
                h = restart(h);
            }
            take_neighbor(&h);
            h.handle.inject_failure_io(Some(remove_route()));
            let mut want = after(false);
            want.insert((0, 0), hop(1, MOVED));
            if shared {
                want.insert((0, 2), hop(0, NEW));
            }
            change(&mut h, &want).await;
            let sent = (sent_to(&h, 0), sent_to(&h, 1));
            let new = Some(vtep(1));
            assert_eq!(sent, (new, new), "restarted {restarted}, shared {shared}");
            h.shutdown().await;
        }
    }
}

/// The prefix goes to a third VTEP, but its old route is not removed yet. The
/// MAC stays at the old VTEP as long as that route does.
#[tokio::test(start_paused = true)]
async fn a_route_that_is_not_removed_yet_holds_back_the_mac() {
    let since = tokio::time::Instant::now();
    let mut h = start(&before()).await;
    // The takeover time, in which every route holds back its MAC, is over.
    while since.elapsed() < Duration::from_secs(150 + 65) {
        next_periodic_report(&mut h).await;
    }
    take_neighbor(&h);
    h.handle.inject_failure_io(Some(remove_route()));
    let mut want = after(false);
    want.insert((0, 0), hop(2, NEW));
    change(&mut h, &want).await;
    assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (Some(vtep(0)), None));
    next_periodic_report(&mut h).await;
    let sent = (sent_to(&h, 0), sent_to(&h, 1));
    assert_eq!(sent, (Some(vtep(2)), Some(vtep(1))));
    h.shutdown().await;
}

/// The wait also ends when the other program removes its neighbor or gives it
/// another MAC.
#[tokio::test(start_paused = true)]
async fn the_mac_moves_when_a_foreign_neighbor_leaves_it() {
    for new_mac in [None, Some(9)] {
        let mut h = restart(start(&before()).await);
        take_neighbor(&h);
        change(&mut h, &after(false)).await;
        assert_eq!((sent_to(&h, 0), has_route(&h, 1)), (Some(vtep(0)), false));
        h.handle.force_remove_l3_neighbor(IFINDEX, vtep(0));
        if let Some(new_mac) = new_mac {
            h.handle
                .pre_load_l3_neighbor(IFINDEX, vtep(0), mac(new_mac), false);
        }
        next_periodic_report(&mut h).await;
        assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (None, Some(vtep(1))));
        h.shutdown().await;
    }
}

/// The old VTEP still announces its prefix, but with a new MAC, so the foreign
/// neighbor breaks that route either way. The new VTEP does not wait, and the
/// old route is reported until the foreign neighbor is gone.
#[tokio::test(start_paused = true)]
async fn a_route_with_a_new_mac_does_not_hold_back_the_old_one() {
    let (log, _guards) = capture_logs("example");
    for restarted in [false, true] {
        log.lines.lock().unwrap().clear();
        let mut h = start(&before()).await;
        if restarted {
            h = restart(h);
        }
        take_neighbor(&h);
        let report = change(&mut h, &after(true)).await;
        assert!(neighbor_stays(&h));
        assert_eq!(sent_to(&h, 1), Some(vtep(1)), "{restarted}");
        // A route of the old daemon is not ours yet, so it only waits.
        assert_eq!(counted(&report), u64::from(!restarted));
        let lines = log.lines.lock().unwrap().clone();
        let waits = lines.iter().any(|(_, line)| line.contains("routes wait"));
        assert_eq!(waits, restarted, "{lines:?}");
        h.handle.force_remove_l3_neighbor(IFINDEX, vtep(0));
        next_periodic_report(&mut h).await;
        let sent = (sent_to(&h, 0), sent_to(&h, 1));
        assert_eq!(sent, (Some(vtep(0)), Some(vtep(1))));
        h.shutdown().await;
    }
}

/// The old VTEP announces another prefix with its new MAC. That does not end the
/// need of the left-over route for the old one.
#[tokio::test(start_paused = true)]
async fn another_prefix_of_the_old_vtep_does_not_release_the_mac() {
    let mut h = restart(start(&before()).await);
    take_neighbor(&h);
    let mut want = after(false);
    want.insert((0, 2), hop(0, NEW));
    let since = tokio::time::Instant::now();
    change(&mut h, &want).await;
    while !has_route(&h, 1) {
        assert!(since.elapsed() < Duration::from_secs(150 + 65));
        assert!([None, Some(vtep(0))].contains(&sent_to(&h, 0)));
        h.report_rx.recv().await.unwrap();
    }
    assert!(since.elapsed() > Duration::from_secs(150));
    assert_eq!((has_route(&h, 0), sent_to(&h, 1)), (false, Some(vtep(1))));
    h.shutdown().await;
}

/// The other program writes the MAC of another VTEP into the neighbor. The route
/// over it is as announced, so nothing would ever end a wait for it.
#[tokio::test(start_paused = true)]
async fn an_unchanged_route_over_a_foreign_neighbor_does_not_hold_back_the_mac() {
    let unchanged = ((0, 0), hop(0, NEW));
    let old = Want::from([unchanged, ((0, 2), hop(2, MOVED))]);
    for restarted in [false, true] {
        let mut h = start(&old).await;
        if restarted {
            h = restart(h);
        }
        take_neighbor(&h);
        let want = Want::from([unchanged, ((0, 1), hop(1, MOVED))]);
        change(&mut h, &want).await;
        next_periodic_report(&mut h).await;
        assert_eq!(sent_to(&h, 1), Some(vtep(1)), "{restarted}");
        h.shutdown().await;
    }
}

/// The prefix of the left-over route is at a third VTEP now, whose neighbor is
/// foreign too. So the route cannot change, and the cleanup keeps it because the
/// prefix is wanted. The takeover time still ends the wait.
#[tokio::test(start_paused = true)]
async fn a_wanted_left_over_route_holds_back_the_mac_only_for_the_takeover_time() {
    let mut h = restart(start(&before()).await);
    take_neighbor(&h);
    h.handle
        .pre_load_l3_neighbor(IFINDEX, vtep(2), mac(9), false);
    let mut want = after(false);
    want.insert((0, 0), hop(2, 0x52));
    let since = tokio::time::Instant::now();
    change(&mut h, &want).await;
    while !has_route(&h, 1) {
        assert!(since.elapsed() < Duration::from_secs(150 + 65));
        assert_eq!(sent_to(&h, 0), Some(vtep(0)));
        h.report_rx.recv().await.unwrap();
    }
    assert!(since.elapsed() > Duration::from_secs(150));
    assert_eq!(sent_to(&h, 1), Some(vtep(1)));
    h.shutdown().await;
}

/// No route uses the foreign neighbor, so the new VTEP does not wait.
#[tokio::test(start_paused = true)]
async fn an_unused_foreign_neighbor_does_not_hold_back_the_new_vtep() {
    let mut h = start(&before()).await;
    take_neighbor(&h);
    let report = change(&mut h, &after(false)).await;
    assert!(neighbor_stays(&h));
    assert_eq!((has_route(&h, 0), sent_to(&h, 1)), (false, Some(vtep(1))));
    assert_eq!(counted(&report), 0);
    h.shutdown().await;
}

/// Another program wrote a MAC that had no FDB row into the neighbor, so its
/// route dropped packets before. No FDB row moves, so the VTEP that gets this
/// MAC does not wait for that program.
#[tokio::test(start_paused = true)]
async fn a_foreign_neighbor_does_not_hold_back_a_new_mac() {
    let old = Want::from([((0, 0), hop(0, NEW))]);
    for restarted in [false, true] {
        let mut h = start(&old).await;
        if restarted {
            h = restart(h);
        }
        take_neighbor(&h);
        assert_eq!(sent_to(&h, 0), None);
        change(&mut h, &after(false)).await;
        assert!(neighbor_stays(&h));
        assert_eq!(sent_to(&h, 1), Some(vtep(1)), "{restarted}");
        h.shutdown().await;
    }
}

/// A gateway host goes to another VTEP with its MAC. The foreign neighbor of
/// its address names the right MAC, so its route follows at once.
#[tokio::test(start_paused = true)]
async fn a_foreign_neighbor_of_a_gateway_that_moves_does_not_hold_back_its_mac() {
    let gateway = |at: usize| {
        Want::from([(
            (0, 0),
            Hop {
                next_hop: ipa("10.9.0.1"),
                router_mac: mac(MOVED),
                dst: L3FdbDst {
                    vtep: vtep(at),
                    vni: Some(300),
                },
            },
        )])
    };
    for restarted in [false, true] {
        let mut h = start(&gateway(0)).await;
        if restarted {
            h = restart(h);
        }
        h.handle
            .pre_load_l3_neighbor(IFINDEX, ipa("10.9.0.1"), mac(MOVED), false);
        change(&mut h, &gateway(1)).await;
        assert_eq!(sent_to(&h, 0), Some(vtep(1)), "{restarted}");
        h.shutdown().await;
    }
}

/// Two addresses of one gateway host have one MAC, which stays where it is.
/// Only one of them is announced again so far.
#[tokio::test(start_paused = true)]
async fn after_a_restart_a_mac_that_stays_keeps_all_its_next_hops() {
    let gateway = |address: &str| Hop {
        next_hop: ipa(address),
        router_mac: mac(MOVED),
        dst: L3FdbDst {
            vtep: vtep(0),
            vni: Some(300),
        },
    };
    let mut want = Want::from([((0, 0), gateway("10.9.0.1")), ((0, 1), gateway("10.9.0.2"))]);
    let mut h = restart(start(&want).await);
    want.remove(&(0, 1));
    let report = change(&mut h, &want).await;
    let sent = (sent_to(&h, 0), sent_to(&h, 1));
    assert_eq!(sent, (Some(vtep(0)), Some(vtep(0))));
    assert_eq!(counted(&report), 0);
    let removed = |op: &DataplaneOp| matches!(op, DataplaneOp::RemoveL3Neighbor { .. });
    assert!(!h.handle.l3_op_log().iter().any(removed));
    h.shutdown().await;
}

/// The kernel keeps the route that should go. It drops its packets, which is
/// reported, and the new VTEP does not wait.
#[tokio::test(start_paused = true)]
async fn a_failed_route_removal_does_not_hold_back_the_new_vtep() {
    for refused in [false, true] {
        let (log, _guards) = capture_logs("dropping");
        let mut h = start(&before()).await;
        if refused {
            h.handle
                .inject_failure_permission_denied(Some(remove_route()));
        } else {
            h.handle.inject_failure_io(Some(remove_route()));
        }
        let report = change(&mut h, &after(false)).await;
        assert!(has_route(&h, 0));
        assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (None, Some(vtep(1))));
        assert_eq!((counted(&report), warnings(&log)), (1, 1), "{refused}");
        next_periodic_report(&mut h).await;
        let report = next_periodic_report(&mut h).await;
        assert!(!has_route(&h, 0));
        assert_eq!(counted(&report), 0);
        h.shutdown().await;
    }
}

/// The FDB row of the old VTEP's new MAC fails. Its route drops packets, which
/// is reported, and the new VTEP does not wait.
#[tokio::test(start_paused = true)]
async fn a_failed_new_mac_does_not_hold_back_the_new_vtep() {
    let (log, _guards) = capture_logs("dropping");
    let mut h = start(&before()).await;
    h.handle.inject_failure_io(Some(write_fdb(NEW, 0)));
    let report = change(&mut h, &after(true)).await;
    assert!(has_route(&h, 0));
    assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (None, Some(vtep(1))));
    assert_eq!((counted(&report), warnings(&log)), (1, 1));
    next_periodic_report(&mut h).await;
    let report = next_periodic_report(&mut h).await;
    assert_eq!(sent_to(&h, 0), Some(vtep(0)));
    assert_eq!(counted(&report), 0);
    h.shutdown().await;
}

/// The kernel refuses to remove the neighbor, but takes its new MAC in the same
/// pass. The new VTEP waits for one short retry, not for the periodic check.
#[tokio::test(start_paused = true)]
async fn a_refused_neighbor_removal_holds_back_the_new_vtep_only_shortly() {
    for restarted in [false, true] {
        let mut h = start(&before()).await;
        if restarted {
            h = restart(h);
        }
        h.handle
            .inject_failure_permission_denied(Some(remove_neighbor()));
        let since = tokio::time::Instant::now();
        change(&mut h, &after(true)).await;
        assert_eq!((sent_to(&h, 0), has_route(&h, 1)), (Some(vtep(0)), false));
        while !has_route(&h, 1) {
            h.report_rx.recv().await.unwrap();
        }
        assert!(since.elapsed() < Duration::from_secs(1), "{restarted}");
        let sent = (sent_to(&h, 0), sent_to(&h, 1));
        assert_eq!(sent, (Some(vtep(0)), Some(vtep(1))));
        h.shutdown().await;
    }
}

/// Only the neighbor of the old VTEP is left. No route uses it, so the new VTEP
/// does not wait for its removal.
#[tokio::test(start_paused = true)]
async fn an_unused_neighbor_does_not_hold_back_the_new_vtep() {
    let mut h = start(&before()).await;
    h.handle
        .inject_failure_permission_denied(Some(remove_neighbor()));
    let report = change(&mut h, &after(false)).await;
    let neighbors = h.handle.l3_neighbors();
    assert!(neighbors.contains_key(&(IFINDEX, vtep(0))));
    assert_eq!((has_route(&h, 0), sent_to(&h, 1)), (false, Some(vtep(1))));
    assert_eq!(counted(&report), 0);
    h.shutdown().await;
}

/// While neither the route nor its neighbor can be removed, the MAC stays at
/// the old VTEP.
#[tokio::test(start_paused = true)]
async fn a_mac_stays_while_an_old_route_still_uses_it() {
    for restarted in [false, true] {
        let mut h = start(&before()).await;
        if restarted {
            h = restart(h);
        }
        for op in [remove_route(), remove_neighbor()] {
            h.handle.inject_failure_permission_denied(Some(op));
        }
        change(&mut h, &after(false)).await;
        assert_eq!((sent_to(&h, 0), has_route(&h, 1)), (Some(vtep(0)), false));
        next_periodic_report(&mut h).await;
        next_periodic_report(&mut h).await;
        assert_ne!(sent_to(&h, 0), Some(vtep(1)));
        assert_eq!(sent_to(&h, 1), Some(vtep(1)), "{restarted}");
        h.shutdown().await;
    }
}

/// The old prefix is never announced again, and the neighbor of its VTEP cannot
/// be removed. After the takeover time its route goes, so the MAC can move.
/// Other left-over routes wait for a pass without failures, as always.
#[tokio::test(start_paused = true)]
async fn the_cleanup_removes_a_left_over_route_that_holds_back_a_mac() {
    type Fail = fn(&InMemoryHandle, DataplaneOp);
    let failures: [Fail; 2] = [
        |h, op| h.inject_failure_permission_denied(Some(op)),
        |h, op| h.inject_failure_io(Some(op)),
    ];
    for fail in failures {
        let mut old = before();
        old.insert((0, 2), hop(2, 0x52));
        let mut h = restart(start(&old).await);
        for _ in 0..500 {
            fail(&h.handle, remove_neighbor());
        }
        let since = tokio::time::Instant::now();
        change(&mut h, &after(false)).await;
        while !has_route(&h, 1) {
            assert!(since.elapsed() < Duration::from_secs(150 + 65));
            if has_route(&h, 0) {
                assert_eq!(sent_to(&h, 0), Some(vtep(0)));
            }
            h.report_rx.recv().await.unwrap();
        }
        assert!(since.elapsed() > Duration::from_secs(150));
        assert_eq!((has_route(&h, 0), sent_to(&h, 1)), (false, Some(vtep(1))));
        assert_eq!(sent_to(&h, 2), Some(vtep(2)));
        h.shutdown().await;
    }
}

/// Two VTEPs swap their MACs, and one neighbor cannot be removed. Its new MAC
/// takes it off the old one all the same.
#[tokio::test(start_paused = true)]
async fn a_swap_does_not_need_the_removal_of_a_neighbor() {
    let swap = |a: u8, b: u8| Want::from([((0, 0), hop(0, a)), ((0, 1), hop(1, b))]);
    for restarted in [false, true] {
        let mut h = start(&swap(MOVED, NEW)).await;
        if restarted {
            h = restart(h);
        }
        for _ in 0..500 {
            h.handle.inject_failure_io(Some(remove_neighbor()));
        }
        let since = tokio::time::Instant::now();
        change(&mut h, &swap(NEW, MOVED)).await;
        while !(has_mac(&h, 0, NEW) && has_mac(&h, 1, MOVED)) {
            assert!(since.elapsed() < Duration::from_secs(1), "{restarted}");
            h.report_rx.recv().await.unwrap();
        }
        let sent = (sent_to(&h, 0), sent_to(&h, 1));
        assert_eq!(sent, (Some(vtep(0)), Some(vtep(1))));
        h.shutdown().await;
    }
}

/// Another program has the FDB row of the MAC, so ours cannot be written. The
/// left-over neighbor stays, and its route still works.
#[tokio::test(start_paused = true)]
async fn after_a_restart_a_foreign_fdb_row_leaves_the_neighbor_alone() {
    let mut h = restart(start(&before()).await);
    h.handle
        .pre_load_l3_vxlan_fdb(IFINDEX, mac(MOVED), vtep(0), false);
    let report = change(&mut h, &after(false)).await;
    assert_eq!((sent_to(&h, 0), has_route(&h, 1)), (Some(vtep(0)), false));
    assert_eq!(counted(&report), 0);
    let removed = |op: &DataplaneOp| matches!(op, DataplaneOp::RemoveL3Neighbor { .. });
    assert!(!h.handle.l3_op_log().iter().any(removed));
    let foreign = h.handle.force_remove_l3_vxlan_fdb(IFINDEX, mac(MOVED));
    assert!(foreign.is_some());
    next_periodic_report(&mut h).await;
    assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (None, Some(vtep(1))));
    h.shutdown().await;
}

/// The same without a restart. The old route works until its own change is
/// complete, whichever write of that fails.
#[tokio::test(start_paused = true)]
async fn a_foreign_fdb_row_leaves_the_neighbor_alone() {
    for (old_vtep_stays, failed) in [(false, remove_route()), (true, write_fdb(NEW, 0))] {
        let mut h = start(&before()).await;
        h.handle
            .pre_load_l3_vxlan_fdb(IFINDEX, mac(MOVED), vtep(0), false);
        h.handle.inject_failure_io(Some(failed));
        change(&mut h, &after(old_vtep_stays)).await;
        let sent = (sent_to(&h, 0), has_route(&h, 1));
        assert_eq!(sent, (Some(vtep(0)), false), "{old_vtep_stays}");
        next_periodic_report(&mut h).await;
        let old = old_vtep_stays.then(|| vtep(0));
        assert_eq!((sent_to(&h, 0), has_route(&h, 1)), (old, false));
        assert_eq!(has_mac(&h, 0, NEW), old_vtep_stays);
        let foreign = h.handle.force_remove_l3_vxlan_fdb(IFINDEX, mac(MOVED));
        assert!(foreign.is_some());
        next_periodic_report(&mut h).await;
        assert_eq!((sent_to(&h, 0), sent_to(&h, 1)), (old, Some(vtep(1))));
        h.shutdown().await;
    }
}
