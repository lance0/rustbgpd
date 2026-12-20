use super::*;
use crate::loc_rib::REGISTRATION_VISITS;

const TIMED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 50);
const EXTRA: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 51);
const PAGE: usize = 1024;
const BATCH1: usize = 128;
const BATCH2: usize = 1_152;

fn late_prefix() -> Prefix {
    prefixes(60_000)[0]
}

thread_local! {
    static POST_JOB_TURNS: std::cell::RefCell<Vec<(bool, bool, bool)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn observe_post_job_turns(manager: &RibManager) {
    let read_served = manager.query_rx.is_empty()
        && manager.parked_general.is_none()
        && manager.release_general_reads.is_empty();
    let late_some = manager.loc_rib.get(&late_prefix()).is_some();
    let session_some = manager.current_session_id(peer_v4(EXTRA)).is_some();
    POST_JOB_TURNS.with(|turns| {
        turns
            .borrow_mut()
            .push((read_served, late_some, session_some));
    });
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered scenario covers page counts, mid-build events and post-commit order"
)]
async fn run_case(members: u8, rows: u16) {
    let mut fleet = Fleet::with_members(rows, false, OLD, members);
    fleet.manager.first_group_build_min_routes = 1;
    let (general_tx, general_rx) = mpsc::channel(8);
    fleet.manager.query_rx = general_rx;
    register_test_peer(&mut fleet.manager, peer_v4(TIMED), 0);
    register_test_peer(&mut fleet.manager, peer_v4(EXTRA), 0);
    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
    fleet.manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: peer_v4(TIMED),
        session_id: 0,
        afi,
        safi,
    });
    assert!(fleet.manager.next_refresh_deadline().is_some());

    let buckets = fleet.manager.loc_rib.physical_buckets();
    let expected_discovery = buckets.div_ceil(PAGE);
    let (reload, mut reply) = command(&policy(NEW), false, members);
    let (read_reply, mut read_rx) = oneshot::channel();
    general_tx
        .try_send(RibUpdate::QueryInstalledExportChain {
            peer: receiver(1),
            reply: read_reply,
        })
        .unwrap();
    fleet.manager.handle_update(reload);
    assert!(fleet.manager.accepted_reload_build());

    let late_prefix = late_prefix();
    let mut discovery_pages = 0_usize;
    let mut repair_pages = 0_usize;
    let mut repair_keys = 0_usize;
    let mut total_build_pages = 0_usize;
    let mut max_build_page = 0_usize;
    let mut sent_batch1 = false;
    let mut sent_batch2 = false;
    let mut timer_checked = false;
    let mut read_checked = false;
    let mut late_queued = false;
    let mut iterations = 0_usize;

    while fleet.manager.accepted_reload_build() {
        iterations += 1;
        assert!(iterations < 10_000, "accepted reload did not finish");
        let _ = fleet.manager.drain_ready_updates().await;
        if !sent_batch1 && discovery_pages >= 1 {
            let routes = (0..BATCH1)
                .map(|i| route(prefixes(u16::try_from(i).unwrap())[0], OTHER, 230))
                .collect();
            fleet
                .tx
                .try_send(test_routes_received(peer_v4(OTHER), routes))
                .unwrap();
            sent_batch1 = true;
            assert!(fleet.manager.drain_ready_updates().await, "batch1 admit");
            assert!(fleet.manager.drain_ready_updates().await, "batch1 chunk");
        }
        if !sent_batch2 && discovery_pages + 1 == expected_discovery && repair_pages == 1 {
            let routes = (BATCH1..BATCH1 + BATCH2)
                .map(|i| route(prefixes(u16::try_from(i).unwrap())[0], OTHER, 230))
                .collect();
            fleet
                .tx
                .try_send(test_routes_received(peer_v4(OTHER), routes))
                .unwrap();
            sent_batch2 = true;
            assert!(fleet.manager.drain_ready_updates().await, "batch2 admit");
            assert!(fleet.manager.drain_ready_updates().await, "batch2 chunk");
        }
        if !timer_checked && discovery_pages >= 2 {
            let due = fleet
                .manager
                .next_refresh_deadline()
                .expect("armed refresh timer");
            tokio::time::advance(due - tokio::time::Instant::now()).await;
            fleet.manager.service_deadline = Some(tokio::time::Instant::now());
            let _ = fleet.manager.offer_paced_service();
            assert!(
                fleet.manager.next_refresh_deadline().is_none(),
                "due refresh timer did not fire before unsealed commit"
            );
            assert!(
                fleet.manager.accepted_reload_build(),
                "timer fired after the build ended"
            );
            timer_checked = true;
            fleet.manager.service_deadline =
                Some(tokio::time::Instant::now() + Duration::from_secs(60));
        }
        if !read_checked && discovery_pages >= 1 {
            fleet.manager.drain_general_queries_if_unfenced();
            assert!(
                read_rx.try_recv().is_err(),
                "general read was served during the accepted reload"
            );
            read_checked = true;
        }

        let before = REGISTRATION_VISITS.get();
        fleet.manager.advance_first_group_build();
        let after = REGISTRATION_VISITS.get();
        let buckets_delta = after.0 - before.0;
        let repair_delta = after.1 - before.1;
        assert!(
            buckets_delta == 0 || repair_delta == 0,
            "build page mixed discovery and repairs: {buckets_delta}/{repair_delta}"
        );
        if buckets_delta > 0 {
            discovery_pages += 1;
        }
        if repair_delta > 0 {
            repair_pages += 1;
            repair_keys += repair_delta;
        }
        if buckets_delta + repair_delta > 0 {
            total_build_pages += 1;
            max_build_page = max_build_page.max(buckets_delta + repair_delta);
        }
        if !late_queued
            && fleet.manager.accepted_reload_build()
            && fleet.manager.loc_rib.registration_discovery_finished()
        {
            fleet
                .tx
                .try_send(test_routes_received(
                    peer_v4(OTHER),
                    vec![route(late_prefix, OTHER, 140)],
                ))
                .unwrap();
            fleet
                .tx
                .try_send(RibUpdate::PeerDown {
                    peer: peer_v4(EXTRA),
                    session_id: 0,
                })
                .unwrap();
            late_queued = true;
            assert!(fleet.manager.loc_rib.get(&late_prefix).is_none());
            assert!(fleet.manager.current_session_id(peer_v4(EXTRA)).is_some());
        }
    }

    assert!(
        late_queued,
        "discovery never finished with a pending repair"
    );
    assert!(timer_checked);
    assert!(read_checked);
    assert!(reply.received(), "accepted reload did not acknowledge");
    assert!(!fleet.manager.accepted_reload_build());
    assert_eq!(
        discovery_pages, expected_discovery,
        "K={members} rows={rows} discovery pages for {buckets} buckets"
    );
    assert_eq!(repair_pages, 3, "K={members} rows={rows} repair pages");
    assert_eq!(
        repair_keys,
        BATCH1 + BATCH2,
        "K={members} rows={rows} repair keys"
    );
    assert_eq!(
        total_build_pages,
        expected_discovery + repair_pages,
        "K={members} rows={rows} build pages"
    );
    assert!(
        max_build_page <= PAGE,
        "K={members} rows={rows}: build page did {max_build_page} visits"
    );
    assert!(
        read_rx.try_recv().is_err(),
        "general read was served before commit"
    );
    assert!(fleet.manager.loc_rib.get(&late_prefix).is_none());
    assert!(fleet.manager.current_session_id(peer_v4(EXTRA)).is_some());

    // After commit, drive the general read, queued late input and queued
    // session end through the normal actor loop and record each turn.
    let Fleet {
        mut manager,
        tx,
        feeds: _feeds,
        wire: _wire,
        last_deltas: _last_deltas,
    } = fleet;
    POST_JOB_TURNS.with(|turns| turns.borrow_mut().clear());
    manager.actor_turn_check = Some(observe_post_job_turns);
    drop(tx);
    drop(general_tx);
    let end = Box::pin(manager.run_actor()).await;
    assert!(
        read_rx.try_recv().is_ok(),
        "general read was not served after commit"
    );
    let turns = POST_JOB_TURNS.with(|turns| std::mem::take(&mut *turns.borrow_mut()));
    let first_late = turns
        .iter()
        .position(|(_, late_some, _)| *late_some)
        .expect("late input was lost");
    assert!(
        turns[first_late].0,
        "general read was not served before late input"
    );
    assert!(
        turns[first_late].2,
        "late input overtook the queued session event"
    );
    let first_session_gone = turns
        .iter()
        .position(|(_, _, session_some)| !session_some)
        .expect("session event was lost");
    assert!(
        first_session_gone >= first_late,
        "session event overtook the queued late input"
    );
    for i in 0..u16::try_from(BATCH1 + BATCH2).unwrap() {
        let prefix = prefixes(i)[0];
        let row = end.loc_rib.get(&prefix).expect("steady input was lost");
        assert_eq!(
            (row.peer, row.local_pref()),
            (peer_v4(OTHER), 230),
            "K={members} rows={rows} prefix {prefix}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn accepted_reload_pages_match_bucket_formula_and_hold_work() {
    for members in [8_u8, 32] {
        for rows in [2_048_u16, 4_096] {
            run_case(members, rows).await;
        }
    }
}
