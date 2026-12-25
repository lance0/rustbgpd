//! A pass of a cohort's scan reads the group table in prefix order, then,
//! while a member needs them, the Loc-RIB keys that have no row there. The
//! members hold the table and the denials of a one-turn join, wherever in the
//! pass they joined and whatever changed meanwhile, and nobody falls back.
use std::collections::BTreeSet;

use rustbgpd_wire::COMMUNITY_NO_ADVERTISE;

use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::tests::cursor_presize::prefix_dataset;

const PAGE: usize = 64;
const SMALL: usize = 5 * PAGE;

/// Every fifth prefix of a table of [`SMALL`] rows.
fn fifths() -> BTreeSet<Prefix> {
    (0..u16::try_from(SMALL).unwrap())
        .step_by(5)
        .map(|index| prefixes(index)[0])
        .collect()
}

/// The denials a member is recorded to have: prefix and source.
fn denials(manager: &RibManager, n: u8) -> BTreeSet<(Prefix, PeerId)> {
    manager
        .policy_filtered_routes
        .get(&receiver(n))
        .into_iter()
        .flat_map(|history| history.values())
        .flat_map(crate::manager::PolicyFilteredBucket::iter)
        .map(|key| (key.prefix, key.source_peer))
        .collect()
}

fn sourced(prefixes: impl IntoIterator<Item = Prefix>) -> BTreeSet<(Prefix, PeerId)> {
    let source = peer_v4(SOURCE);
    prefixes.into_iter().map(|key| (key, source)).collect()
}

fn no_advertise(prefix: Prefix, source: Ipv4Addr, pref: u32) -> Route {
    let mut row = route(prefix, source, pref);
    AttrSet::edit(&mut row.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![COMMUNITY_NO_ADVERTISE]));
    });
    row
}

fn announce(manager: &mut RibManager, source: Ipv4Addr, rows: Vec<Route>) {
    manager.handle_update(test_routes_received(peer_v4(source), rows));
    drain_route_chunks(manager);
}

/// Publish `blocked` as the dataset's content and settle `members` with it.
fn block(
    manager: &mut RibManager,
    handle: &Arc<DatasetHandle>,
    blocked: impl IntoIterator<Item = Prefix>,
    members: &[u8],
) {
    let prior = handle.pin();
    if handle.refresh(prefix_dataset(blocked)).is_none() {
        return;
    }
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: members.iter().map(|n| receiver(*n)).collect(),
        swaps: Some(vec![crate::update::DatasetSwap {
            handle: Arc::clone(handle),
            prior,
        }]),
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(()));
}

// Tables that end around a page boundary. Every route goes out once, before
// the one End-of-RIB.
#[test]
fn tables_at_the_edges_of_a_page_go_out_once() {
    for rows in [3 * PAGE - 1, 3 * PAGE, 3 * PAGE + 1, 4 * PAGE] {
        // Nothing is denied, or every third route.
        for deny in [false, true] {
            TEST_PAGE_ROWS.set(PAGE);
            let (handle, policy) = blocked_policy();
            let blocked: Vec<_> = (0..u16::try_from(rows).unwrap())
                .filter(|index| deny && index % 3 == 1)
                .map(|index| prefixes(index)[0])
                .collect();
            handle.refresh(prefix_dataset(blocked.iter().copied()));
            let (mut published, mut riders) = published_under(rows, None, &policy);
            run(&mut published.manager, &mut riders, &[], complete);
            let mut expected = table_from(SOURCE, rows);
            expected.retain(|key, _| !blocked.contains(key));
            assert_eq!(riders[0].rows.len(), expected.len(), "{rows} {deny}");
            assert_eq!(riders[0].table, expected, "{rows} {deny}");
            assert_eq!(denials(&published.manager, 1), sourced(blocked));
            crate::manager::tests::assert_paced_fallbacks(&published.manager.metrics, &[]);
        }
    }
}

// Rider 2 joins in the table part of a pass and rider 3 among the buckets.
// Each owes itself the rest of that part, and the other part whole.
#[test]
fn denied_keys_reach_riders_that_join_in_either_part_of_a_pass() {
    TEST_PAGE_ROWS.set(PAGE);
    let blocked = fifths();
    let all_but_one = |keep: Prefix| {
        let keys = (0..u16::try_from(SMALL).unwrap()).map(|index| prefixes(index)[0]);
        keys.filter(|key| *key != keep).collect::<BTreeSet<_>>()
    };
    // The second table is one row, and nearly every page comes back empty.
    for blocked in [blocked, all_but_one(prefixes(7)[0])] {
        let (handle, policy) = blocked_policy();
        handle
            .refresh(prefix_dataset(blocked.iter().copied()))
            .unwrap();
        let (published, mut riders) = published_under(SMALL, None, &policy);
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published;
        let start = buckets();
        run(&mut manager, &mut riders, &[], |_, riders| {
            !riders[0].table.is_empty()
        });
        if SMALL - blocked.len() > PAGE {
            assert_eq!(buckets(), start, "rider 2 joins in the table part");
        }
        riders.push(Rider::new(2, policy_client(&mut manager, 2, None, &policy)));
        run(&mut manager, &mut riders, &[], |_, _| buckets() > start);
        assert_eq!(riders[0].markers, 0, "rider 3 joins among the buckets");
        riders.push(Rider::new(3, policy_client(&mut manager, 3, None, &policy)));
        run(&mut manager, &mut riders, &[], complete);
        let mut expected = table_from(SOURCE, SMALL);
        expected.retain(|key, _| !blocked.contains(key));
        for rider in &riders {
            assert!(rider.table == expected, "rider {}", rider.n);
            assert_eq!(rider.rows.len(), expected.len(), "rider {}", rider.n);
            let denied = denials(&manager, rider.n);
            assert!(
                denied == sourced(blocked.iter().copied()),
                "rider {}: {} denials",
                rider.n,
                denied.len()
            );
        }
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
    }
}

// Table rows and Loc-RIB buckets read per cohort stay flat as it grows, also
// when every member has denials to publish.
#[test]
fn a_cohort_reads_the_denied_keys_once_whatever_its_size() {
    TEST_PAGE_ROWS.set(PAGE);
    let mut read = Vec::new();
    for joiners in [8, 32] {
        let blocked = fifths();
        let (handle, policy) = blocked_policy();
        handle
            .refresh(prefix_dataset(blocked.iter().copied()))
            .unwrap();
        let (published, mut riders) = published_under(SMALL, None, &policy);
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published;
        let rows = || work("initial_member_replay_visits") - work("initial_member_proof_walk_rows");
        let before = [rows(), buckets()];
        for n in 2..=joiners {
            riders.push(Rider::new(n, policy_client(&mut manager, n, None, &policy)));
        }
        settle(&mut manager);
        run(&mut manager, &mut riders, &[], complete);
        for rider in &riders {
            assert_eq!(rider.table.len(), SMALL - blocked.len());
            assert_eq!(denials(&manager, rider.n).len(), blocked.len());
        }
        read.push([rows() - before[0], buckets() - before[1]]);
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
    }
    eprintln!("[units, buckets] read at 8 and 32 riders: {read:?}");
    for (small, large) in read[0].iter().zip(read[1]) {
        assert!(large <= small + small / 4, "{read:?}");
    }
}

// The group's only denial goes while the cohort still walks its table, after
// the rider enrolled. Nobody needs the buckets any more, so nobody reads them.
#[test]
fn a_denial_lifted_during_the_walk_leaves_the_buckets_out() {
    TEST_PAGE_ROWS.set(PAGE);
    let (handle, policy) = blocked_policy();
    let denied = prefixes(3)[0];
    handle.refresh(prefix_dataset([denied])).unwrap();
    let (published, mut riders) = published_under(SMALL, None, &policy);
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published;
    turn(&mut manager);
    block(&mut manager, &handle, [], &[200, 1]);
    let gid = manager.grouped_member_of(receiver(200)).unwrap();
    assert!(!manager.replay_reconciles_denials(receiver(1), gid));
    let before = buckets();
    run(&mut manager, &mut riders, &[], complete);
    assert_eq!(buckets(), before);
    assert_eq!(riders[0].table, table_from(SOURCE, SMALL));
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

/// Start `rider` over on a scan of its own, once it holds rows.
fn start_over(manager: &mut RibManager, rider: &mut Rider) {
    use crate::manager::initial_member_replay::PacedFallbackCause::ChangeOutsideScan;

    run(manager, std::slice::from_mut(rider), &[], |_, riders| {
        !riders[0].rows.is_empty()
    });
    rider.rows.clear();
    assert!(manager.recover_initial_member_replay(receiver(rider.n), ChangeOutsideScan));
}

// Clients that start over read a few denied keys as a list behind the group's
// table: one more turn for each client, and no pass over the Loc-RIB buckets.
#[test]
fn a_few_denied_routes_cost_a_client_that_starts_over_one_turn() {
    const ROWS: usize = 40 * PAGE + PAGE / 2;
    TEST_PAGE_ROWS.set(PAGE);
    let mut clean = 0;
    for denied in [0, 1, 20] {
        let blocked: Vec<_> = (0..denied).map(|n| prefixes(n * 100 + 7)[0]).collect();
        let (handle, policy) = blocked_policy();
        handle.refresh(prefix_dataset(blocked.iter().copied()));
        let (mut published, mut riders) = published_under(ROWS, None, &policy);
        let manager = &mut published.manager;
        for n in 2..=8 {
            riders.push(Rider::new(n, policy_client(manager, n, None, &policy)));
        }
        for rider in &mut riders {
            start_over(manager, rider);
        }
        let visits = || work("initial_member_replay_visits");
        let read = buckets();
        let (mut turns, mut peak) = (0, 0);
        while !complete(manager, &riders) {
            let before = visits();
            turn(manager);
            turns += 1;
            assert!(turns < 10_000);
            peak = peak.max(visits() - before);
            riders.iter_mut().for_each(Rider::read);
        }
        eprintln!("{denied} denied: {turns} turns");
        assert_eq!(buckets(), read, "{denied} denied");
        assert!(peak <= PAGE, "{denied} denied: {peak}");
        if denied == 0 {
            clean = turns;
        }
        assert!(turns <= clean + riders.len(), "{turns} over {clean}");
        let mut expected = table_from(SOURCE, ROWS);
        expected.retain(|key, _| !blocked.contains(key));
        for rider in &riders {
            assert_eq!(rider.table, expected, "rider {}", rider.n);
            assert_eq!(rider.rows.len(), expected.len(), "rider {}", rider.n);
            let found = denials(manager, rider.n);
            assert_eq!(found, sourced(blocked.iter().copied()));
        }
    }
}

// What is denied changes before each turn of a client that starts over: in
// the table, before, at and behind the list or the buckets, and in the sweep.
#[test]
fn denials_that_change_before_any_turn_reach_a_client_that_starts_over() {
    TEST_PAGE_ROWS.set(PAGE);
    let [low, high] = [3, 200].map(|n| prefixes(n)[0]);
    let few = |keys: &[Prefix]| keys.iter().copied().collect::<BTreeSet<_>>();
    let changes = [
        (few(&[low]), few(&[])),
        (few(&[]), few(&[low])),
        (few(&[]), few(&[high])),
        (few(&[low]), few(&[high])),
        (few(&[high]), few(&[low, high])),
        (few(&[low]), fifths()),
        (fifths(), few(&[high])),
    ];
    for (old, new) in changes {
        let mut at = 0;
        loop {
            let (handle, policy) = blocked_policy();
            handle.refresh(prefix_dataset(old.iter().copied()));
            let (mut published, mut riders) = published_under(SMALL, None, &policy);
            let manager = &mut published.manager;
            start_over(manager, &mut riders[0]);
            for _ in 0..at {
                turn(manager);
                riders[0].read();
            }
            if complete(manager, &riders) {
                break;
            }
            block(manager, &handle, new.iter().copied(), &[200, 1]);
            run(manager, &mut riders, &[], |manager, riders| {
                complete(manager, riders) && !manager.dirty_peers.contains(&receiver(1))
            });
            settle(manager);
            riders[0].read();
            let mut expected = table_from(SOURCE, SMALL);
            expected.retain(|key, _| !new.contains(key));
            let context = format!("{} to {} denied at turn {at}", old.len(), new.len());
            assert_eq!(riders[0].table, expected, "{context}");
            assert_eq!(denials(manager, 1), sourced(new.clone()), "{context}");
            at += 1;
        }
        assert!(at > 2 * SMALL / PAGE, "{at} turns");
    }
}

/// After a client's first page, every round withdraws the lowest page of
/// routes and adds one behind the highest, so the table keeps its size and
/// its end moves as fast as the client's scan. With `anchored`, further
/// routes behind the added ones keep the table's last prefix in place.
/// Returns the round in which the client has its End-of-RIB. Three turns a
/// round carry the withdrawn keys, the added keys and one page of the scan.
fn moving_table(anchored: bool, budget: std::time::Duration) -> u16 {
    let page = u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let rows = 12 * page;
    let Published {
        mut manager,
        tx: _tx,
        mut founder,
        ..
    } = published_with(rows.into());
    manager.flush_poll_budget = budget;
    let anchor: Vec<_> = (0..page)
        .filter(|_| anchored)
        .map(|i| prefixes(u16::MAX - i)[0])
        .collect();
    let held = anchor.iter().map(|key| route(*key, SOURCE, 100)).collect();
    announce(&mut manager, SOURCE, held);
    let mut riders = [Rider::join(&mut manager, 1, 32)];
    run(&mut manager, &mut riders, &[], |_, riders| {
        !riders[0].table.is_empty()
    });
    let rider = &mut riders[0];
    for round in 1..=50 {
        let low = (round - 1) * page;
        let added = (low + rows..low + rows + page)
            .map(|i| route(prefixes(i)[0], SOURCE, 100))
            .collect();
        let mut update = test_routes_received(peer_v4(SOURCE), added);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.extend((low..low + page).map(|i| (prefixes(i)[0], 0)));
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
        while founder.try_recv().is_ok() {}
        for _ in 0..3 {
            turn(&mut manager);
            rider.read();
            if rider.markers == 0 {
                continue;
            }
            // Changes of this round can follow the marker.
            rider.markers = 0;
            for _ in 0..8 {
                turn(&mut manager);
                rider.read();
            }
            assert_eq!(rider.markers, 0, "a second End-of-RIB");
            assert!(!manager.is_initial_member_replay(receiver(1)));
            let expected: HashMap<_, _> = (low + page..low + page + rows)
                .map(|i| prefixes(i)[0])
                .chain(anchor)
                .map(|key| (key, peer_v4(SOURCE)))
                .collect();
            assert!(rider.table == expected, "round {round}");
            crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
            return round;
        }
    }
    panic!("no End-of-RIB while the routes change");
}

// The scan ends whatever the input does. One page of it goes out per round:
// a quarter more rows than the table has and one page, then the buckets, 16
// or, if the Loc-RIB grew meanwhile, 32 pages.
#[test]
fn a_joiner_finishes_while_input_moves_the_end_of_the_table() {
    // No time for a second page in a turn, and time for all of them.
    for budget in [std::time::Duration::ZERO, std::time::Duration::MAX] {
        let rounds = [false, true].map(|anchored| moving_table(anchored, budget));
        eprintln!("End-of-RIB in rounds {rounds:?}");
    }
}

// The group's first denial comes while the cohort still walks its table,
// after the rider enrolled.
#[test]
fn a_denial_during_the_walk_reaches_the_rider() {
    TEST_PAGE_ROWS.set(PAGE);
    let (handle, policy) = blocked_policy();
    let (published, mut riders) = published_under(SMALL, None, &policy);
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published;
    let walked = work("initial_member_proof_walk_rows");
    turn(&mut manager);
    let walked = work("initial_member_proof_walk_rows") - walked;
    assert!((1..SMALL).contains(&walked), "walked {walked}");
    let denied = prefixes(3)[0];
    block(&mut manager, &handle, [denied], &[200, 1]);
    run(&mut manager, &mut riders, &[], complete);
    assert_eq!(riders[0].table.len(), SMALL - 1);
    assert_eq!(denials(&manager, 1), sourced([denied]));
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// A member's denials end with its session, also when it restarts gracefully.
// Meanwhile the denied route is replaced by one that is not the policy's to
// deny, and the group denies nothing. The new session starts without the old
// denial and gets none from the shared scan.
#[test]
fn a_rejoin_starts_without_a_denial_the_group_no_longer_has() {
    TEST_PAGE_ROWS.set(PAGE);
    let (handle, policy) = blocked_policy();
    let denied = prefixes(3)[0];
    handle.refresh(prefix_dataset([denied])).unwrap();
    let (published, mut riders) = published_under(SMALL, None, &policy);
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published;
    run(&mut manager, &mut riders, &[], complete);
    assert_eq!(denials(&manager, 1), sourced([denied]));
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: receiver(1),
        session_id: 1,
        restart_time: 600,
        stale_routes_time: 600,
        gr_families: V4.to_vec(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: Vec::new(),
        llgr_stale_time: 0,
    });
    announce(
        &mut manager,
        SOURCE,
        vec![no_advertise(denied, SOURCE, 100)],
    );
    let gid = manager.grouped_member_of(receiver(200)).unwrap();
    assert!(!manager.group_ribs[&gid].has_policy_filtered_routes());
    assert_eq!(denials(&manager, 1), BTreeSet::new());
    let mut riders = vec![Rider::new(1, policy_client(&mut manager, 1, None, &policy))];
    settle(&mut manager);
    assert!(manager.rides_cohort_scan(receiver(1)));
    run(&mut manager, &mut riders, &[], complete);
    assert_eq!(riders[0].table.len(), SMALL - 1);
    assert_eq!(denials(&manager, 1), BTreeSet::new());
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Gain {
    /// The policy's dataset no longer lists the prefix.
    Dataset,
    /// The best route loses the community that kept it back.
    Best,
    /// A worse route can be sent in place of the best one. Nothing changes
    /// in the Loc-RIB.
    RunnerUp,
}

// Rider A takes the page that a key without a row belongs to. Before rider B
// has had a turn, the table gains the key. The page B then takes was cut
// without it, so only a repair can bring it. With `alone`, A has left and no
// other rider asks for that repair.
fn a_gained_key_reaches_a_waiting_rider(gain: Gain, alone: bool) {
    TEST_PAGE_ROWS.set(PAGE);
    let context = format!("{gain:?} alone={alone}");
    let (handle, policy) = blocked_policy();
    let missing = fifths();
    let best = |key: Prefix| {
        if gain != Gain::Dataset && missing.contains(&key) {
            no_advertise(key, SOURCE, 100)
        } else {
            route(key, SOURCE, 100)
        }
    };
    if gain == Gain::Dataset {
        handle
            .refresh(prefix_dataset(missing.iter().copied()))
            .unwrap();
    }
    let (mut manager, tx, _) = fixture(0);
    let rows = (0..u16::try_from(SMALL).unwrap())
        .map(|index| best(prefixes(index)[0]))
        .collect();
    announce(&mut manager, SOURCE, rows);
    let join = |manager: &mut RibManager, n: u8| {
        if gain == Gain::RunnerUp {
            shaped_client(manager, n, 1 << 12, None, &V4, true)
        } else {
            policy_client(manager, n, None, &policy)
        }
    };
    let mut founder = join(&mut manager, 200);
    settle(&mut manager);
    while founder.try_recv().is_ok() {}
    let gid = manager.grouped_member_of(receiver(200)).unwrap();
    assert_eq!(
        manager.group_ribs[&gid].table.len(),
        SMALL - missing.len(),
        "{context}"
    );
    manager.initial_member_replays.min_routes = Some(1);
    manager.initial_dump_defer_min_routes = 0;
    tx.try_send(test_routes_received(peer_v4(SOURCE), vec![]))
        .unwrap();
    let mut riders = vec![Rider::new(1, join(&mut manager, 1))];
    settle(&mut manager);
    let head = page_ahead_of_a_late_joiner(&mut manager, &mut riders, |manager| {
        Rider::new(2, join(manager, 2))
    });
    let gained = *missing.range(head..).next().unwrap();
    if alone {
        manager.handle_update(RibUpdate::PeerDown {
            peer: receiver(1),
            session_id: 1,
        });
        drain_source_departure(&mut manager);
        riders.remove(0);
    }
    let mut expected = table_from(SOURCE, SMALL);
    expected.retain(|key, _| *key == gained || !missing.contains(key));
    match gain {
        Gain::Dataset => {
            let blocked = missing.iter().copied().filter(|key| *key != gained);
            let members: &[u8] = if alone { &[200, 2] } else { &[200, 1, 2] };
            block(&mut manager, &handle, blocked, members);
        }
        Gain::Best => announce(&mut manager, SOURCE, vec![route(gained, SOURCE, 100)]),
        Gain::RunnerUp => {
            announce(&mut manager, OTHER, vec![route(gained, OTHER, 50)]);
            assert_eq!(manager.loc_rib.get(&gained).unwrap().peer, peer_v4(SOURCE));
            expected.insert(gained, peer_v4(OTHER));
        }
    }
    assert!(
        manager.group_ribs[&gid].table.get(&gained, 0).is_some(),
        "{context}: the table did not gain the key"
    );
    run(&mut manager, &mut riders, &[], complete);
    for rider in &riders {
        assert!(
            rider.table.contains_key(&gained),
            "{context}: rider {} never got the key the table gained",
            rider.n
        );
        assert!(rider.table == expected, "{context}: rider {}", rider.n);
        assert_eq!(rider.rows.len(), expected.len(), "{context}: {}", rider.n);
        if gain == Gain::Dataset {
            let denied = missing.iter().copied().filter(|key| *key != gained);
            assert_eq!(denials(&manager, rider.n), sourced(denied), "{context}");
        }
    }
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

#[test]
fn a_key_the_table_gains_behind_a_page_reaches_a_rider_yet_to_take_it() {
    for gain in [Gain::Dataset, Gain::Best, Gain::RunnerUp] {
        for alone in [false, true] {
            a_gained_key_reaches_a_waiting_rider(gain, alone);
        }
    }
}

/// The rows a client holds as sent: source and attributes.
type Wire = HashMap<Prefix, (PeerId, Vec<PathAttribute>)>;

/// Apply what the client was sent. Returns the envelopes that carry both rows
/// it held before and rows it did not, and whether End-of-RIB came.
fn receive(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Wire) -> (usize, bool) {
    let (mut mixed, mut end) = (0, false);
    while let Ok(update) = rx.try_recv() {
        for (prefix, _) in update.unicast_withdrawals() {
            assert!(wire.remove(prefix).is_some(), "{prefix} was not held");
        }
        let held = update
            .announce
            .iter()
            .filter(|row| wire.contains_key(&row.prefix))
            .count();
        mixed += usize::from(held != 0 && held != update.announce.len());
        for row in update.announce.iter() {
            wire.insert(row.prefix, (row.peer, row.attributes.to_vec()));
        }
        end |= !update.end_of_rib.is_empty();
    }
    (mixed, end)
}

/// A client that leaves the shared scan with the first `pages` pages and
/// repairs scattered through the rest of the table.
fn restarted_after(pages: usize) -> (Published, mpsc::Receiver<OutboundRouteUpdate>, Wire) {
    use crate::manager::initial_member_replay::PacedFallbackCause;

    TEST_PAGE_ROWS.set(PAGE);
    let mut published = published();
    let manager = &mut published.manager;
    let mut rx = rs_client(manager, 1, 1 << 12);
    let mut wire = Wire::new();
    while wire.len() < pages * PAGE {
        turn(manager);
        assert_eq!(receive(&mut rx, &mut wire), (0, false));
    }
    // Both scans run in prefix order. Change the winner at the end of
    // every other remaining page so the client receives those rows early.
    // A limit then drops new rows of a page ahead of a row it holds.
    let repairs: Vec<_> = (pages * PAGE + PAGE - 1..ROWS)
        .step_by(2 * PAGE)
        .map(|i| route(prefixes(u16::try_from(i).unwrap())[0], OTHER, 200))
        .collect();
    let expected = wire.len() + repairs.len();
    announce(manager, OTHER, repairs);
    turn(manager);
    assert_eq!(receive(&mut rx, &mut wire), (0, false));
    assert_eq!(wire.len(), expected, "one page of repairs before rewind");
    assert!(manager.recover_initial_member_replay(receiver(1), PacedFallbackCause::CohortLag));
    (published, rx, wire)
}

/// One turn of the restart. The admitted counts stay the rows the client has.
fn restart_turn(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut Wire,
) -> (usize, bool) {
    turn(manager);
    let received = receive(rx, wire);
    if let Some(counts) = manager.initial_group_admitted_counts(receiver(1)) {
        assert_eq!([counts[0], counts[4]], [wire.len(); 2]);
    }
    received
}

// A page looks each key up once and reserves, counts and admits the rows
// from those positions, whether the client holds all, some or none of them.
#[test]
fn a_restart_looks_each_key_up_once_whatever_the_client_holds() {
    use crate::manager::update_groups::admitted_recovery::KEY_COMPARISONS;

    for pages in [1, 16] {
        let (mut published, mut rx, mut wire) = restarted_after(pages);
        let before = KEY_COMPARISONS.with(std::cell::Cell::get);
        let (mut mixed, mut turns) = (0, 0);
        loop {
            let (more, end) = restart_turn(&mut published.manager, &mut rx, &mut wire);
            mixed += more;
            turns += 1;
            assert!(turns < 10_000, "no End-of-RIB");
            if end {
                break;
            }
        }
        let probes = KEY_COMPARISONS.with(std::cell::Cell::get) - before;
        eprintln!("{pages} pages held: {probes} probes, {mixed} mixed envelopes, {turns} turns");
        assert_eq!(wire.len(), ROWS);
        assert!(mixed > ROWS / PAGE / 4, "FIXTURE: {mixed} mixed envelopes");
        assert!(probes <= 2 * ROWS, "{pages} pages held: {probes} probes");
    }
}

// Rows the client holds change before its own scan starts and during it: new
// attributes, another source, gone. A key the proof has no position for joins
// them. The client ends with the group's table.
#[test]
fn a_restart_sends_the_held_rows_that_changed() {
    let (mut published, mut rx, mut wire) = restarted_after(16);
    let manager = &mut published.manager;
    let gid = manager.grouped_member_of(receiver(1)).unwrap();
    let mut held: Vec<_> = wire.keys().copied().collect();
    held.sort_unstable();
    let mut gained = u16::try_from(ROWS).unwrap();
    let mut change = |manager: &mut RibManager, at: usize| {
        let new = prefixes(gained)[0];
        gained += 1;
        let mut gone = test_routes_received(peer_v4(SOURCE), vec![route(held[at], SOURCE, 200)]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
            unreachable!()
        };
        withdrawn.push((held[at + 1], 0));
        manager.handle_update(gone);
        drain_route_chunks(manager);
        let moved = route(held[at + 2], OTHER, 200);
        announce(manager, OTHER, vec![moved, route(new, OTHER, 100)]);
        [held[at], held[at + 1], held[at + 2], new]
    };
    let mut changed = vec![change(manager, 0)];
    for turns in 0.. {
        assert!(turns < 10_000, "no End-of-RIB");
        if (1..=40).contains(&turns) && turns % 4 == 0 {
            changed.push(change(manager, turns * 8));
        }
        if restart_turn(manager, &mut rx, &mut wire).1 {
            break;
        }
    }
    assert!(changed.len() > 10, "FIXTURE: End-of-RIB before the changes");
    let table = &manager.group_ribs[&gid].table;
    let expected: Wire = table
        .iter()
        .map(|row| (row.prefix, (row.peer, row.attributes.to_vec())))
        .collect();
    assert_eq!([expected.len(), wire.len()], [ROWS; 2]);
    let wrong: Vec<_> = expected
        .iter()
        .filter(|(prefix, row)| wire.get(prefix) != Some(row))
        .collect();
    assert_eq!(wrong, []);
    for [attributes, gone, moved, new] in changed {
        assert_eq!(
            wire[&attributes].1,
            route(attributes, SOURCE, 200).attributes.to_vec()
        );
        assert!(!wire.contains_key(&gone));
        assert_eq!(wire[&moved].0, peer_v4(OTHER));
        assert_eq!(wire[&new].0, peer_v4(OTHER));
    }
}

// An outbound limit with room for a few more rows than the client holds is
// reached in the middle of a page of held and new rows. The held rows stay,
// and exactly the rows that fit join them.
#[test]
fn a_restart_stops_at_the_outbound_limit_inside_a_mixed_page() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    for room in [0, 1, 10] {
        let (mut published, mut rx, mut wire) = restarted_after(16);
        let manager = &mut published.manager;
        let held: BTreeSet<_> = wire.keys().copied().collect();
        let limit = held.len() + room;
        let config = u32::try_from(limit).unwrap();
        let config = limit_config(&[(receiver(1), Some(config), None)], &[]);
        prepare(manager, 1, config).unwrap();
        apply(manager, 1, true).unwrap();
        for turns in 0.. {
            assert!(turns < 10_000, "no End-of-RIB");
            let end = restart_turn(manager, &mut rx, &mut wire).1;
            assert!(wire.len() <= limit);
            if end {
                break;
            }
        }
        assert_eq!(wire.len(), limit);
        assert!(held.iter().all(|key| wire.contains_key(key)));
    }
}

/// A limit is set, moved and removed at every phase of a restart whose pages
/// mix held, changed, unpositioned and new rows. The counts equal the rows on
/// the wire after every turn, and an unlimited client ends with the table.
#[test]
fn a_limit_changes_during_a_restart_with_mixed_pages() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let mut mixed_total = 0;
    for start in 0..24 {
        let (mut published, mut rx, mut wire) = restarted_after(1 + start % 16);
        let manager = &mut published.manager;
        let gid = manager.grouped_member_of(receiver(1)).unwrap();
        let mut gained = u16::try_from(ROWS).unwrap();
        let mut generation = 0;
        let mut limited = false;
        for turns in 0.. {
            assert!(turns < 10_000, "no End-of-RIB");
            if turns % 5 == start % 5 && turns < 60 {
                let held: Vec<_> = wire.keys().copied().collect();
                let new = prefixes(gained)[0];
                gained += 1;
                announce(
                    manager,
                    OTHER,
                    vec![
                        route(held[(turns * 7) % held.len()], OTHER, 200),
                        route(new, OTHER, 100),
                    ],
                );
            }
            if turns % 11 == start % 11 && turns < 80 {
                generation += 1;
                limited = !limited;
                let config = if limited {
                    let cap = u32::try_from(wire.len() + (turns + start) % 30).unwrap();
                    limit_config(&[(receiver(1), Some(cap), None)], &[])
                } else {
                    limit_config(&[], &[])
                };
                if prepare(manager, generation, config).is_ok() {
                    apply(manager, generation, true).unwrap();
                } else {
                    limited = !limited;
                }
            }
            let (mixed, end) = restart_turn(manager, &mut rx, &mut wire);
            mixed_total += mixed;
            if end {
                break;
            }
        }
        let rows = manager.group_ribs[&gid].table.iter().count();
        if limited {
            assert!(wire.len() <= rows);
            continue;
        }
        for _ in 0..200 {
            manager.resync_dirty_peers_bounded();
            turn(manager);
            receive(&mut rx, &mut wire);
        }
        let table = &manager.group_ribs[&gid].table;
        let missing = table
            .iter()
            .filter(|row| !wire.contains_key(&row.prefix))
            .count();
        assert_eq!([missing, wire.len()], [0, rows], "start {start}");
    }
    assert_ne!(mixed_total, 0, "no page mixed held and new rows");
}

mod random;
