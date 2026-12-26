//! Route-server clients rejoining together page their initial tables. None
//! of them receives its whole table inside one physical actor poll.
use std::future::{Future, poll_fn};

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::tests::update_groups::community_chain;

const RS_ASN: u32 = 65_000;
const PAGES: u16 = 8;

#[derive(Debug, Default)]
struct Rejoin {
    // Most rows any one poll delivered, over every joiner.
    peak_rows: usize,
    peak_visits: usize,
    polls: usize,
}

fn rs_client(
    manager: &mut RibManager,
    n: u8,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    client(manager, n, capacity, Some(RS_ASN), &V4)
}

const V4: [(Afi, Safi); 1] = [(Afi::Ipv4, Safi::Unicast)];

fn client(
    manager: &mut RibManager,
    n: u8,
    capacity: usize,
    rs_control_asn: Option<u32>,
    families: &[(Afi, Safi)],
) -> mpsc::Receiver<OutboundRouteUpdate> {
    shaped_client(manager, n, capacity, rs_control_asn, families, false)
}

fn shaped_client(
    manager: &mut RibManager,
    n: u8,
    capacity: usize,
    rs_control_asn: Option<u32>,
    families: &[(Afi, Safi)],
    pcb: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = receiver(n);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn,
    });
    let (out, rx) = mpsc::channel(capacity);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        sendable_families,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = 64_600 + u32::from(n);
    *sendable_families = families.to_vec();
    *per_client_best = pcb;
    manager.handle_update(up);
    rx
}

const ROWS: usize = PAGES as usize * REGISTRATION_PAGE_SIZE;

/// A published single-best group of RS-control clients. Later
/// registrations queue behind actor work, as in a mass rejoin.
struct Published {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    founder: mpsc::Receiver<OutboundRouteUpdate>,
    _dual_founder: Option<mpsc::Receiver<OutboundRouteUpdate>>,
}

fn published() -> Published {
    published_with(ROWS)
}

fn published_with(rows: usize) -> Published {
    published_shape(rows, false)
}

/// With `dual`, the table also carries an IPv6 row per IPv4 row, and a
/// dual-stack RS-control founder publishes a second, twice-as-large group.
fn published_shape(rows: usize, dual: bool) -> Published {
    let (mut manager, tx, _) = fixture(0);
    let table = (0..u16::try_from(rows).unwrap())
        .flat_map(|index| {
            let [v4, v6] = prefixes(index);
            std::iter::once(v4).chain(dual.then_some(v6))
        })
        .map(|prefix| route(prefix, SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), table));
    drain_route_chunks(&mut manager);
    let mut founder = rs_client(&mut manager, 200, 1 << 14);
    settle(&mut manager);
    assert!(manager.grouped_member_of(receiver(200)).is_some());
    while founder.try_recv().is_ok() {}
    let mut dual_founder = dual.then(|| client(&mut manager, 201, 1 << 14, Some(RS_ASN), &DUAL));
    if let Some(rx) = &mut dual_founder {
        settle(&mut manager);
        assert!(manager.grouped_member_of(receiver(201)).is_some());
        while rx.try_recv().is_ok() {}
    }

    manager.initial_member_replays.min_routes = Some(1);
    manager.initial_dump_defer_min_routes = 0;
    // Queued input makes each registration defer to the run loop.
    tx.try_send(test_routes_received(peer_v4(SOURCE), vec![]))
        .unwrap();
    Published {
        manager,
        tx,
        founder,
        _dual_founder: dual_founder,
    }
}

/// Leave the proof budget room for `tables` paced tables: each a mask, its
/// keys and their bucket index, plus header slack below half a table.
fn limit_proof_budget(manager: &mut RibManager, tables: usize) {
    use crate::manager::update_groups::admitted_recovery::Key;

    let table = ROWS * (size_of::<Key>() + 6 * size_of::<u32>() / 4) + ROWS / 8 + 1024;
    let ledger = &mut manager.pending_group_admitted;
    ledger.set_test_daemon_limit(ledger.bytes() + tables * table + table / 2);
}

async fn rejoin(joiners: u8) -> Rejoin {
    Box::pin(rejoin_within(joiners, None)).await
}

/// [`rejoin`] with the proof budget room for `replays` paced tables.
async fn rejoin_within(joiners: u8, replays: Option<usize>) -> Rejoin {
    let Published {
        mut manager,
        tx,
        founder: _founder,
        ..
    } = published();
    if let Some(replays) = replays {
        limit_proof_budget(&mut manager, replays);
    }
    let clients: Vec<_> = (1..=joiners)
        .map(|n| (rs_client(&mut manager, n, 1 << 12), &V4[..]))
        .collect();
    assert_eq!(
        manager.pending_initial_registrations.len(),
        usize::from(joiners)
    );
    Box::pin(drive(manager, tx, clients)).await
}

type RejoiningClient = (mpsc::Receiver<OutboundRouteUpdate>, &'static [(Afi, Safi)]);

/// Run the actor until each client holds its rows and End-of-RIB markers,
/// then close its input. Bound both the polls and the wait for a wakeup.
async fn drive(
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    mut clients: Vec<RejoiningClient>,
) -> Rejoin {
    const MAX_POLLS: usize = 1_000_000;
    let visits = || {
        crate::manager::slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0)
    };
    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    let mut work = Rejoin::default();
    let mut seen = vec![HashSet::new(); clients.len()];
    let mut markers = vec![Vec::new(); clients.len()];
    let mut total_polls = 0;
    let run = poll_fn(|cx| {
        total_polls += 1;
        assert!(total_polls < MAX_POLLS, "rejoin stalled: {work:?}");
        let before = visits();
        let result = actor.as_mut().poll(cx);
        work.peak_visits = work.peak_visits.max(visits() - before);
        let mut delivered = 0;
        for (index, (rx, ..)) in clients.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv() {
                delivered += update.announce.len();
                for row in update.announce.iter() {
                    let family = match row.prefix {
                        Prefix::V4(_) => DUAL[0],
                        Prefix::V6(_) => DUAL[1],
                    };
                    assert!(!markers[index].contains(&family), "route after End-of-RIB");
                    assert_eq!(row.peer, peer_v4(SOURCE));
                    assert_eq!(row.local_pref(), 100);
                    assert!(
                        seen[index].insert(row.prefix),
                        "joiner {index}: duplicate row"
                    );
                }
                assert!(update.unicast_withdrawals().next().is_none());
                markers[index].extend(update.end_of_rib.iter().copied());
            }
        }
        work.peak_rows = work.peak_rows.max(delivered);
        work.polls += usize::from(delivered > 0);
        let done = clients
            .iter()
            .zip(&markers)
            .all(|((_, expected), ends)| ends.len() >= expected.len());
        if done && tx.take().is_some() {
            cx.waker().wake_by_ref();
        }
        result
    });
    tokio::time::timeout(std::time::Duration::from_secs(120), run)
        .await
        .expect("rejoin stalled without a wakeup");
    for (index, (_, expected)) in clients.iter().enumerate() {
        let rows = expected.iter().filter(|f| f.1 == Safi::Unicast).count() * ROWS;
        assert_eq!(seen[index].len(), rows, "joiner {index}");
        assert_eq!(markers[index].len(), expected.len(), "joiner {index}");
        for afi_safi in *expected {
            assert!(markers[index].contains(afi_safi), "joiner {index}");
            if afi_safi.1 != Safi::Unicast {
                continue;
            }
            let family = usize::from(afi_safi.0 == Afi::Ipv6);
            for n in 0..u16::try_from(ROWS).unwrap() {
                assert!(seen[index].contains(&prefixes(n)[family]), "joiner {index}");
            }
        }
    }
    work
}

// Each joiner's table goes out one page at a time, interleaved across the
// cohort, so the longest poll stays one page however many clients rejoin.
// A cohort replayed in one turn delivers every joiner's whole table at once.
#[tokio::test]
async fn rs_control_rejoin_cohort_pages_every_initial_table() {
    for joiners in [8, 32] {
        let work = Box::pin(rejoin(joiners)).await;
        eprintln!("joiners={joiners}: {work:?}");
        assert!(
            work.peak_rows <= REGISTRATION_PAGE_SIZE,
            "joiners={joiners}: {work:?}"
        );
        assert!(
            work.peak_visits <= REGISTRATION_PAGE_SIZE,
            "joiners={joiners}: {work:?}"
        );
        assert!(
            work.polls >= usize::from(joiners) * usize::from(PAGES),
            "joiners={joiners}: {work:?}"
        );
    }
}

const MIXED: [(Afi, Safi); 2] = [V4[0], (Afi::Ipv4, Safi::FlowSpec)];
const VPN_V4: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpecVpn);
const VPN_V6: (Afi, Safi) = (Afi::Ipv6, Safi::FlowSpecVpn);

fn insert_first_rule(manager: &mut RibManager) {
    manager.handle_update(other_route_input(|update| {
        let RibUpdate::RoutesReceived {
            flowspec_announced, ..
        } = update
        else {
            unreachable!()
        };
        flowspec_announced.push(crate::test_support::make_flowspec_route(OTHER));
    }));
    drain_route_chunks(manager);
    assert_eq!(manager.loc_rib.flowspec_len(), 1);
}

#[tokio::test]
async fn empty_flowspec_rejoin_keeps_one_page_per_poll() {
    const VPN: [(Afi, Safi); 2] = [V4[0], VPN_V4];
    const DUAL_VPN: [(Afi, Safi); 3] = [DUAL[0], DUAL[1], VPN_V6];
    for families in [&MIXED[..], &VPN[..], &DUAL_VPN[..]] {
        let dual = families.contains(&DUAL[1]);
        for k in [8, 32] {
            let Published {
                mut manager,
                tx,
                founder: _founder,
                _dual_founder,
            } = published_shape(ROWS, dual);
            let clients = (1..=k)
                .map(|n| (client(&mut manager, n, 64, None, families), families))
                .collect();
            let work = Box::pin(drive(manager, tx, clients)).await;
            assert!(
                work.peak_rows <= REGISTRATION_PAGE_SIZE,
                "{families:?} K={k}: {work:?}"
            );
            assert!(
                work.peak_visits <= REGISTRATION_PAGE_SIZE,
                "{families:?} K={k}: {work:?}"
            );
            let pages = usize::from(PAGES) * if dual { 2 } else { 1 };
            assert!(work.polls >= usize::from(k) * pages);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn first_flowspec_rule_at_registration_or_mid_replay_precedes_its_marker() {
    for family in [MIXED[1], VPN_V4, VPN_V6] {
        check_first_rule_order(family);
    }
}

fn check_first_rule_order(family: (Afi, Safi)) {
    use crate::manager::tests::vpn_flowspec::{RD_A, local_port_rule};

    let families = [V4[0], family];
    for (before, capacity) in [(true, 64), (false, 64), (false, 1)] {
        let Published {
            mut manager,
            tx: _tx,
            founder: _founder,
            ..
        } = published();
        let mut rx = client(&mut manager, 1, capacity, None, &families);
        let peer = receiver(1);
        if !before {
            settle(&mut manager);
            assert!(manager.is_initial_member_replay(peer));
            for _ in 0..32 {
                if !rx.is_empty() {
                    break;
                }
                manager.advance_pending_initial_registration();
            }
            assert!(!rx.is_empty() && manager.is_initial_member_replay(peer));
        }
        let key = if family.1 == Safi::FlowSpecVpn {
            // VPN rules originate locally; received SAFI 134 is discarded.
            let rule = local_port_rule(family.0, Some(RD_A), 777);
            let key = rule.selection_key();
            let (reply, mut result) = oneshot::channel();
            manager.handle_inject_flowspec(rule, reply);
            result.try_recv().unwrap().unwrap();
            key
        } else {
            insert_first_rule(&mut manager);
            make_flowspec_route(OTHER).selection_key()
        };
        if before {
            settle(&mut manager);
        } else {
            assert_eq!(manager.owes(peer, family), capacity == 1);
        }
        assert!(manager.is_initial_member_replay(peer));
        let mut seen = HashSet::new();
        let mut rules = 0;
        let mut ends = HashSet::new();
        for _ in 0..128 {
            while let Ok(update) = rx.try_recv() {
                for route in update.announce.iter() {
                    assert!(!ends.contains(&V4[0]));
                    assert!(seen.insert(route.prefix));
                }
                for announced in &update.flowspec_announce {
                    assert!(!ends.contains(&family));
                    assert_eq!(announced.selection_key(), key);
                    rules += 1;
                }
                for family in update.end_of_rib {
                    assert!(ends.insert(family));
                }
            }
            if ends.len() == 2 {
                break;
            }
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
            manager.resync_dirty_peers_bounded();
            manager.retry_eor_markers_bounded();
        }
        assert_eq!(ends, HashSet::from(families));
        assert_eq!((seen.len(), rules), (ROWS, 1));
        assert!(manager.adj_ribs_out[&peer].get_flowspec(&key).is_some());
        assert!(!manager.owes(peer, family));
        assert!(!manager.dirty_peers.contains(&peer));
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_replay_preserves_private_withdrawals_and_forced_refresh() {
    for force in [false, true] {
        let Published {
            mut manager,
            tx: _tx,
            founder: _founder,
            ..
        } = published();
        let peer = receiver(1);
        let mut rx = client(&mut manager, 1, 64, None, &MIXED);
        settle(&mut manager);
        let key = crate::test_support::make_flowspec_route(OTHER).selection_key();
        insert_first_rule(&mut manager);
        assert!(manager.is_initial_member_replay(peer));
        assert_eq!(
            rx.try_recv().unwrap().flowspec_announce[0].selection_key(),
            key
        );
        assert!(manager.adj_ribs_out[&peer].get_flowspec(&key).is_some());

        if force {
            // Transport adds GSHUT after export, so the RIB must resend even
            // an unchanged rule that arrived after registration.
            let (reply, result) = oneshot::channel();
            manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            });
            result.await.unwrap().unwrap();
        } else {
            manager.handle_update(other_route_input(|update| {
                let RibUpdate::RoutesReceived {
                    flowspec_withdrawn, ..
                } = update
                else {
                    unreachable!()
                };
                flowspec_withdrawn.push(key.clone());
            }));
            drain_route_chunks(&mut manager);
        }
        let mut changes = Vec::new();
        let mut ends = HashSet::new();
        for _ in 0..128 {
            while let Ok(update) = rx.try_recv() {
                for row in update.flowspec_announce {
                    assert!(!ends.contains(&MIXED[1]));
                    changes.push((true, row.selection_key()));
                }
                for row in update.flowspec_withdraw {
                    assert!(!ends.contains(&MIXED[1]));
                    changes.push((false, row));
                }
                for family in update.end_of_rib {
                    assert!(ends.insert(family));
                }
            }
            if ends.len() == 2 {
                break;
            }
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
            manager.resync_dirty_peers_bounded();
            manager.retry_eor_markers_bounded();
        }
        assert_eq!(ends, HashSet::from(MIXED));
        assert_eq!(
            manager.adj_ribs_out[&peer].get_flowspec(&key).is_some(),
            force
        );
        assert_eq!(changes, [(force, key)]);
    }
}

/// Advance registrations until every queued one waits or none is left.
fn settle(manager: &mut RibManager) {
    for _ in 0..100_000 {
        if !manager.registration_runnable() {
            return;
        }
        manager.advance_pending_initial_registration();
    }
    panic!("registrations never settled");
}

/// Hold every replay slot with joiners whose one-page writers park them.
fn fill_replay_slots(manager: &mut RibManager) -> Vec<mpsc::Receiver<OutboundRouteUpdate>> {
    use crate::manager::peer_lifecycle::MAX_JOIN_COHORT;

    let cap = u8::try_from(MAX_JOIN_COHORT).unwrap();
    let parked: Vec<_> = (1..=cap).map(|n| rs_client(manager, n, 1)).collect();
    settle(manager);
    assert!((1..=cap).all(|n| manager.is_initial_member_replay(receiver(n))));
    parked
}

/// Close the parked writers and service their replays until each has ended.
fn release(manager: &mut RibManager, parked: &mut Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let peers = 1..=u8::try_from(parked.len()).unwrap();
    parked.clear();
    for _ in 0..100_000 {
        if !peers
            .clone()
            .any(|n| manager.is_initial_member_replay(receiver(n)))
        {
            return;
        }
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
    }
    panic!("parked replays never ended");
}

/// Advance until each receiver holds `rows` rows and `markers` End-of-RIB,
/// returning the most rows one turn delivered and whether each was paced.
fn advance_until_complete(
    manager: &mut RibManager,
    clients: &mut [(u8, mpsc::Receiver<OutboundRouteUpdate>)],
    rows: usize,
    markers: usize,
) -> (usize, Vec<bool>) {
    advance_until_complete_with(manager, clients, rows, markers, |_| {})
}

/// [`advance_until_complete`], checking every announced row.
fn advance_until_complete_with(
    manager: &mut RibManager,
    clients: &mut [(u8, mpsc::Receiver<OutboundRouteUpdate>)],
    rows: usize,
    markers: usize,
    mut check: impl FnMut(&Route),
) -> (usize, Vec<bool>) {
    let mut seen = vec![HashSet::new(); clients.len()];
    let mut ends = vec![0; clients.len()];
    let mut paced = vec![false; clients.len()];
    let mut peak = 0;
    for _ in 0..100_000 {
        if ends.iter().all(|&count| count == markers) {
            break;
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        let mut delivered = 0;
        for (index, (n, rx)) in clients.iter_mut().enumerate() {
            paced[index] |= manager.is_initial_member_replay(receiver(*n));
            while let Ok(update) = rx.try_recv() {
                delivered += update.announce.len();
                for row in update.announce.iter() {
                    check(row);
                    assert!(seen[index].insert(row.prefix), "joiner {n}: duplicate row");
                }
                ends[index] += update.end_of_rib.len();
            }
        }
        peak = peak.max(delivered);
    }
    for (index, (n, _)) in clients.iter().enumerate() {
        assert_eq!(
            (seen[index].len(), ends[index]),
            (rows, markers),
            "joiner {n}"
        );
    }
    (peak, paced)
}

// With every paced replay slot taken, a later joiner waits in the queue
// rather than sending its whole table in one turn. A replay's end makes the
// queue runnable again, and the run loop then pages each waiter's table.
#[tokio::test]
async fn joiners_past_the_replay_cap_wait_for_a_slot() {
    let Published {
        mut manager, tx, ..
    } = published();
    let mut parked = fill_replay_slots(&mut manager);
    let first = u8::try_from(parked.len()).unwrap() + 1;
    let mut late: Vec<_> = (first..first + 8)
        .map(|n| (n, rs_client(&mut manager, n, 1 << 12)))
        .collect();
    for _ in 0..1_000 {
        manager.advance_pending_initial_registration();
    }
    // Nothing advances while the slots stay held, and nothing spins.
    assert!(!manager.registration_runnable());
    for (n, rx) in &mut late {
        assert!(rx.try_recv().is_err(), "joiner {n} sent while waiting");
        assert!(!manager.is_initial_member_replay(receiver(*n)));
    }

    release(&mut manager, &mut parked);
    assert!(
        manager.registration_runnable(),
        "a freed slot left the waiters asleep"
    );
    let clients = late.into_iter().map(|(_, rx)| (rx, &V4[..])).collect();
    let work = Box::pin(drive(manager, tx, clients)).await;
    assert!(work.peak_rows <= REGISTRATION_PAGE_SIZE, "{work:?}");
}

// A founder whose cold group builds while every replay slot is taken still
// waits once its table is published, then pages it when a slot frees.
#[test]
fn a_cold_group_founder_at_the_replay_cap_waits_for_a_slot() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut parked = fill_replay_slots(&mut manager);
    let groups = manager.group_ribs.len();
    // A plain dual-stack client keys a group of its own.
    let n = 100;
    let mut founder = [(n, client(&mut manager, n, 1 << 12, None, &DUAL))];
    for _ in 0..10_000 {
        manager.advance_pending_initial_registration();
    }
    assert_eq!(manager.group_ribs.len(), groups + 1, "the build published");
    assert!(
        founder[0].1.try_recv().is_err(),
        "the founder sent while waiting"
    );
    assert!(manager.pending_initial_registrations.contains(&receiver(n)));

    release(&mut manager, &mut parked);
    let (peak, paced) = advance_until_complete(&mut manager, &mut founder, ROWS, 2);
    assert!(paced[0], "the founder was not paced");
    assert!(peak <= REGISTRATION_PAGE_SIZE, "one turn sent {peak} rows");
}

#[test]
fn a_refused_writers_table_waits_for_a_replay_slot_but_not_a_departed_founder() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mover = receiver(150);
    let (out, rx) = mpsc::channel(32);
    let mut up = test_peer_up(mover, 1, out);
    let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = DUAL.to_vec();
    *export_policy = Some(community_chain(REGROUP_TAG));
    manager.handle_update(up);
    let mut installed = [(150, rx)];
    advance_until_complete(&mut manager, &mut installed, ROWS, 2);
    let _parked = fill_replay_slots(&mut manager);
    let peer = receiver(100);
    let founder = client(&mut manager, 100, 32, None, &DUAL);
    manager.advance_busy_first_group(&mut 0);
    // Remove the fixture's empty queue filler before sealing the writer.
    manager
        .try_recv_primary()
        .expect("defer-registration input");
    refuse_policy_clear(&mut manager, mover);
    let gid = manager.pending_replay_rows(peer).1.expect("published");
    settle(&mut manager);
    assert!(manager.first_group_slot_available());
    assert_eq!(manager.group_ribs[&gid].table.len(), ROWS);
    assert!(founder.is_empty());

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 1,
    });
    settle(&mut manager);
    assert!(!manager.group_ribs.contains_key(&gid));
    assert!(manager.optional_destination_retirement_active());
}

// A founder that leaves while it waits leaves no member and no waiter for
// its published table, which retires rather than stays staged.
#[test]
fn a_waiting_founders_group_retires_when_it_leaves() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let _parked = fill_replay_slots(&mut manager);
    let groups = manager.group_ribs.len();
    let n = 100;
    let _founder = client(&mut manager, n, 1 << 12, None, &DUAL);
    for _ in 0..10_000 {
        manager.advance_pending_initial_registration();
    }
    assert_eq!(manager.group_ribs.len(), groups + 1, "the build published");

    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(n),
        session_id: 1,
    });
    for _ in 0..10_000 {
        if manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        } else if manager.group_ribs.len() == groups {
            break;
        } else {
            manager.advance_pending_initial_registration();
        }
    }
    assert_eq!(
        manager.group_ribs.len(),
        groups,
        "the unclaimed table stayed"
    );
    assert!(!manager.optional_destination_retirement_active());
}

// Both cold founders publish before a replay slot frees. The second
// departure removes the last waiter while the first table is retiring.
#[test]
fn unclaimed_founders_retire_in_pages_even_with_steady_input() {
    for parked_joiner in [false, true] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let _parked = fill_replay_slots(&mut manager);
        let groups = manager.group_ribs.len();
        let _first = client(&mut manager, 100, 1 << 12, None, &DUAL);
        let _second = shaped_client(&mut manager, 101, 1 << 12, None, &DUAL, true);
        let _other = parked_joiner.then(|| rs_client(&mut manager, 102, 1 << 12));
        settle(&mut manager);
        assert_eq!(manager.group_ribs.len(), groups + 2);
        for n in [100, 101] {
            manager.handle_update(RibUpdate::PeerDown {
                peer: receiver(n),
                session_id: 1,
            });
            settle(&mut manager);
            assert!(manager.optional_destination_retirement_active());
        }
        assert_eq!(
            manager.pending_initial_registrations.len(),
            usize::from(parked_joiner)
        );
        let mut search = 0;
        let mut retired = 0;
        for _ in 0..256 {
            if manager.optional_destination_retirement_active() {
                let work = manager.advance_optional_destination_retirement();
                assert!(work <= REGISTRATION_PAGE_SIZE);
                retired += work;
            } else if manager.registration_runnable() {
                manager.advance_busy_first_group(&mut search);
            } else {
                break;
            }
        }
        assert_eq!(manager.group_ribs.len(), groups);
        assert!(retired >= 2 * ROWS);
        assert!(!manager.optional_destination_retirement_active());
        assert!(!manager.registration_runnable());
    }
}

/// While input stays queued only busy turns run, and they leave the departed
/// client's entry in the queue. They still find the table it left unused.
#[test]
fn an_unclaimed_founders_group_retires_on_busy_turns_alone() {
    for (parked_joiner, leaves) in [(false, true), (true, true), (false, false), (true, false)] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let _parked = fill_replay_slots(&mut manager);
        let _founder = client(&mut manager, 100, 1 << 12, None, &DUAL);
        let _other = parked_joiner.then(|| rs_client(&mut manager, 102, 1 << 12));
        settle(&mut manager);
        let peer = receiver(100);
        let gid = manager.pending_replay_rows(peer).1.expect("published");
        let mut search = 0;
        let mut busy_turns = |manager: &mut RibManager| {
            for _ in 0..64 {
                if manager.optional_destination_retirement_active() {
                    manager.advance_optional_destination_retirement();
                } else if manager.registration_runnable() || manager.first_group_build.is_some() {
                    manager.advance_busy_first_group(&mut search);
                }
            }
        };
        busy_turns(&mut manager);
        assert!(manager.group_ribs.contains_key(&gid), "retired a claim");
        manager.handle_update(if leaves {
            RibUpdate::PeerDown {
                peer,
                session_id: 1,
            }
        } else {
            RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id: 1,
                export_policy: Some(community_chain(77)),
            }
        });
        busy_turns(&mut manager);
        assert!(
            !manager.group_ribs.contains_key(&gid),
            "joiner {parked_joiner} leaves {leaves}: the unused table stayed"
        );
        settle(&mut manager);
        assert!(!manager.registration_runnable());
        assert_eq!(manager.pending_replay_rows(peer).1.is_some(), !leaves);
    }
}

/// With every replay slot held, register client `n` and advance until it
/// holds the IPv4 table: it must not wait for a slot.
fn sends_without_waiting(manager: &mut RibManager, n: u8, rx: mpsc::Receiver<OutboundRouteUpdate>) {
    let mut joiner = [(n, rx)];
    let (_, paced) = advance_until_complete(manager, &mut joiner, ROWS, 1);
    assert!(!paced[0], "joiner {n} was paced");
    assert!(
        manager.is_initial_member_replay(receiver(1)),
        "the slots were released"
    );
}

// A paced join counts no fallback, and neither does a join whose table is
// below the pacing threshold, which is one turn by design. The published
// group's founder joined below the default threshold too.
#[test]
fn a_paced_join_and_a_join_below_the_threshold_count_no_fallback() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut joiner = [(100, rs_client(&mut manager, 100, 1 << 12))];
    let (_, paced) = advance_until_complete(&mut manager, &mut joiner, ROWS, 1);
    assert!(paced[0], "the joiner was not paced");
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    let mut small = [(101, rs_client(&mut manager, 101, 1 << 12))];
    let (_, paced) = advance_until_complete(&mut manager, &mut small, ROWS, 1);
    assert!(!paced[0], "the small-table joiner was paced");
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// An unpaced shape counts `ineligible_shape` only when its one-turn initial
// table carries the unicast table, on the inline and the deferred
// registration path alike. EVPN-only and family-less peers send none.
#[test]
fn an_unpaced_shape_counts_only_a_unicast_initial_table() {
    for deferred in [false, true] {
        let Published {
            mut manager, tx, ..
        } = published();
        if !deferred {
            manager.initial_dump_defer_min_routes = usize::MAX;
        }
        let _evpn = client(
            &mut manager,
            100,
            1 << 12,
            None,
            &[(Afi::L2Vpn, Safi::Evpn)],
        );
        let _none = client(&mut manager, 101, 1 << 12, None, &[]);
        settle(&mut manager);
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
        // More rules than fit beside a page still require the one-turn dump.
        manager.handle_update(other_route_input(|update| {
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = update
            else {
                unreachable!()
            };
            let count = crate::loc_rib::REGISTRATION_PAGE_SIZE + 1;
            flowspec_announced.extend((0..count).map(|n| super::flowspec_client::rule(n, 100)));
        }));
        drain_route_chunks(&mut manager);
        // Draining the rule can consume the fixture's queued input.
        tx.try_send(test_routes_received(peer_v4(SOURCE), vec![]))
            .unwrap();
        let _mixed = client(&mut manager, 102, 1 << 14, None, &MIXED);
        assert_eq!(
            manager
                .pending_initial_registrations
                .contains(&receiver(102)),
            deferred
        );
        settle(&mut manager);
        assert!(manager.outbound_peers.contains_key(&receiver(102)));
        crate::manager::tests::assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", "ineligible_shape", 1.0)],
        );
    }
}

// With a slot free, the same table's proof reservation is refused when its
// replay starts. The joiner sends in one turn and counts the refusal.
#[test]
fn a_refused_proof_reservation_counts_its_one_turn_send() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    manager.pending_group_admitted.set_test_peer_limit(ROWS);
    let mut joiner = [(100, rs_client(&mut manager, 100, 1 << 12))];
    let (_, paced) = advance_until_complete(&mut manager, &mut joiner, ROWS, 1);
    assert!(!paced[0], "the joiner was paced");
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "peer_limit", 1.0)],
    );
    // The initial send also lacked a complete recovery proof for the session.
    assert_eq!(
        crate::manager::tests::counter_metric_value(
            &manager.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", "peer_limit")],
        ),
        1.0
    );
}

// A table the per-peer proof limit refuses can never start a paced replay,
// so a full set of slots must not hold it: it takes its one-turn send.
#[test]
fn a_table_that_can_never_fit_does_not_wait_for_a_slot() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let _parked = fill_replay_slots(&mut manager);
    manager.pending_group_admitted.set_test_peer_limit(ROWS);
    let rx = rs_client(&mut manager, 100, 1 << 12);
    sends_without_waiting(&mut manager, 100, rx);
}

// A joiner whose configured outbound prefix limit refuses its paced replay
// is limited before it registers, so it does not wait for a slot either.
#[test]
fn a_joiner_with_a_configured_prefix_limit_does_not_wait_for_a_slot() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let _parked = fill_replay_slots(&mut manager);
    let limit = u32::try_from(2 * ROWS).unwrap();
    prepare(
        &mut manager,
        1,
        limit_config(&[(receiver(100), Some(limit), None)], &[]),
    )
    .expect("no registered peer exceeds the limit");
    apply(&mut manager, 1, true).expect("applied");
    let rx = rs_client(&mut manager, 100, 1 << 12);
    sends_without_waiting(&mut manager, 100, rx);
}

// A waiting joiner's replacement session negotiates ORF, which keeps it off
// the paced replay (its table waits for the peer's filter). The queue length does not change, but the replacement
// must not be left waiting for a slot it no longer needs.
#[test]
fn a_replacement_session_that_cannot_pace_stops_waiting() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let _parked = fill_replay_slots(&mut manager);
    let n = 100;
    let _first = rs_client(&mut manager, n, 1 << 12);
    settle(&mut manager);
    assert!(!manager.registration_runnable(), "the joiner waits");
    let queued = manager.pending_initial_registrations.len();

    let (out, rx) = mpsc::channel(1 << 12);
    let mut up = test_peer_up(receiver(n), 2, out);
    let RibUpdate::PeerUp {
        peer_asn,
        sendable_families,
        negotiated_orf_recv,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = 64_600 + u32::from(n);
    *sendable_families = vec![(Afi::Ipv4, Safi::Unicast)];
    *negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    manager.handle_update(up);
    assert_eq!(manager.pending_initial_registrations.len(), queued);
    assert!(
        manager.registration_runnable(),
        "the replacement stayed asleep"
    );
    // Without an ORF filter yet, its table is empty: End-of-RIB alone.
    let mut joiner = [(n, rx)];
    let (_, paced) = advance_until_complete(&mut manager, &mut joiner, 0, 1);
    assert!(!paced[0]);
    assert_eq!(manager.outbound_session_ids.get(&receiver(n)), Some(&2));
    assert!(
        manager.is_initial_member_replay(receiver(1)),
        "the slots were released"
    );
}

// The proof budget has room for two tables. A join cohort shares one key
// universe and each member adds its mask alone, so every replay slot
// starts at once: none waits for another's proof to be released.
#[test]
fn a_cohort_at_the_replay_cap_fits_a_budget_of_two_tables() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    limit_proof_budget(&mut manager, 2);
    let _parked = fill_replay_slots(&mut manager);
    assert!(manager.pending_initial_registrations.is_empty());
    assert_eq!(manager.pending_group_admitted.replay_universes(), 1);
}

fn work(stage: &str) -> usize {
    crate::manager::slice_timing::group_work()
        .get(stage)
        .copied()
        .unwrap_or(0)
}

// The walk of the group table that fills the proof universe runs once per
// cohort, whichever members' turns carry its pages: its rows do not grow
// with the joiners.
#[tokio::test]
async fn a_join_cohort_walks_its_group_table_once() {
    let mut walked = Vec::new();
    for joiners in [8, 32] {
        let before = work("initial_member_proof_walk_rows");
        Box::pin(rejoin(joiners)).await;
        walked.push(work("initial_member_proof_walk_rows") - before);
    }
    eprintln!("proof walk rows at 8 and 32 joiners: {walked:?}");
    assert_eq!(walked[0], walked[1], "{walked:?}");
    // Each page after the first revisits the row it seeks from.
    assert!(
        (ROWS..=ROWS + usize::from(PAGES)).contains(&walked[0]),
        "{walked:?}"
    );
}

/// Proof bytes the ledger holds for `joiners` parked replays of one group.
fn parked_cohort_bytes(joiners: u8) -> usize {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let before = manager.pending_group_admitted.bytes();
    let _parked: Vec<_> = (1..=joiners)
        .map(|n| rs_client(&mut manager, n, 1))
        .collect();
    settle(&mut manager);
    assert!((1..=joiners).all(|n| manager.is_initial_member_replay(receiver(n))));
    manager.pending_group_admitted.bytes() - before
}

// A cohort member adds one mask bit per key and its record to the proof
// bytes, flat from 8 to 32 members; the 32-byte keys and their bucket index
// are held once for the cohort.
#[test]
fn a_cohort_member_adds_its_mask_to_the_proof_bytes() {
    use crate::manager::update_groups::admitted_recovery::Key;

    let (small, large) = (parked_cohort_bytes(8), parked_cohort_bytes(32));
    let member = (large - small) / 24;
    let universe = small.saturating_sub(8 * member);
    eprintln!(
        "rows={ROWS}: proof bytes at 8 and 32 members: {small}, {large}; \
         per member {member}; universe {universe}"
    );
    // One bit per key, plus the record and its share of the record array.
    assert!(member <= ROWS / 8 + 512, "per member: {member}");
    assert!(
        (ROWS * size_of::<Key>()..=ROWS * (size_of::<Key>() + 6) + 1024).contains(&universe),
        "universe: {universe}"
    );
}

// A member that completes with many keys its universe lacks shows the table
// has moved away from it: the next joiner starts a new universe instead of
// carrying those keys in its own overlay. Until then a late joiner shares
// the live one.
#[test]
fn a_late_joiner_starts_a_new_universe_once_the_table_has_moved() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let universes = |manager: &RibManager| manager.pending_group_admitted.replay_universes();
    let mut first = rs_client(&mut manager, 1, 1 << 12);
    // A parked member keeps the first universe alive.
    let _parked = rs_client(&mut manager, 2, 1);
    settle(&mut manager);
    assert_eq!(universes(&manager), 1);
    let mut rows = 0;
    let mut grown = false;
    for _ in 0..100_000 {
        if !manager.is_initial_member_replay(receiver(1)) {
            break;
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(update) = first.try_recv() {
            rows += update.announce.len();
        }
        // New prefixes land once the walk has passed: the universe lacks them.
        if rows > 0 && !grown {
            grown = true;
            let extra = u16::try_from(ROWS / 8).unwrap();
            let new = (0..extra)
                .map(|n| route(prefixes(u16::try_from(ROWS).unwrap() + n)[0], SOURCE, 100))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(SOURCE), new));
            drain_route_chunks(&mut manager);
        }
    }
    assert!(grown && !manager.is_initial_member_replay(receiver(1)));
    assert!(manager.is_initial_member_replay(receiver(2)));
    let _late = rs_client(&mut manager, 3, 1);
    settle(&mut manager);
    assert!(manager.is_initial_member_replay(receiver(3)));
    assert_eq!(
        universes(&manager),
        2,
        "the late joiner shared a stale universe"
    );
    // The next joiner shares the new universe.
    let _next = rs_client(&mut manager, 4, 1);
    settle(&mut manager);
    assert!(manager.is_initial_member_replay(receiver(4)));
    assert_eq!(universes(&manager), 2);
}

fn turn(manager: &mut RibManager) {
    manager.wake_initial_member_replay();
    manager.advance_pending_initial_registration();
}

// Events while the cohort still walks its table. The member that carried
// the first page leaves, a third member enrolls into the half-built
// universe, and the remaining member rewinds into a reconcile before it has
// sent anything. The walk continues from the cohort's cursor, once, and
// both members end with the exact table.
#[test]
fn a_cohort_keeps_one_walk_through_a_departure_a_joiner_and_a_rewind() {
    use crate::manager::initial_member_replay::PacedFallbackCause;

    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let before = work("initial_member_proof_walk_rows");
    let walked = || work("initial_member_proof_walk_rows") - before;
    let _first = rs_client(&mut manager, 1, 1 << 12);
    let second = rs_client(&mut manager, 2, 1 << 12);
    settle(&mut manager);
    for _ in 0..1_000 {
        if walked() >= REGISTRATION_PAGE_SIZE {
            break;
        }
        turn(&mut manager);
    }
    assert!(
        (REGISTRATION_PAGE_SIZE..ROWS).contains(&walked()),
        "walked {}",
        walked()
    );
    // Member 1 took the first page of the walk.
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    drain_source_departure(&mut manager);
    assert!(!manager.is_initial_member_replay(receiver(1)));
    let third = rs_client(&mut manager, 3, 1 << 12);
    settle(&mut manager);
    assert!(manager.is_initial_member_replay(receiver(3)));
    assert_eq!(manager.pending_group_admitted.replay_universes(), 1);
    assert!(
        manager.recover_initial_member_replay(receiver(2), PacedFallbackCause::ScanRepairLimit),
        "member 2 did not rewind"
    );
    assert!(walked() < ROWS, "the walk ended before the events");

    let mut members = [(2, second), (3, third)];
    let (peak, paced) = advance_until_complete(&mut manager, &mut members, ROWS, 1);
    assert!(paced.iter().all(|paced| *paced) && peak <= REGISTRATION_PAGE_SIZE);
    assert!(
        (ROWS..=ROWS + usize::from(PAGES)).contains(&walked()),
        "walked {}",
        walked()
    );
    assert!(manager.dirty_peers.is_empty());
    assert_eq!(manager.pending_group_admitted.replay_universes(), 0);
}

// A late joiner shares a universe walked before the table gained prefixes.
// It admits those through its own overlay and still receives every row.
#[test]
fn a_late_joiner_admits_keys_its_shared_universe_lacks() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let before = work("initial_member_proof_walk_rows");
    // Its one-slot writer parks the member that holds the universe.
    let _holder = rs_client(&mut manager, 1, 1);
    settle(&mut manager);
    for _ in 0..1_000 {
        if work("initial_member_proof_walk_rows") - before >= ROWS {
            break;
        }
        turn(&mut manager);
    }
    assert!(work("initial_member_proof_walk_rows") - before >= ROWS);
    assert!(manager.is_initial_member_replay(receiver(1)));
    // Fewer new prefixes than one key in 16 of the universe.
    let extra = ROWS / 32;
    let new = (0..u16::try_from(extra).unwrap())
        .map(|n| route(prefixes(u16::try_from(ROWS).unwrap() + n)[0], SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), new));
    drain_route_chunks(&mut manager);

    let late = receiver(3);
    let mut rx = rs_client(&mut manager, 3, 1 << 12);
    settle(&mut manager);
    assert!(manager.is_initial_member_replay(late));
    assert_eq!(manager.pending_group_admitted.replay_universes(), 1);
    let mut seen = HashSet::new();
    let mut markers = 0;
    for _ in 0..100_000 {
        if markers == 1 {
            break;
        }
        turn(&mut manager);
        while let Ok(update) = rx.try_recv() {
            for row in update.announce.iter() {
                assert!(seen.insert(row.prefix), "duplicate row");
            }
            markers += update.end_of_rib.len();
        }
    }
    assert_eq!((seen.len(), markers), (ROWS + extra, 1));
    // The overlay the joiner completed with: its last page completes in
    // the turn that admits it, so a sample between turns would miss it.
    assert_eq!(manager.replay_cohort_overlays(), [extra]);
    assert!(manager.dirty_peers.is_empty());
}

/// A dual-stack table and an IPv4 one, with one parked IPv4 replay holding
/// proof budget. Returns the parked writer and that replay's proof charge.
fn budget_shape() -> (Published, mpsc::Receiver<OutboundRouteUpdate>, usize) {
    let mut published = published_shape(ROWS, true);
    let manager = &mut published.manager;
    let before = manager.pending_group_admitted.bytes();
    let parked = rs_client(manager, 1, 1);
    settle(manager);
    assert!(manager.is_initial_member_replay(receiver(1)));
    let charge = manager.pending_group_admitted.bytes() - before;
    (published, parked, charge)
}

// Free one replay with no other input to wake the queue. In the budget
// case only the head needs both families; the IPv4 waiters must not pass it.
async fn release_one_holder(waiters: u8, budget: bool, down: bool) {
    let (published, mut parked) = if budget {
        let (mut published, holder, charge) = budget_shape();
        let ledger = &mut published.manager.pending_group_admitted;
        ledger.set_test_daemon_limit(ledger.bytes() + charge * 3 / 2);
        (published, vec![holder])
    } else {
        let mut published = published();
        let holders = fill_replay_slots(&mut published.manager);
        (published, holders)
    };
    let Published {
        mut manager,
        tx,
        founder: _founder,
        _dual_founder,
    } = published;
    // Admission precedes the first send. Park every holder with a real
    // page in its channel, not just a reservation.
    for _ in 0..10_000 {
        if !manager.service_initial_member_replay() {
            break;
        }
    }
    assert!(parked.iter().all(|rx| rx.capacity() == 0));
    let mut clients: Vec<_> = (0..waiters)
        .map(|i| {
            let families = if budget && i == 0 { &DUAL[..] } else { &V4[..] };
            let rx = client(&mut manager, 100 + i, 64, Some(RS_ASN), families);
            (rx, families)
        })
        .collect();
    settle(&mut manager);
    assert_eq!(
        manager.pending_initial_registrations.len(),
        usize::from(waiters)
    );
    assert!(clients.iter().all(|(rx, ..)| rx.is_empty()));
    if down {
        tx.try_send(RibUpdate::PeerDown {
            peer: receiver(1),
            session_id: 1,
        })
        .unwrap();
    } else {
        clients.push((parked.swap_remove(0), &V4[..]));
    }
    let work = Box::pin(drive(manager, tx, clients)).await;
    assert!(work.peak_rows <= REGISTRATION_PAGE_SIZE, "{work:?}");
}

#[tokio::test(start_paused = true)]
async fn draining_one_replay_wakes_slot_and_budget_waiters() {
    for waiters in [8, 32] {
        for budget in [false, true] {
            Box::pin(release_one_holder(waiters, budget, false)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn one_peer_down_wakes_slot_and_budget_waiters() {
    for waiters in [8, 32] {
        for budget in [false, true] {
            Box::pin(release_one_holder(waiters, budget, true)).await;
        }
    }
}

// A and B share a keyed pool. A falls back to dirty recovery with a full
// writer; B is still replaying. Ending B could release a mask, not the
// pool, so the dual-stack joiner must not wait for either writer.
#[tokio::test(start_paused = true)]
async fn a_failed_replay_pinning_a_shared_pool_does_not_block_a_join() {
    use crate::manager::initial_member_replay::PacedFallbackCause;
    use crate::manager::tests::outbound_commit_accounting::{
        barrier, barrier_after_still_dirty_tick,
    };

    let (published, failed, table) = budget_shape();
    let Published {
        mut manager,
        tx,
        founder: _founder,
        _dual_founder,
    } = published;
    let blocked = rs_client(&mut manager, 2, 1);
    settle(&mut manager);
    while manager.service_initial_member_replay() {}
    assert_eq!((failed.capacity(), blocked.capacity()), (0, 0));
    assert!(!manager.recover_initial_member_replay(receiver(1), PacedFallbackCause::Lag));
    assert!(manager.dirty_peers.contains(&receiver(1)));
    assert!(manager.is_initial_member_replay(receiver(2)));
    let ledger = &mut manager.pending_group_admitted;
    assert!(ledger.get(&receiver(1)).is_some());
    assert_eq!(ledger.replay_universes(), 1);
    ledger.set_test_daemon_limit(ledger.bytes() + table * 3 / 2);
    let mut joiner = client(&mut manager, 3, 64, Some(RS_ASN), &DUAL);
    let metrics = manager.metrics.clone();
    let actor = tokio::spawn(manager.run_actor());
    barrier(&tx).await;
    tokio::time::advance(crate::manager::DIRTY_RESYNC_INTERVAL).await;
    barrier_after_still_dirty_tick(&tx, &metrics).await;
    let mut expected = initial_inventory(u16::try_from(ROWS).unwrap());
    let mut ends = HashSet::new();
    let delivery = tokio::time::timeout(crate::manager::DIRTY_RESYNC_INTERVAL, async {
        while ends.len() < DUAL.len() {
            let update = joiner.recv().await.unwrap();
            for row in update.announce.iter() {
                assert_eq!(
                    expected.remove(&row.prefix),
                    Some((row.peer, row.local_pref()))
                );
                assert!(!ends.contains(&prefix_family(&row.prefix)));
            }
            for family in update.end_of_rib {
                assert!(ends.insert(family));
            }
        }
    })
    .await;
    for n in [1, 2] {
        tx.send(RibUpdate::PeerDown {
            peer: receiver(n),
            session_id: 1,
        })
        .await
        .unwrap();
    }
    drop(tx);
    let manager = actor.await.unwrap();
    for n in [1, 2] {
        assert!(!manager.pending_group_admitted.contains_key(&receiver(n)));
    }
    assert_eq!(manager.pending_group_admitted.replay_universes(), 0);
    delivery.expect("join stalled across dirty ticks");
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[
            ("initial_replay", "lag", 1.0),
            ("initial_replay", "daemon_limit", 1.0),
        ],
    );
    assert!(expected.is_empty());
    assert_eq!(ends, HashSet::from(DUAL));
}

// A dual-stack joiner waits for proof budget its table needs. A later IPv4
// joiner whose smaller table would fit must not start ahead of it: budget
// waits are first come, first served.
#[test]
fn proof_budget_waits_are_first_come_first_served() {
    let (published, parked, table) = budget_shape();
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published;
    let ledger = &mut manager.pending_group_admitted;
    // Room for one and a half IPv4 tables: the dual-stack one needs two.
    ledger.set_test_daemon_limit(ledger.bytes() + table * 3 / 2);
    let (wide, narrow) = (2, 3);
    let mut joiners = [
        (
            wide,
            client(&mut manager, wide, 1 << 12, Some(RS_ASN), &DUAL),
        ),
        (narrow, rs_client(&mut manager, narrow, 1 << 12)),
    ];
    for _ in 0..1_000 {
        manager.advance_pending_initial_registration();
    }
    for (n, rx) in &mut joiners {
        assert!(
            !manager.is_initial_member_replay(receiver(*n)),
            "joiner {n}"
        );
        assert!(rx.try_recv().is_err(), "joiner {n} sent while waiting");
    }

    // The parked replay completes, releasing its proof budget.
    let mut holder = [(1, parked)];
    advance_until_complete(&mut manager, &mut holder, ROWS, 1);
    settle(&mut manager);
    assert!(manager.is_initial_member_replay(receiver(wide)));
    assert!(!manager.is_initial_member_replay(receiver(narrow)));
    let (peak, paced) = advance_until_complete(&mut manager, &mut joiners[..1], 2 * ROWS, 2);
    assert!(paced[0] && peak <= REGISTRATION_PAGE_SIZE, "wide: {peak}");
    let (peak, paced) = advance_until_complete(&mut manager, &mut joiners[1..], ROWS, 1);
    assert!(paced[0] && peak <= REGISTRATION_PAGE_SIZE, "narrow: {peak}");
}

// A table too large for the budget even once every live replay ends does
// not wait for them: it is refused at once and sent in its own turn.
#[test]
fn a_table_past_the_budget_even_after_every_replay_does_not_wait() {
    let (published, _parked, table) = budget_shape();
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published;
    let ledger = &mut manager.pending_group_admitted;
    // Releasing the parked replay leaves room for 1.3 IPv4 tables: the
    // dual-stack one needs two.
    ledger.set_test_daemon_limit(ledger.bytes() + table * 3 / 10);
    let wide = 2;
    let mut joiner = [(
        wide,
        client(&mut manager, wide, 1 << 12, Some(RS_ASN), &DUAL),
    )];
    let (_, paced) = advance_until_complete(&mut manager, &mut joiner, 2 * ROWS, 2);
    assert!(!paced[0]);
    assert!(
        manager.is_initial_member_replay(receiver(1)),
        "the parked replay still holds"
    );
}

/// Ordered key comparisons plus bucket probes made by one RS-control
/// joiner's paced replay over a `rows`-row table. Mid-replay, half the
/// table is withdrawn, so admitted rows go out as withdrawals, and an
/// outbound prefix limit above the table applies to the later pages.
fn replay_comparisons(rows: usize) -> usize {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    use crate::manager::update_groups::admitted_recovery::KEY_COMPARISONS;

    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published_with(rows);
    let peer = receiver(1);
    let mut rx = rs_client(&mut manager, 1, 1 << 16);
    let before = KEY_COMPARISONS.with(std::cell::Cell::get);
    let (mut seen, mut markers, mut paced) = (HashSet::new(), 0, false);
    let mut churned = false;
    for _ in 0..100_000 {
        if markers == 1 {
            break;
        }
        manager.advance_pending_initial_registration();
        paced |= manager.is_initial_member_replay(peer);
        while let Ok(update) = rx.try_recv() {
            seen.extend(update.announce.iter().map(|row| row.prefix));
            for (prefix, _) in update.unicast_withdrawals() {
                seen.remove(prefix);
            }
            markers += update.end_of_rib.len();
        }
        if !churned && seen.len() >= rows / 2 {
            churned = true;
            let limit = u32::try_from(rows).unwrap();
            prepare(
                &mut manager,
                1,
                limit_config(&[(peer, Some(limit), None)], &[]),
            )
            .expect("the admitted pages fit the limit");
            apply(&mut manager, 1, true).expect("applied mid-replay");
            let mut withdrawal = test_routes_received(peer_v4(SOURCE), vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut withdrawal else {
                unreachable!()
            };
            withdrawn.extend(
                (0..u16::try_from(rows).unwrap())
                    .step_by(2)
                    .map(|index| (prefixes(index)[0], 0)),
            );
            manager.handle_update(withdrawal);
            drain_route_chunks(&mut manager);
        }
    }
    let comparisons = KEY_COMPARISONS.with(std::cell::Cell::get) - before;
    assert!(paced && churned);
    assert_eq!((seen.len(), markers), (rows / 2, 1));
    comparisons
}

// Each replayed row finds its admission state by key bucket, so the
// comparisons each further row costs stay flat as the table grows, for
// announcements, withdrawals and the prefix-limit count alike. A binary
// search over the replay universe pays one more comparison per doubling.
#[test]
fn rs_control_replay_key_comparisons_per_row_stay_flat() {
    // Half of the larger table stays below the replay's repair limit.
    let (small_rows, large_rows) = (2 * REGISTRATION_PAGE_SIZE, 4 * REGISTRATION_PAGE_SIZE);
    let small = replay_comparisons(small_rows);
    let large = replay_comparisons(large_rows);
    // The marginal cost per row, net of each replay's fixed work.
    let per_row = (large - small) / (large_rows - small_rows);
    eprintln!("comparisons: {small} at {small_rows} rows, {large} at {large_rows}: {per_row}/row");
    // About 11 with key buckets; a binary search on any one lookup path
    // (withdrawal match, prefix paths, admission, apply) adds at least 6.
    assert!(per_row <= 14, "{per_row} comparisons per row");
}

/// Joiners of one shape waiting for a replay slot: none has sent, none
/// replays, and the queue sleeps.
fn assert_waiting(
    manager: &mut RibManager,
    joiners: &mut [(u8, mpsc::Receiver<OutboundRouteUpdate>)],
) {
    settle(manager);
    assert!(!manager.registration_runnable(), "the queue spins");
    for (n, rx) in joiners {
        assert!(rx.try_recv().is_err(), "joiner {n} sent while waiting");
        assert!(!manager.is_initial_member_replay(receiver(*n)));
        assert!(
            manager
                .pending_initial_registrations
                .contains(&receiver(*n))
        );
    }
}

// Every paced replay shape waits for a slot past the replay cap: a plain
// single-best member and an RS-control member joining the published group,
// and a per-client-best member and a dual-stack RS-control member founding
// their own. Both builds publish while their founders wait. Either
// founder then pages its table, and the second client
// of each shape joins whichever group the first is in.
#[test]
fn every_paced_shape_waits_for_a_replay_slot() {
    for (shape, rs, pcb, families, founds) in [
        ("single-best", None, false, &V4[..], false),
        ("per-client-best", None, true, &V4[..], true),
        ("rs-control", Some(RS_ASN), false, &V4[..], false),
        ("rs-control founder", Some(RS_ASN), false, &DUAL[..], true),
    ] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let mut parked = fill_replay_slots(&mut manager);
        let groups = manager.group_ribs.len();
        let mut joiners: Vec<_> = [100, 101]
            .into_iter()
            .map(|n| {
                let rx = shaped_client(&mut manager, n, 1 << 12, rs, families, pcb);
                (n, rx)
            })
            .collect();
        for _ in 0..10_000 {
            manager.advance_pending_initial_registration();
        }
        assert_waiting(&mut manager, &mut joiners);
        if founds {
            let gid = manager
                .pending_replay_rows(receiver(100))
                .1
                .expect("published");
            assert!(!manager.group_ribs[&gid].has_rs_members());
        }

        release(&mut manager, &mut parked);
        let markers = families.len();
        let (peak, paced) = advance_until_complete(&mut manager, &mut joiners, ROWS, markers);
        assert_eq!(paced, [true, true], "{shape}");
        assert!(
            peak <= REGISTRATION_PAGE_SIZE,
            "{shape}: one turn sent {peak} rows"
        );
        let group = manager.grouped_member_of(receiver(100));
        assert!(group.is_some(), "{shape}");
        assert_eq!(group, manager.grouped_member_of(receiver(101)), "{shape}");
        assert_eq!(
            group != manager.grouped_member_of(receiver(200)),
            founds,
            "{shape}"
        );
        assert_eq!(
            manager.group_ribs.len(),
            groups + usize::from(founds),
            "{shape}"
        );
        assert_eq!(
            manager.group_ribs[&group.unwrap()].per_client_best,
            pcb,
            "{shape}"
        );
    }
}

#[test]
fn published_control_founder_tracks_changes_while_all_replay_slots_are_taken() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut parked = fill_replay_slots(&mut manager);
    let mut joiners = [(100, client(&mut manager, 100, 1 << 13, Some(RS_ASN), &DUAL))];
    assert_waiting(&mut manager, &mut joiners);
    let gid = manager.pending_replay_rows(receiver(100)).1.unwrap();
    // The published group has no members yet. Add a suppression targeting
    // a different ASN, so the waiting member still receives every row.
    let mut changed = route(prefixes(7)[0], SOURCE, 110);
    crate::attr_set::AttrSet::edit(&mut changed.attributes, |attrs| {
        attrs.push(rustbgpd_wire::PathAttribute::Communities(vec![64_601]));
    });
    manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![changed]));
    drain_route_chunks(&mut manager);
    let indexed = || {
        crate::manager::slice_timing::group_work()
            .get("pcb_rs_index_keys")
            .copied()
            .unwrap_or(0)
    };
    let before = indexed();
    release(&mut manager, &mut parked);
    let (_, paced) = advance_until_complete(&mut manager, &mut joiners, ROWS, 2);
    assert_eq!(paced, [true]);
    assert_eq!(indexed() - before, 0, "join re-indexed the published table");
    let group = &manager.group_ribs[&gid];
    assert_eq!(group.rs_index_rows().len(), 1);
    assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
}

// A leader that cannot page its own table (its policy build fell back)
// still sends it in its turn, but must not take the joiners waiting for a
// replay slot along: they keep their place and page their own tables.
#[test]
fn a_leader_that_cannot_pace_leaves_slot_waiters_queued() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut parked = fill_replay_slots(&mut manager);
    let mut joiners: Vec<_> = (100..104)
        .map(|n| (n, rs_client(&mut manager, n, 1 << 12)))
        .collect();
    assert_waiting(&mut manager, &mut joiners);

    let leader = 110;
    let mut leader_rx = [(leader, rs_client(&mut manager, leader, 1 << 12))];
    manager
        .live_sessions
        .get_mut(&receiver(leader))
        .and_then(|sessions| sessions.last_mut())
        .unwrap()
        .registration_policy_fallback = true;
    let (_, paced) = advance_until_complete(&mut manager, &mut leader_rx, ROWS, 1);
    assert!(!paced[0]);
    assert_waiting(&mut manager, &mut joiners);

    release(&mut manager, &mut parked);
    let (peak, paced) = advance_until_complete(&mut manager, &mut joiners, ROWS, 1);
    assert!(paced.iter().all(|&p| p), "{paced:?}");
    assert!(peak <= REGISTRATION_PAGE_SIZE, "one turn sent {peak} rows");
}

// A joiner whose own paced replay would be refused (a configured outbound
// prefix limit, or a table no proof budget fits) gains nothing from its own
// turn, so it still shares the one-turn replay of a leader that cannot pace.
#[test]
fn a_joiner_refused_its_own_pacing_shares_a_fallback_leaders_turn() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    for refusal in ["prefix_limit", "never_fits"] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let (leader, joiner) = (110, 111);
        if refusal == "prefix_limit" {
            let limit = u32::try_from(2 * ROWS).unwrap();
            prepare(
                &mut manager,
                1,
                limit_config(&[(receiver(joiner), Some(limit), None)], &[]),
            )
            .expect("no registered peer exceeds the limit");
            apply(&mut manager, 1, true).expect("applied");
        } else {
            manager.pending_group_admitted.set_test_peer_limit(ROWS);
        }
        let mut leader_rx = rs_client(&mut manager, leader, 1 << 12);
        manager
            .live_sessions
            .get_mut(&receiver(leader))
            .and_then(|sessions| sessions.last_mut())
            .unwrap()
            .registration_policy_fallback = true;
        let mut joiner_rx = rs_client(&mut manager, joiner, 1 << 12);
        assert!(manager.paced_replay_room(receiver(joiner)).is_none());

        let (mut leader_ends, mut joiner_rows, mut joiner_ends) = (0, 0, 0);
        for _ in 0..10_000 {
            manager.advance_pending_initial_registration();
            while let Ok(update) = leader_rx.try_recv() {
                leader_ends += update.end_of_rib.len();
            }
            while let Ok(update) = joiner_rx.try_recv() {
                joiner_rows += update.announce.len();
                joiner_ends += update.end_of_rib.len();
            }
            if leader_ends > 0 {
                break;
            }
        }
        assert_eq!(leader_ends, 1, "{refusal}");
        assert!(
            !manager
                .pending_initial_registrations
                .contains(&receiver(joiner)),
            "{refusal}: the joiner did not share the leader's turn"
        );
        assert_eq!((joiner_rows, joiner_ends), (ROWS, 1), "{refusal}");
        let cause = if refusal == "prefix_limit" {
            "prefix_limit"
        } else {
            "proof_budget"
        };
        crate::manager::tests::assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", cause, 1.0)],
        );
    }
}

/// Release the slots and page the waiter's whole table once, then check
/// nothing follows its End-of-RIB.
fn complete_waiter(
    manager: &mut RibManager,
    parked: &mut Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    waiter: &mut [(u8, mpsc::Receiver<OutboundRouteUpdate>)],
    check: impl FnMut(&Route),
) {
    release(manager, parked);
    let (peak, paced) = advance_until_complete_with(manager, waiter, ROWS, 1, check);
    assert!(paced[0], "the waiter was not paced");
    assert!(peak <= REGISTRATION_PAGE_SIZE, "one turn sent {peak} rows");
    for _ in 0..1_000 {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
    }
    assert!(waiter[0].1.try_recv().is_err(), "output after End-of-RIB");
}

const REGROUP_TAG: u32 = 0xfde9_0001;

// A waiter whose export policy changes keeps waiting: the change neither
// sends a table nor starts a replay. Once a slot frees it registers under
// the new policy, in the new policy's group. A reload reaches a waiter the
// same way: the authoritative batch skips the unregistered peer and the
// session records the accepted chain for its registration.
#[test]
fn a_waiter_regrouped_or_reloaded_registers_under_its_new_policy() {
    use crate::manager::tests::update_groups::community_chain;
    use crate::update::PeerExportPolicyReplacement;

    for reload in [false, true] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let mut parked = fill_replay_slots(&mut manager);
        let n = 100;
        let mut waiter = [(n, client(&mut manager, n, 1 << 12, None, &V4))];
        assert_waiting(&mut manager, &mut waiter);
        let old = manager.group_ribs.len();

        let chain = community_chain(REGROUP_TAG);
        manager.handle_update(RibUpdate::SetPeerSessionExportPolicy {
            peer: receiver(n),
            session_id: 1,
            export_policy: Some(chain.clone()),
        });
        if reload {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: vec![PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: receiver(n),
                    export_policy: Some(chain),
                }],
                reply,
            });
            let residual = (0..128)
                .find_map(|_| {
                    let reply = response.try_recv().ok();
                    if reply.is_none() && manager.first_group_build.is_some() {
                        manager.advance_first_group_build();
                    }
                    reply
                })
                .expect("the reload replied");
            assert_eq!(residual.unwrap(), [], "the waiter is not a residual");
        }
        for _ in 0..10_000 {
            manager.advance_pending_initial_registration();
        }
        assert_waiting(&mut manager, &mut waiter);

        complete_waiter(&mut manager, &mut parked, &mut waiter, |row| {
            assert!(row.communities().contains(&REGROUP_TAG), "old-policy row");
        });
        assert!(manager.group_ribs.len() > old, "reload={reload}");
        assert_ne!(
            manager.grouped_member_of(receiver(n)),
            manager.grouped_member_of(receiver(1)),
            "reload={reload}"
        );
    }
}

// A Route Refresh from a waiter answers nothing before its registration:
// the table it is waiting to page is the answer. An ORF update from a
// waiter, which negotiated none, is refused. Neither starts work, and the
// waiter later gets its table once, with one End-of-RIB.
#[test]
fn refresh_and_orf_from_a_waiter_start_no_work() {
    use std::sync::Arc;

    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut parked = fill_replay_slots(&mut manager);
    let n = 100;
    let mut waiter = [(n, client(&mut manager, n, 1 << 12, None, &V4))];
    assert_waiting(&mut manager, &mut waiter);

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: receiver(n),
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::default(),
    });
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer: receiver(n),
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: rustbgpd_wire::WhenToRefresh::Immediate,
        groups: Vec::new(),
        reply,
    });
    assert!(response.try_recv().unwrap().is_err(), "ORF was accepted");
    assert_waiting(&mut manager, &mut waiter);

    complete_waiter(&mut manager, &mut parked, &mut waiter, |_| {});
}

// An operator read of a waiter's Adj-RIB-Out shows nothing advertised, and
// it neither starts the waiter's replay nor wakes the waiting queue.
#[test]
fn reading_a_waiters_adj_rib_out_shows_nothing_and_starts_no_work() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut parked = fill_replay_slots(&mut manager);
    let n = 100;
    let mut waiter = [(n, client(&mut manager, n, 1 << 12, None, &V4))];
    assert_waiting(&mut manager, &mut waiter);

    let (reply, mut page) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: RouteQueryScope::Advertised { peer: receiver(n) },
        filter: None,
        after: None,
        expected_version: None,
        page_size: 100,
        reply,
    });
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount {
        peer: receiver(n),
        reply,
    });
    let page = page.try_recv().expect("the read replied");
    assert!(
        page.is_ok_and(|page| page.routes.is_empty()),
        "advertised before its replay"
    );
    assert_eq!(count.try_recv().unwrap(), 0);
    assert!(!manager.registration_runnable(), "the read woke the queue");
    assert_waiting(&mut manager, &mut waiter);

    complete_waiter(&mut manager, &mut parked, &mut waiter, |_| {});
}

// A change that ends a waiter's reason to wait wakes the queue. A configured
// outbound prefix limit refuses the waiter's paced replay, so it sends its
// table in its own turn while the slots stay held.
#[test]
fn a_change_that_ends_a_wait_wakes_the_queue() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let _parked = fill_replay_slots(&mut manager);
    let n = 100;
    let mut waiter = [(n, client(&mut manager, n, 1 << 12, None, &V4))];
    assert_waiting(&mut manager, &mut waiter);

    let limit = u32::try_from(2 * ROWS).unwrap();
    prepare(
        &mut manager,
        1,
        limit_config(&[(receiver(n), Some(limit), None)], &[]),
    )
    .expect("no registered peer exceeds the limit");
    apply(&mut manager, 1, true).expect("applied");
    assert!(
        manager.registration_runnable(),
        "the limit left the waiter asleep"
    );
    let [(_, rx)] = waiter;
    sends_without_waiting(&mut manager, n, rx);
}

mod shared_scan;
