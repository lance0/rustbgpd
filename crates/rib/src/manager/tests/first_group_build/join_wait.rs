//! A client waiting to join a published group while queued input never pauses.
use std::future::{Future, poll_fn};

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
use crate::manager::tests::update_groups::community_chain;

const BOUND: usize = BEHIND_TURNS_BEFORE_SEAL as usize;
const INCUMBENT: fn() -> PeerId = || receiver(200);

type Received = mpsc::Receiver<OutboundRouteUpdate>;

fn peer_up(peer: PeerId, session: u64, per_client: bool) -> (RibUpdate, Received) {
    let (out, rx) = mpsc::channel(256);
    let mut up = test_peer_up(peer, session, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        per_client_best,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = per_client;
    *route_reflector_client = !per_client;
    *per_client_best = per_client;
    (up, rx)
}

/// One published group of `pages` pages with a live member. A later client
/// of the group waits while input is queued, and can take its table in pages.
fn published(pages: u16, per_client: bool) -> (RibManager, mpsc::Sender<RibUpdate>, Received) {
    let (mut manager, tx, _) = fixture(0);
    let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let routes = (0..rows)
        .map(|index| route(prefixes(index)[0], SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    drain_route_chunks(&mut manager);
    let (up, incumbent) = peer_up(INCUMBENT(), 1, per_client);
    manager.handle_update(up);
    while manager.first_group_build.is_some() || !manager.pending_initial_registrations.is_empty() {
        manager.advance_pending_initial_registration();
    }
    assert!(manager.grouped_member_of(INCUMBENT()).is_some());
    manager.initial_member_replays.min_routes = Some(1);
    manager.initial_dump_defer_min_routes = 0;
    (manager, tx, incumbent)
}

/// The `index`-th message of a feed that replaces one route at a time.
fn feed(index: usize) -> RibUpdate {
    let slot = u16::try_from(index % 512).unwrap();
    let pref = 200 + u32::try_from(index / 512).unwrap();
    test_routes_received(peer_v4(OTHER), vec![route(prefixes(slot)[0], OTHER, pref)])
}

/// The `index`-th message of a feed that replaces one `FlowSpec` rule at a
/// time. The actor never applies two of these as one distribution pass, so a
/// route batch opens and closes on alternate turns.
fn flowspec_feed(index: usize) -> RibUpdate {
    let mut rule = make_flowspec_route(OTHER);
    let pref = 200 + u32::try_from(index).unwrap();
    AttrSet::edit(&mut rule.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(pref));
    });
    let mut update = test_routes_received(peer_v4(OTHER), vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.push(rule);
    update
}

/// Single routes and `FlowSpec` rules in turn. No two messages share a pass.
fn mixed_feed(index: usize) -> RibUpdate {
    [feed, flowspec_feed][index % 2](index / 2)
}

#[derive(Debug, Default)]
struct Fed {
    /// Feed messages sent when the first table page was worked on.
    started: Option<usize>,
    /// The same at each client's first routes and its End-of-RIB.
    first: Vec<Option<usize>>,
    end: Vec<Option<usize>>,
    /// The most table rows one actor poll visited.
    peak: usize,
}

/// Run the actor with its input channel refilled before every poll until the
/// clients that `awaited` counts have their tables or `messages` were sent.
async fn feed_joiners(
    message: fn(usize) -> RibUpdate,
    pages: u16,
    per_client: bool,
    clients: Vec<Vec<RibUpdate>>,
    receivers: &mut [Received],
    awaited: usize,
    messages: usize,
) -> Fed {
    let (manager, tx, mut incumbent) = published(pages, per_client);
    for update in clients.into_iter().flatten() {
        tx.try_send(update).unwrap();
    }
    let visits = || {
        crate::manager::slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0)
    };
    let mut fed = Fed {
        first: vec![None; receivers.len()],
        end: vec![None; receivers.len()],
        ..Fed::default()
    };
    let mut tx = Some(tx);
    let mut sent = 0;
    let mut actor = Box::pin(manager.run_actor());
    poll_fn(|cx| {
        while let Some(input) = &tx {
            if sent == messages || fed.end.iter().flatten().count() == awaited {
                tx = None;
            } else if input.try_send(message(sent)).is_ok() {
                sent += 1;
            } else {
                break;
            }
        }
        let feeding = tx.is_some();
        let before = visits();
        let result = actor.as_mut().poll(cx);
        let visited = visits() - before;
        fed.peak = fed.peak.max(visited);
        if feeding && visited > 0 {
            fed.started.get_or_insert(sent);
        }
        while incumbent.try_recv().is_ok() {}
        for (n, rx) in receivers.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv() {
                if feeding && !update.announce.is_empty() {
                    fed.first[n].get_or_insert(sent);
                }
                if feeding && !update.end_of_rib.is_empty() {
                    fed.end[n].get_or_insert(sent);
                }
            }
        }
        cx.waker().wake_by_ref();
        result
    })
    .await;
    fed
}

// The client used to wait for a turn that found no input queued. The number
// of messages it waits behind must not depend on the size of its table.
#[tokio::test]
async fn a_paged_join_completes_while_input_never_pauses() {
    let mut started = Vec::new();
    for (pages, per_client) in [(4, false), (16, false), (4, true)] {
        let (up, rx) = peer_up(receiver(1), 1, per_client);
        let fed = Box::pin(feed_joiners(
            feed,
            pages,
            per_client,
            vec![vec![up]],
            &mut [rx],
            1,
            20_000,
        ))
        .await;
        eprintln!("pages={pages} per_client={per_client} {fed:?}");
        assert!(
            fed.end[0].is_some(),
            "no End-of-RIB during the feed: {fed:?}"
        );
        assert!(fed.peak <= REGISTRATION_PAGE_SIZE, "{fed:?}");
        started.push(fed.started.unwrap());
    }
    assert!(started.iter().all(|&at| at == started[0]), "{started:?}");
}

// A client whose BGP Role can block routes gets its table in one turn, so it
// still waits for the queue to drain. It must not hold back one behind it.
#[tokio::test]
async fn a_one_turn_join_waits_for_the_queue_without_blocking_a_paged_one() {
    for feed in [feed, flowspec_feed, mixed_feed] {
        let (role, rx) = peer_up(receiver(1), 1, false);
        let context = RibUpdate::SetPeerExportContext {
            peer: receiver(1),
            session_id: 1,
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
        };
        let (up, paged) = peer_up(receiver(2), 1, false);
        let mut receivers = [rx, paged];
        let fed = Box::pin(feed_joiners(
            feed,
            4,
            false,
            vec![vec![context, role], vec![up]],
            &mut receivers,
            1,
            20_000,
        ))
        .await;
        eprintln!("{fed:?}");
        assert!(fed.end[1].is_some(), "{fed:?}");
        assert_eq!(fed.first[0], None, "{fed:?}");
    }
}

// Fifty clients return at once, each with a route to import. The others must
// hear those routes before the returning clients' tables are sent.
#[tokio::test]
async fn a_reconnect_of_fifty_clients_imports_before_it_joins() {
    const CLIENTS: u8 = 50;
    let (mut manager, _tx, mut incumbent) = published(4, false);
    let (tx, rx) = mpsc::channel(256);
    manager.rx = rx;
    let mut receivers = Vec::new();
    let mut imports = BTreeSet::new();
    for n in 1..=CLIENTS {
        let (up, rx) = peer_up(receiver(n), 1, false);
        receivers.push(rx);
        tx.try_send(up).unwrap();
        let prefix = prefixes(20_000 + u16::from(n))[0];
        imports.insert(prefix);
        tx.try_send(super::super::lifecycle::test_session_routes_received(
            receiver(n),
            1,
            vec![route(prefix, MEMBER(n), 100)],
        ))
        .unwrap();
    }
    // Clients that got any of their table while an import was outstanding.
    let mut early = BTreeSet::new();
    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        while let Ok(update) = incumbent.try_recv() {
            for row in update.announce.iter() {
                imports.remove(&row.prefix);
            }
        }
        for (n, rx) in receivers.iter_mut().enumerate() {
            while rx.try_recv().is_ok() {
                if !imports.is_empty() {
                    early.insert(n);
                }
            }
        }
        if imports.is_empty() {
            tx = None;
        }
        cx.waker().wake_by_ref();
        result
    })
    .await;
    assert!(imports.is_empty());
    // The hundred messages are fewer than two bounds.
    assert!(early.len() <= 1, "{early:?}");
}

/// A waiting client, with `turns` busy turns already counted.
fn waiting(turns: usize) -> (RibManager, mpsc::Sender<RibUpdate>, Received, [Received; 2]) {
    let (mut manager, tx, incumbent) = published(4, false);
    // Queued input makes the actor busy, so the joins are deferred.
    tx.try_send(feed(0)).unwrap();
    let joiners = [1, 2].map(|n| {
        let (up, rx) = peer_up(receiver(n), 1, false);
        manager.handle_update(up);
        rx
    });
    assert_eq!(manager.pending_initial_registrations.len(), 2);
    busy_turns(&mut manager, turns);
    (manager, tx, incumbent, joiners)
}

fn busy_turns(manager: &mut RibManager, turns: usize) {
    for _ in 0..turns {
        manager.advance_busy_first_group(&mut 0);
    }
}

fn joined(manager: &RibManager) -> [bool; 2] {
    [1, 2].map(|n| manager.grouped_member_of(receiver(n)).is_some())
}

#[tokio::test]
async fn one_client_joins_per_64_busy_turns_and_only_between_batches() {
    let (mut manager, _tx, _incumbent, _joiners) = waiting(BOUND - 1);
    assert_eq!(joined(&manager), [false; 2]);
    // An open batch keeps the count and the client waits for its end.
    manager.handle_update(feed(1));
    assert!(!manager.pending_route_batches.is_empty());
    busy_turns(&mut manager, 3);
    assert_eq!(joined(&manager), [false; 2]);
    drain_route_chunks(&mut manager);
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [true, false], "the oldest goes first");
    busy_turns(&mut manager, BOUND - 1);
    assert_eq!(joined(&manager), [true, false]);
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [true, true]);
}

// Batches open and close in step with the turns a live replay and the queue
// share. Neither may be left with only the turns inside a batch.
#[tokio::test]
async fn a_counted_client_joins_beside_a_live_replay() {
    for offset in [0, 1] {
        let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND);
        assert_eq!(joined(&manager), [true, false]);
        manager.initial_member_replays.registration_behind_turns = BEHIND_TURNS_BEFORE_SEAL;
        let mut turn = |manager: &mut RibManager| {
            if !manager.service_initial_member_replay() {
                busy_turns(manager, 1);
            }
            while joiners.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
        };
        for _ in 0..offset {
            manager.handle_update(flowspec_feed(10));
            turn(&mut manager);
            drain_route_chunks(&mut manager);
        }
        for index in 0..2 {
            manager.handle_update(flowspec_feed(index));
            assert!(!manager.pending_route_batches.is_empty());
            turn(&mut manager);
            drain_route_chunks(&mut manager);
            assert!(manager.pending_route_batches.is_empty());
            turn(&mut manager);
        }
        assert!(manager.is_initial_member_replay(receiver(1)), "still live");
        assert_eq!(joined(&manager), [true, true], "offset={offset}");
    }
}

/// Two live replays of one group, the first of them at the front.
fn two_replays() -> (RibManager, mpsc::Sender<RibUpdate>, Received, [Received; 2]) {
    let (mut manager, tx, incumbent, joiners) = waiting(BOUND);
    busy_turns(&mut manager, BOUND);
    assert_eq!(joined(&manager), [true, true]);
    (manager, tx, incumbent, joiners)
}

// The first client has only End-of-RIB left. The turns between batches must
// not all go to the client that still has its whole table to send.
#[tokio::test]
async fn end_of_rib_does_not_wait_for_another_clients_table() {
    for offset in [0, 1] {
        let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND);
        manager.handle_update(flowspec_feed(0));
        for _ in 0..100 {
            manager.service_initial_member_replay();
            while joiners[0].try_recv().is_ok() {}
        }
        drain_route_chunks(&mut manager);
        busy_turns(&mut manager, BOUND);
        assert_eq!(joined(&manager), [true, true]);
        let mut turn = |manager: &mut RibManager| {
            manager.wake_initial_member_replay();
            assert!(manager.service_initial_member_replay());
            while joiners.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
        };
        for index in 0..offset + 4 {
            manager.handle_update(flowspec_feed(index));
            turn(&mut manager);
            drain_route_chunks(&mut manager);
            if index >= offset {
                turn(&mut manager);
            }
        }
        assert!(!manager.is_initial_member_replay(receiver(1)), "{offset}");
        assert!(manager.is_initial_member_replay(receiver(2)), "{offset}");
    }
}

// Every other turn finds changes that are not in the group table yet, so no
// replay can use it. Two clients must share the turns that are left.
#[tokio::test]
async fn two_replays_share_the_turns_between_batches() {
    let (mut manager, _tx, _incumbent, mut joiners) = two_replays();
    let mut rows = [0; 2];
    let mut ended = false;
    for index in 0..100 {
        // Two chunks: the first leaves its one change undistributed.
        let routes = (0..1_025)
            .map(|slot| {
                let pref = if slot == 0 { 200 + index } else { 50 };
                route(prefixes(slot)[0], OTHER, pref)
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
        assert!(manager.process_next_route_chunk());
        assert!(manager.unicast_distribution_pending());
        assert!(manager.service_initial_member_replay());
        drain_route_chunks(&mut manager);
        assert!(manager.service_initial_member_replay());
        for (rx, rows) in joiners.iter_mut().zip(&mut rows) {
            while let Ok(update) = rx.try_recv() {
                *rows += update.announce.len();
                ended |= !update.end_of_rib.is_empty();
            }
        }
        if ended {
            break;
        }
    }
    assert!(ended);
    assert!(rows.iter().all(|&rows| rows > 0), "{rows:?}");
}

#[tokio::test]
async fn a_counted_client_that_leaves_passes_its_turn_to_the_next() {
    let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND - 1);
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [false, true]);
    assert!(joiners[0].try_recv().is_err());
    assert!(manager.pending_initial_registrations.is_empty());
    // With nobody waiting, further turns find nothing to do.
    busy_turns(&mut manager, 2 * BOUND);
    assert_eq!(joined(&manager), [false, true]);
}

#[tokio::test]
async fn a_counted_client_that_flaps_joins_with_its_new_session() {
    let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND - 1);
    for peer in [receiver(1), receiver(2)] {
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 1,
        });
    }
    let (up, mut renewed) = peer_up(receiver(1), 2, false);
    manager.handle_update(up);
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [true, false]);
    while manager.initial_member_replays.runnable() {
        manager.service_initial_member_replay();
        while renewed.try_recv().is_ok() {}
    }
    assert!(joiners[0].try_recv().is_err(), "the old session got rows");
}

// The reload gives the client a policy no published group has. It must build
// that table in the founder's turns, not in the turn it was counted for.
#[tokio::test]
async fn a_counted_client_with_a_reloaded_policy_waits_for_its_new_table() {
    const TAG: u32 = 0xfde8_0031;
    let (mut manager, _tx, _incumbent, mut joiners) = waiting(BOUND - 1);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: receiver(1),
        export_policy: Some(community_chain(TAG)),
        reply,
    });
    assert!(response.try_recv().is_ok());
    busy_turns(&mut manager, 1);
    assert_eq!(joined(&manager), [false, true], "the next client's turn");
    let mut rows = 0;
    for _ in 0..1_000 {
        if !manager.service_initial_member_replay() {
            busy_turns(&mut manager, 1);
        }
        while let Ok(update) = joiners[0].try_recv() {
            assert!(
                update
                    .announce
                    .iter()
                    .all(|r| r.communities().contains(&TAG))
            );
            rows += update.announce.len();
        }
        while joiners[1].try_recv().is_ok() {}
    }
    assert_eq!(rows, 4 * REGISTRATION_PAGE_SIZE);
}

// A queue that waits for replay slots alone does no work on busy turns. The
// count is kept, so the first slot that frees goes to the client at once.
#[tokio::test]
async fn a_client_waiting_for_a_replay_slot_keeps_its_count() {
    use crate::manager::peer_lifecycle::MAX_JOIN_COHORT;

    let (mut manager, tx, _incumbent) = published(4, false);
    let mut receivers = Vec::new();
    for n in 1..=u8::try_from(MAX_JOIN_COHORT).unwrap() {
        let (up, rx) = peer_up(receiver(n), 1, false);
        manager.handle_update(up);
        receivers.push(rx);
    }
    tx.try_send(feed(0)).unwrap();
    let last = receiver(100);
    let (up, _rx) = peer_up(last, 1, false);
    manager.handle_update(up);
    busy_turns(&mut manager, BOUND);
    assert_eq!(manager.pending_initial_registrations, [last]);
    // A busy walk skips clients, so only the idle one parks the queue.
    assert!(manager.registration_runnable());
    while manager.registration_runnable() {
        manager.advance_pending_initial_registration();
    }
    assert!(manager.grouped_member_of(last).is_none());
    busy_turns(&mut manager, 2 * BOUND);
    assert!(
        !manager.registration_runnable(),
        "a busy turn woke the queue"
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    busy_turns(&mut manager, 1);
    assert!(manager.grouped_member_of(last).is_some());
}
