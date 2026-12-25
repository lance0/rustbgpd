//! What the wait for the denied-path records must not hold back.
use super::pages::reload_command;
use super::*;
use crate::manager::slice_timing::group_work;

const ROWS: u16 = 2048;

fn entries() -> usize {
    let work = group_work();
    work.get("denial_record_entries").copied().unwrap_or(0)
}

fn source(n: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(192, 0, 2, n))
}

fn announced(from: u8, rows: std::ops::Range<u16>, med: u32) -> RibUpdate {
    let address = Ipv4Addr::new(192, 0, 2, from);
    let routes = rows.map(|i| {
        let mut route = make_route_with_lp(prefix(i), address, 100);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Med(med));
        });
        route
    });
    test_routes_received(source(from), routes.collect())
}

/// `clients` just moved to a policy that denies every path of source 3. Only
/// the first page of their records is written.
fn moved(clients: u8, rows: u16) -> (Exchange, PolicyChain) {
    let ids: Vec<u8> = (1..=clients).collect();
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &ids, PER_CLIENT_BEST);
    let manager = &mut exchange.manager;
    manager.handle_update(announced(3, 0..rows, 1));
    drain_route_chunks(manager);
    let new = denying(NEW, |entry| entry.match_local_pref_le = Some(100));
    manager.first_group_build_min_routes = 1;
    let (command, mut response) = reload_command(&exchange.members, &new);
    manager.handle_update(command);
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
    exchange.read();
    (exchange, new)
}

type Restored = oneshot::Receiver<
    Result<Vec<crate::update::PeerExportPolicyRestoreReceipt>, crate::RibCommandError>,
>;

fn restore(peers: &[PeerId], policy: &PolicyChain) -> (RibUpdate, Restored) {
    let (reply, response) = oneshot::channel();
    let command = RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(peers, policy),
        reply,
    };
    (command, response)
}

/// The caller of a waiting reload gave up. The command does nothing any more
/// when it runs, so it must not hold what is behind it.
#[test]
fn an_abandoned_reload_waits_for_no_records() {
    let (mut exchange, _) = moved(8, ROWS);
    let (second, response) = reload_command(&exchange.members, &community_chain(OLD + 7));
    let manager = &mut exchange.manager;
    manager.handle_update(second);
    assert!(manager.held_for_denial_records().is_some());
    drop(response);
    let command = manager.take_first_group_deferred_intent();
    let command = command.expect("an abandoned reload still waits");
    manager.handle_update(command);
    assert!(manager.first_group_deferred_intents.is_empty());
    assert!(manager.first_group_build.is_none());
}

/// The caller gives up while a message is being admitted. What holds the
/// queue does not change before the next turn, so a question about the end of
/// a session, which must follow that end, does not pass it.
#[test]
fn cancelling_during_admission_does_not_pass_a_retained_session_end() {
    let (mut exchange, _) = moved(8, ROWS);
    let peer = exchange.members[2];
    let (second, response) = reload_command(&exchange.members, &community_chain(OLD + 7));
    let manager = &mut exchange.manager;
    manager.handle_update(second);
    assert!(manager.held_for_denial_records().is_some());
    exchange
        .primary
        .try_send(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        })
        .unwrap();
    assert!(manager.try_recv_primary().is_none());
    assert!(manager.session_end_retained());
    let (reply, mut answer) = oneshot::channel();
    exchange
        .primary
        .try_send(RibUpdate::ConfirmImportRollbackTeardown {
            peer,
            session_id: 0,
            reply,
        })
        .unwrap();
    let receiver = std::sync::Mutex::new(Some(response));
    manager.test_admission_hook = Some(Arc::new(move |_| {
        receiver.lock().unwrap().take();
    }));
    if let Some(read) = manager.try_recv_primary() {
        manager.handle_update(read);
    }
    manager.test_admission_hook = None;
    while let Some(intent) = manager.take_first_group_deferred_intent() {
        manager.handle_update(intent);
    }
    if let Some(read) = manager.try_recv_primary() {
        manager.handle_update(read);
    }
    assert_eq!(
        answer.try_recv(),
        Ok(crate::update::ImportRollbackTeardown::Confirmed {
            peer,
            session_id: 0
        })
    );
}

/// Rolling back a reload that never ran moves nobody.
#[test]
fn a_rollback_that_moves_nobody_waits_for_no_records() {
    let (mut exchange, installed) = moved(8, ROWS);
    let (command, mut response) = restore(&exchange.members, &installed);
    let manager = &mut exchange.manager;
    manager.handle_update(command);
    let answered = response.try_recv();
    assert!(answered.is_ok(), "waits for records that it does not need");
    // Nothing of the records was lost or told twice.
    while manager.advance_denial_records() {}
    for &member in &exchange.members {
        let record = retained_policy_rejection_keys(manager, member);
        assert_eq!(record.len(), usize::from(ROWS));
        let told = manager.route_event_history.iter().filter(|event| {
            event.event_type == RouteEventType::PolicyFiltered
                && event.target_peer == Some(member.addr())
        });
        assert!(told.count() <= usize::from(ROWS));
    }
}

/// The peer manager gives up on a waiting reload and sends the rollback, as
/// `restore_export_policies_in_rib` does. Counts the record entries read
/// before the rollback is answered, through the actor.
#[tokio::test]
async fn the_rollback_of_a_reload_that_timed_out_is_prompt() {
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let (exchange, installed) = moved(8, ROWS);
    let Exchange {
        manager,
        primary,
        members,
        feeds: _feeds,
        ..
    } = exchange;
    let (second, response) = reload_command(&members, &community_chain(OLD + 7));
    primary.try_send(second).unwrap();
    let mut response = Some(response);
    let (command, mut restored) = restore(&members, &installed);
    let (clean, handoff) = oneshot::channel();
    let mut handoff = Some(handoff);
    let mut first = Some(RibUpdate::RestorePeerExportPolicies {
        replacements: batch_replacements(&members, &installed),
        reply: clean,
    });
    let mut command = Some(command);
    let mut primary = Some(primary);
    let mut actor = Box::pin(manager.run_actor());
    let (mut polls, mut from, mut read) = (0, 0, None);
    let manager = std::future::poll_fn(|cx| {
        cx.waker().wake_by_ref();
        polls += 1;
        assert!(polls < 50_000);
        let polled = std::future::Future::poll(actor.as_mut(), cx);
        if polls == 10 {
            assert!(response.as_mut().unwrap().try_recv().is_err());
            response.take();
            from = entries();
            primary
                .as_ref()
                .unwrap()
                .try_send(first.take().unwrap())
                .unwrap();
        }
        if let Some(waiting) = &mut handoff
            && let Ok(outcome) = waiting.try_recv()
        {
            handoff.take();
            outcome.unwrap();
            primary
                .as_ref()
                .unwrap()
                .try_send(command.take().unwrap())
                .unwrap();
        }
        if read.is_none() && restored.try_recv().is_ok() {
            read = Some(entries() - from);
            primary.take();
        }
        polled
    })
    .await;
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    let read = read.expect("the rollback was answered");
    let all = usize::from(ROWS) * members.len();
    drop(manager);
    assert!(read < all / 4, "{read} of {all}");
}

/// The clients that a reload waits for are looked up when it arrives, not
/// again for each page or each message that passes it.
#[test]
fn a_waiting_reload_looks_up_its_clients_once() {
    let (mut exchange, _) = moved(8, ROWS);
    let manager = &mut exchange.manager;
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let checks = || {
        let work = group_work();
        work.get("awaited_client_checks").copied().unwrap_or(0)
    };
    let before = checks();
    // The other half of the clients has its records written first.
    let (second, mut response) = reload_command(&exchange.members[4..], &community_chain(OLD + 7));
    manager.handle_update(second);
    let mut pages = 0;
    while manager.held_for_denial_records().is_some() {
        manager.handle_update(announced(4, 0..1, pages));
        drain_route_chunks(manager);
        manager.advance_denial_records();
        pages += 1;
    }
    assert!(pages > 100, "{pages}");
    assert_eq!(checks() - before, 4);
    run_held_reload(manager);
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    assert!(response.try_recv().unwrap().is_ok());
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// A waiting client that leaves its group on its own gets the rest of its
/// record there. The reload waits for the others only.
#[test]
fn a_reload_does_not_wait_for_a_client_that_left() {
    let (mut exchange, _) = moved(3, ROWS);
    let manager = &mut exchange.manager;
    let (second, _response) = reload_command(&exchange.members[1..2], &community_chain(OLD + 7));
    manager.handle_update(second);
    assert!(manager.held_for_denial_records().is_some());
    manager.settle_denial_record(exchange.members[1]);
    assert!(manager.held_for_denial_records().is_none());
    assert!(manager.denial_record_pending(exchange.members[2]));
}

thread_local! {
    static AT_TOP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LONGEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The pages owed after a long departure look at the timers in between. With
/// no time for a second page in a turn, each page is a turn of its own.
#[tokio::test]
async fn pages_after_a_departure_still_serve_timers() {
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    let (mut exchange, _) = moved(8, 8192);
    register_test_peer(&mut exchange.manager, source(9), 0);
    exchange
        .manager
        .handle_update(announced(9, 10_000..30_000, 1));
    drain_route_chunks(&mut exchange.manager);
    exchange.read();
    crate::loc_rib::TEST_PAGE_ROWS.set(16);
    AT_TOP.set(entries());
    LONGEST.set(0);
    exchange.manager.flush_poll_budget = std::time::Duration::ZERO;
    exchange.manager.actor_turn_check = Some(|_| {
        let now = entries();
        LONGEST.set(LONGEST.get().max(now - AT_TOP.replace(now)));
    });
    let Exchange {
        manager,
        primary,
        members,
        mut feeds,
        mut wire,
    } = exchange;
    let (second, mut response) = reload_command(&members, &community_chain(OLD + 7));
    primary.try_send(second).unwrap();
    primary
        .try_send(RibUpdate::PeerDown {
            peer: source(9),
            session_id: 0,
        })
        .unwrap();
    primary.try_send(announced(3, 0..10, 7)).unwrap();
    let mut primary = Some(primary);
    let mut actor = Box::pin(manager.run_actor());
    std::future::poll_fn(|cx| {
        cx.waker().wake_by_ref();
        let polled = std::future::Future::poll(actor.as_mut(), cx);
        for (rx, wire) in feeds.iter_mut().zip(&mut wire) {
            read_feed(rx, wire);
        }
        if response.try_recv().is_ok() {
            primary.take();
        }
        polled
    })
    .await;
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    assert!(entries() > 8 * 8192);
    assert!(LONGEST.get() <= 16, "{} entries in a turn", LONGEST.get());
}

/// Nothing else wakes the actor when the caller gives up. Its next turn
/// takes the command out of the queue, while the records are still written,
/// also if a new session behind the reload stopped the queue.
#[tokio::test]
async fn a_quiet_actor_notices_an_abandoned_reload() {
    for sealed in [false, true] {
        Box::pin(notices_an_abandoned_reload(sealed)).await;
    }
}

async fn notices_an_abandoned_reload(sealed: bool) {
    thread_local! {
        /// Whether a command waits, records are missing and input is stopped.
        static SEEN: std::cell::Cell<[bool; 3]> = const { std::cell::Cell::new([false; 3]) };
    }
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let (exchange, _) = moved(8, ROWS);
    let Exchange {
        mut manager,
        primary,
        members,
        feeds: _feeds,
        ..
    } = exchange;
    manager.flush_poll_budget = std::time::Duration::ZERO;
    manager.actor_turn_check = Some(|manager| {
        SEEN.set([
            !manager.first_group_deferred_intents.is_empty(),
            manager.denial_records_runnable(),
            manager.first_group_commit_remaining == Some(0),
        ]);
    });
    let (second, response) = reload_command(&members, &community_chain(OLD + 7));
    primary.try_send(second).unwrap();
    let (messages, _again) = client_up(4, 1, &community_chain(OLD + 7), PER_CLIENT_BEST);
    if sealed {
        for message in messages {
            primary.try_send(message).unwrap();
        }
    }
    let mut actor = Box::pin(manager.run_actor());
    let mut polls = async |count: usize| {
        for _ in 0..count {
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(actor.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
    };
    polls(20).await;
    assert_eq!(SEEN.get(), [true, true, sealed]);
    drop(response);
    polls(10).await;
    assert_eq!(SEEN.get(), [false, true, false]);
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

type StillOwed = fn(&RibManager) -> bool;

/// What happens to the queue while the reload waits.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Meanwhile {
    /// A source with a large table leaves, so the pages have much time to
    /// catch up on.
    Departure,
    /// The new session of a client in the reload stops the queue.
    NewSession,
    /// Only the end of such a session waits behind the reload.
    SessionEnd,
    /// Ordinary input.
    Routes,
}

/// Turns and record entries before some work is done that comes due while a
/// reload waits. `due` tells whether it is still owed. It must not take until
/// the end of the wait. The clock goes on by `step` with every poll.
async fn wait_of_due_work(
    meanwhile: Meanwhile,
    step: std::time::Duration,
    prepare: impl FnOnce(&mut RibManager, PeerId),
    due: StillOwed,
) -> (usize, usize) {
    use std::cell::Cell;
    thread_local! {
        static DUE: Cell<Option<StillOwed>> = const { Cell::new(None) };
        static BEGUN: Cell<bool> = const { Cell::new(false) };
        static TURNS: Cell<usize> = const { Cell::new(0) };
        static DONE: Cell<bool> = const { Cell::new(false) };
        static ROUTES: Cell<bool> = const { Cell::new(false) };
    }
    DUE.set(Some(due));
    ROUTES.set(meanwhile == Meanwhile::Routes);
    BEGUN.set(false);
    TURNS.set(0);
    DONE.set(false);
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    let (mut exchange, _) = moved(8, 4096);
    register_test_peer(&mut exchange.manager, source(9), 0);
    let table = announced(9, 10_000..20_000, 1);
    exchange.manager.handle_update(table);
    drain_route_chunks(&mut exchange.manager);
    exchange.read();
    let Exchange {
        mut manager,
        primary,
        members,
        feeds: _feeds,
        ..
    } = exchange;
    prepare(&mut manager, members[0]);
    assert!(due(&manager));
    manager.actor_turn_check = Some(|manager| {
        let due = DUE.get().unwrap()(manager);
        let waits = manager.held_for_denial_records().is_some();
        let event = ROUTES.get()
            || manager.source_departure.is_some()
            || manager.first_group_commit_remaining == Some(0)
            || manager.session_end_retained();
        if !BEGUN.get() {
            assert!(due);
            BEGUN.set(waits && event);
        } else if manager.source_departure.is_none() && due {
            assert!(waits, "done only after the wait");
            TURNS.set(TURNS.get() + 1);
        } else if !due {
            DONE.set(true);
        }
    });
    let third = community_chain(OLD + 7);
    let (second, _response) = reload_command(&members, &third);
    primary.try_send(second).unwrap();
    let down = |peer| RibUpdate::PeerDown {
        peer,
        session_id: 0,
    };
    let (session, _again) = client_up(4, 1, &third, PER_CLIENT_BEST);
    match meanwhile {
        Meanwhile::Departure => primary.try_send(down(source(9))).unwrap(),
        Meanwhile::NewSession => session
            .into_iter()
            .for_each(|message| primary.try_send(message).unwrap()),
        Meanwhile::SessionEnd => primary.try_send(down(members[3])).unwrap(),
        Meanwhile::Routes => {}
    }
    let mut actor = Box::pin(manager.run_actor());
    let (mut from, mut med) = (None, 0);
    for _ in 0..20_000 {
        // There is always input for the next turn.
        while meanwhile != Meanwhile::SessionEnd && primary.max_capacity() - primary.capacity() < 2
        {
            med += 1;
            primary.try_send(announced(4, 0..1, med)).unwrap();
        }
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(actor.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        if DONE.get() {
            crate::loc_rib::TEST_PAGE_ROWS.set(1024);
            return (TURNS.get(), entries() - from.expect("the wait began"));
        }
        if from.is_some() {
            tokio::time::advance(step).await;
        } else if BEGUN.get() {
            from = Some(entries());
            tokio::time::advance(std::time::Duration::from_secs(2)).await;
        }
    }
    panic!("the work was never done");
}

const STEP: std::time::Duration = std::time::Duration::from_millis(5);

/// `peer` could not take an End-of-RIB, and now can. Its retry comes later.
fn owe_marker(manager: &mut RibManager, peer: PeerId) {
    let family = (Afi::Ipv4, Safi::Unicast);
    let writer = manager.outbound_peers[&peer].clone();
    let permits: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    manager.owe_eor(peer, family);
    manager.settle_unicast_release_eor(peer, family, false);
    drop(permits);
}

/// Eight more peers without a shared table are owed `routes` routes.
fn owe_routes(
    routes: u16,
    feeds: std::sync::mpsc::Sender<mpsc::Receiver<OutboundRouteUpdate>>,
) -> impl FnOnce(&mut RibManager, PeerId) {
    move |manager, _| {
        manager.test_force_ungrouped = true;
        let limit = manager.outbound_row_credit();
        let spent: Vec<_> = (20..28)
            .map(|n| {
                let (out, feed) = mpsc::channel(64);
                manager.handle_update(test_peer_up(source(n), 0, out));
                feeds.send(feed).unwrap();
                crate::OutboundCharge::new(&manager.outbound_credit_handle(source(n)), limit)
            })
            .collect();
        let routes = (5000..5000 + routes)
            .map(|i| make_route_with_lp(prefix(i), Ipv4Addr::new(192, 0, 2, 3), 200))
            .collect();
        manager.handle_update(test_routes_received(source(3), routes));
        drain_route_chunks(manager);
        assert_eq!(manager.owing_peers.len(), 8);
        drop(spent);
    }
}

/// An End-of-RIB whose retry is due goes out between two pages.
#[tokio::test(start_paused = true)]
async fn a_due_marker_does_not_wait_with_the_reload() {
    for meanwhile in [Meanwhile::Departure, Meanwhile::NewSession] {
        let due = RibManager::marker_retry_pending;
        let (turns, _) = Box::pin(wait_of_due_work(meanwhile, STEP, owe_marker, due)).await;
        assert!(turns <= 3, "{meanwhile:?}: {turns}");
    }
}

/// So does a resync that is due.
#[tokio::test(start_paused = true)]
async fn a_due_resync_does_not_wait_with_the_reload() {
    for meanwhile in [Meanwhile::Departure, Meanwhile::NewSession] {
        let dirty = |manager: &mut RibManager, peer: PeerId| {
            manager.dirty_peers.insert(peer);
        };
        let due = |manager: &RibManager| !manager.dirty_peers.is_empty();
        let (turns, _) = Box::pin(wait_of_due_work(meanwhile, STEP, dirty, due)).await;
        assert!(turns <= 3, "{meanwhile:?}: {turns}");
    }
}

/// A turn sends part of what one client is owed, and leaves the next one to
/// queued input. That input waits, so the other clients get their part.
#[tokio::test(start_paused = true)]
async fn owed_routes_do_not_wait_with_the_reload() {
    for meanwhile in [Meanwhile::Departure, Meanwhile::NewSession] {
        let (feeds, _feeds) = std::sync::mpsc::channel();
        let owe = |manager: &mut RibManager, peer: PeerId| {
            manager.flush_poll_budget = std::time::Duration::ZERO;
            owe_routes(1, feeds)(manager, peer);
        };
        // The clients have their turns in order.
        let due = |manager: &RibManager| manager.owing_cursor != Some(source(24));
        let (turns, _) = Box::pin(wait_of_due_work(meanwhile, STEP, owe, due)).await;
        assert!(turns <= 24, "{meanwhile:?}: {turns}");
    }
}

/// Uses up what eight peers may be sent, so a resync polls for them every
/// 10 ms and sends nothing.
fn spend_credit(manager: &mut RibManager) -> Vec<crate::OutboundCharge> {
    let limit = manager.outbound_row_credit();
    let spent = (20..28)
        .map(|n| crate::OutboundCharge::new(&manager.outbound_credit_handle(source(n)), limit))
        .collect();
    assert!(manager.owing_runnable() && !manager.owing_tick_due());
    spent
}

/// Whole tables that go out again, or peers without credit, keep a resync due
/// every 10 ms, which is less than the pages take to catch up, or than one
/// slow page takes. The End-of-RIB still gets its turn.
#[tokio::test(start_paused = true)]
async fn a_busy_resync_leaves_turns_for_a_due_marker() {
    for (meanwhile, step, idle) in [
        (Meanwhile::Departure, 3, false),
        (Meanwhile::Departure, 11, false),
        (Meanwhile::Departure, 11, true),
        (Meanwhile::NewSession, 11, false),
        (Meanwhile::NewSession, 11, true),
    ] {
        let (feeds, _feeds) = std::sync::mpsc::channel();
        let (keep, _kept) = std::sync::mpsc::channel();
        let owe = |manager: &mut RibManager, peer: PeerId| {
            crate::loc_rib::TEST_PAGE_ROWS.set(64);
            owe_routes(1, feeds)(manager, peer);
            if idle {
                keep.send(spend_credit(manager)).unwrap();
            } else {
                manager.dirty_peers.extend((20..28).map(source));
            }
            owe_marker(manager, peer);
        };
        let time = std::time::Duration::from_millis(step);
        let due = RibManager::marker_retry_pending;
        let (turns, _) = Box::pin(wait_of_due_work(meanwhile, time, owe, due)).await;
        assert!(turns <= 5, "{meanwhile:?} {step} {idle}: {turns}");
    }
}

/// A long resync leaves turns to input. The pages do not make up for its time
/// as well, or no input would get one. So does a resync that has nothing to
/// send, but is due again after each slow page.
#[tokio::test(start_paused = true)]
async fn a_busy_resync_leaves_turns_for_input() {
    thread_local! {
        static TAKEN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static FEEDS: std::cell::RefCell<Vec<mpsc::Receiver<OutboundRouteUpdate>>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    for (step, idle) in [(1, false), (11, true)] {
        TAKEN.set(0);
        let (feeds, owed_feeds) = std::sync::mpsc::channel();
        let (keep, _kept) = std::sync::mpsc::channel();
        let owe = |manager: &mut RibManager, peer: PeerId| {
            crate::loc_rib::TEST_PAGE_ROWS.set(64);
            owe_routes(8192, feeds)(manager, peer);
            FEEDS.set(owed_feeds.try_iter().collect());
            // The clients read after each turn. A resync sends each of them
            // at most this much, however fast the build is.
            manager.outbound_row_credit_override = Some(1024);
            if idle {
                keep.send(spend_credit(manager)).unwrap();
            }
            manager.test_primary_update_hook = Some(Arc::new(|update| {
                let routes = matches!(update, RibUpdate::RoutesReceived { .. });
                TAKEN.set(TAKEN.get() + usize::from(routes));
            }));
        };
        let due = |manager: &RibManager| {
            FEEDS.with_borrow_mut(|feeds| {
                for feed in feeds {
                    while feed.try_recv().is_ok() {}
                }
            });
            let waits = TAKEN.get() < 6;
            assert!(
                !waits || !manager.owing_peers.is_empty(),
                "after the resync"
            );
            waits
        };
        let time = std::time::Duration::from_millis(step);
        Box::pin(wait_of_due_work(Meanwhile::Routes, time, owe, due)).await;
    }
}

/// The end of a session waits behind the reload, and a hold that ends by time
/// waits for both. Neither keeps an End-of-RIB back that is due meanwhile.
#[tokio::test(start_paused = true)]
async fn an_expiry_behind_the_reload_waits_alone() {
    let owe = |manager: &mut RibManager, peer: PeerId| {
        let soon = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        manager.orf_eor_hold.insert(source(9), soon);
        owe_marker(manager, peer);
    };
    let due = |manager: &RibManager| {
        assert!(!manager.orf_eor_hold.is_empty(), "expired too early");
        manager.marker_retry_pending()
    };
    let (turns, _) = Box::pin(wait_of_due_work(Meanwhile::SessionEnd, STEP, owe, due)).await;
    assert!(turns <= 4, "{turns}");
}

/// A client that was joining before the queue stopped goes on.
#[tokio::test(start_paused = true)]
async fn a_joining_client_does_not_wait_with_the_reload() {
    let (feeds, _feeds) = std::sync::mpsc::channel();
    let join = |manager: &mut RibManager, _: PeerId| {
        let (messages, feed) = client_up(9, 0, &community_chain(OLD + 9), PER_CLIENT_BEST);
        feeds.send(feed).unwrap();
        // With input in the queue, its table waits for a turn of the actor.
        manager.initial_dump_defer_min_routes = 0;
        manager.parked.put(announced(4, 0..1, 0));
        for message in messages {
            manager.handle_update(message);
        }
    };
    let due = |manager: &RibManager| {
        manager.registration_runnable() || manager.first_group_build.is_some()
    };
    let (turns, _) = Box::pin(wait_of_due_work(Meanwhile::NewSession, STEP, join, due)).await;
    assert!(turns <= 30, "{turns}");
}

/// Several paths of one source for a route, by path id. Records and events
/// written in small pages equal those written at once, path by path, except
/// for routes that input changed.
#[expect(
    clippy::too_many_lines,
    reason = "three reloads with input run the same way in both modes"
)]
#[test]
fn every_add_path_id_is_recorded_as_at_once() {
    const FEW: u16 = 48;
    let set = |seed: u32, i: u16, id: u32| {
        let mut state = seed
            .wrapping_mul(0x9E37_79B9)
            .wrapping_add(u32::from(i) * 977 + id * 131);
        state ^= state >> 15;
        state = state.wrapping_mul(0x2C1B_3C6D);
        state ^= state >> 12;
        (!state.is_multiple_of(5)).then_some(100 + 50 * (state / 5 % 6))
    };
    let batch = |seed: u32, from: u8, only: &dyn Fn(u16) -> bool| {
        let address = Ipv4Addr::new(192, 0, 2, from);
        let mut update = test_routes_received(source(from), vec![]);
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        for i in (0..FEW).filter(|&i| only(i)) {
            for id in 1..=4 {
                match set(seed + u32::from(from), i, id) {
                    Some(pref) => {
                        let mut route = make_route_with_lp(prefix(i), address, pref);
                        route.path_id = id;
                        announced.push(route);
                    }
                    None => withdrawn.push((Prefix::V4(prefix(i)), id)),
                }
            }
        }
        update
    };
    let deny = |tag, pref| denying(tag, |entry| entry.match_local_pref_le = Some(pref));
    let mut lines = 0;
    for seed in 0..40_u32 {
        let run = |paged: bool| {
            let mut exchange = Exchange::with_clients(&deny(OLD, 150), &[1, 2, 3], PER_CLIENT_BEST);
            for from in 3..=5 {
                let update = batch(seed * 7, from, &|_| true);
                exchange.manager.handle_update(update);
                drain_route_chunks(&mut exchange.manager);
            }
            exchange.read();
            exchange.manager.route_event_history.clear();
            let members = exchange.members.clone();
            let mut told = BTreeMap::new();
            let mut input = seed * 7;
            for (tag, pref) in [(NEW, 300), (OLD + 5, 200), (OLD + 6, 250)] {
                let manager = &mut exchange.manager;
                let policy = deny(tag, pref);
                crate::loc_rib::TEST_PAGE_ROWS.set(if paged { 7 } else { 1024 });
                manager.first_group_build_min_routes = 1;
                let (command, mut answer) = reload_command(&members, &policy);
                manager.handle_update(command);
                run_held_reload(manager);
                while manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                }
                let pending = answer.try_recv().unwrap().unwrap();
                while manager.optional_destination_retirement_active() {
                    manager.advance_optional_destination_retirement();
                }
                crate::loc_rib::TEST_PAGE_ROWS.set(1024);
                finish_paced_replacements(manager, pending, &policy);
                while !paged && manager.advance_denial_records() {}
                for n in 0..4_u16 {
                    input += 1;
                    let from = 3 + u8::try_from(input % 3).unwrap();
                    let update = batch(input * 13, from, &|i| i % 12 == n);
                    exchange.manager.handle_update(update);
                    drain_route_chunks(&mut exchange.manager);
                    crate::loc_rib::TEST_PAGE_ROWS.set(if paged { 7 } else { 1024 });
                    exchange.manager.advance_denial_records();
                    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
                    exchange.read();
                }
            }
            while exchange.manager.advance_denial_records() {}
            for event in &exchange.manager.route_event_history {
                if event.event_type == RouteEventType::PolicyFiltered {
                    let path = (event.target_peer, event.peer, event.prefix, event.path_id);
                    *told.entry(path).or_insert(0_usize) += 1;
                }
            }
            let records: Vec<_> = members
                .iter()
                .map(|&peer| retained_policy_rejection_keys(&exchange.manager, peer))
                .collect();
            assert!(exchange.manager.dirty_peers.is_empty());
            (exchange.wire, records, told)
        };
        let (paged, whole) = (run(true), run(false));
        assert_eq!(paged.0, whole.0, "seed {seed}: routes");
        assert_eq!(paged.1, whole.1, "seed {seed}: records");
        for key in paged.2.keys().chain(whole.2.keys()) {
            let [in_pages, once] =
                [&paged.2, &whole.2].map(|told| told.get(key).copied().unwrap_or(0));
            assert!(in_pages <= once, "seed {seed} {key:?}: {in_pages} > {once}");
            let Prefix::V4(route) = key.2 else {
                unreachable!()
            };
            if route.addr.octets()[3] % 12 >= 4 {
                assert_eq!(in_pages, once, "seed {seed} {key:?}");
                lines += 1;
            }
        }
    }
    assert!(lines > 5000);
}

/// Timers that are due while a reload waits, with a session end beside the
/// queue or a new session of a waiting client at its head, stop nothing.
#[tokio::test]
async fn a_due_timer_does_not_stop_a_waiting_reload() {
    for case in 0..4 {
        let (exchange, _) = moved(8, ROWS);
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        let Exchange {
            mut manager,
            primary,
            members,
            mut feeds,
            mut wire,
        } = exchange;
        manager.handle_update(announced(4, 5000..5064, 1));
        drain_route_chunks(&mut manager);
        let third = community_chain(OLD + 7);
        let (second, mut response) = reload_command(&members, &third);
        primary.try_send(second).unwrap();
        primary
            .try_send(RibUpdate::PeerGracefulRestart {
                peer: source(4),
                session_id: 0,
                restart_time: 0,
                stale_routes_time: 0,
                gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            })
            .unwrap();
        if case % 2 == 1 {
            primary
                .try_send(RibUpdate::PeerDown {
                    peer: members[2],
                    session_id: 0,
                })
                .unwrap();
        }
        let mut again = None;
        if case >= 2 {
            let (messages, feed) = client_up(4, 1, &third, PER_CLIENT_BEST);
            again = Some(feed);
            for message in messages {
                primary.try_send(message).unwrap();
            }
        }
        for med in 2..6 {
            primary.try_send(announced(5, 0..20, med)).unwrap();
        }
        let mut primary = Some(primary);
        let mut actor = Box::pin(manager.run_actor());
        let mut polls = 0;
        let manager = std::future::poll_fn(|cx| {
            cx.waker().wake_by_ref();
            polls += 1;
            assert!(polls < 50_000, "case {case}: no reply");
            let polled = std::future::Future::poll(actor.as_mut(), cx);
            for (rx, wire) in feeds.iter_mut().zip(&mut wire) {
                read_feed(rx, wire);
            }
            if let Some(feed) = &mut again {
                while feed.try_recv().is_ok() {}
            }
            if polls > 20_000 && response.try_recv().is_ok() {
                primary.take();
            }
            polled
        })
        .await;
        assert!(manager.denial_records.is_empty());
        assert!(manager.first_group_deferred_intents.is_empty());
        assert!(
            manager.loc_rib.get(&Prefix::V4(prefix(5000))).is_none(),
            "case {case}"
        );
        assert_eq!(wire[0].len(), usize::from(ROWS), "case {case}");
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// A second reload begins to wait as soon as the first one is committed, all
/// in one turn. Its pages do not make up for the time that this took, or input
/// would get no turn during its wait.
#[tokio::test]
async fn a_second_wait_does_not_make_up_for_the_commit_before_it() {
    use std::cell::Cell;
    thread_local! {
        /// Counts from the first wait on: wait, commit, wait, done.
        static PHASE: Cell<u8> = const { Cell::new(0) };
        static TAKEN: Cell<usize> = const { Cell::new(0) };
    }
    PHASE.set(0);
    TAKEN.set(0);
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let (exchange, _) = moved(8, ROWS);
    let Exchange {
        mut manager,
        primary,
        members,
        mut feeds,
        mut wire,
    } = exchange;
    manager.first_group_build_min_routes = usize::MAX;
    manager.actor_turn_check = Some(|manager| {
        let waits = manager.held_for_denial_records().is_some();
        if waits != (PHASE.get() % 2 == 1) && PHASE.get() < 4 {
            PHASE.set(PHASE.get() + 1);
            if PHASE.get() == 2 {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        if PHASE.get() == 1 {
            // The first wait ends while its pages catch up.
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    manager.test_primary_update_hook = Some(Arc::new(|update| {
        let routes = matches!(update, RibUpdate::RoutesReceived { .. });
        TAKEN.set(TAKEN.get() + usize::from(routes && PHASE.get() == 3));
    }));
    let second = denying(OLD + 7, |entry| entry.match_local_pref_le = Some(100));
    let (command, _second) = reload_command(&members, &second);
    primary.try_send(command).unwrap();
    let (command, _third) = reload_command(&members, &community_chain(OLD + 8));
    primary.try_send(command).unwrap();
    let mut actor = Box::pin(manager.run_actor());
    let mut med = 0;
    for _ in 0..50_000 {
        while primary.max_capacity() - primary.capacity() < 2 {
            med += 1;
            primary.try_send(announced(4, 0..1, med)).unwrap();
        }
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(actor.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        for (rx, wire) in feeds.iter_mut().zip(&mut wire) {
            read_feed(rx, wire);
        }
        if PHASE.get() == 4 {
            break;
        }
    }
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    assert_eq!(PHASE.get(), 4, "both reloads waited");
    assert!(TAKEN.get() > 0, "no input during the second wait");
}

/// While a reload waits for records, the API deletes a client with an outbound
/// limit and adds it again, and the next limits are staged and committed. All
/// of it ends as it does without the wait: the added client has no limit, and
/// the other one the new limit.
#[test]
fn limits_behind_a_waiting_reload_apply_in_order() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    let run = |waits: bool| {
        let (mut exchange, _) = moved(8, ROWS);
        let [deleted, limited] = [exchange.members[1], exchange.members[2]];
        let manager = &mut exchange.manager;
        let old = limit_config(&[(deleted, Some(5), None), (limited, Some(5), None)], &[]);
        prepare(manager, 1, old).unwrap();
        apply(manager, 1, true).unwrap();
        while !waits && manager.advance_denial_records() {}
        let policy = community_chain(OLD + 7);
        let (second, mut reloaded) = reload_command(&exchange.members, &policy);
        manager.handle_update(second);
        assert_eq!(manager.held_for_denial_records().is_some(), waits);

        let (session, feed) = client_up(2, 1, &policy, PER_CLIENT_BEST);
        let (reply, mut prepared) = oneshot::channel();
        let (staged, mut stage) = oneshot::channel();
        let (applied, mut commit) = oneshot::channel();
        let ended = RibUpdate::PeerDown {
            peer: deleted,
            session_id: 0,
        };
        let removal = RibUpdate::ForgetOutboundPrefixLimit {
            txn: 2,
            owner: crate::OutboundPrefixLimitOwner::Neighbor(deleted.endpoint().unwrap()),
        };
        let limits = [
            RibUpdate::PrepareOutboundPrefixLimits {
                txn: 3,
                config: limit_config(&[(limited, Some(9), None)], &[]),
                reply,
            },
            RibUpdate::StageOutboundPrefixLimits {
                txn: 3,
                reply: staged,
            },
            RibUpdate::ApplyOutboundPrefixLimits {
                txn: 3,
                activate: true,
                reply: applied,
            },
        ];
        for message in [ended, removal].into_iter().chain(session).chain(limits) {
            exchange.primary.try_send(message).unwrap();
        }
        exchange.read();
        exchange.feeds[1] = feed;
        exchange.wire[1].clear();
        let mut quiet = 0;
        while quiet < 8 {
            let manager = &mut exchange.manager;
            let next = manager.try_recv_primary();
            let next = next.or_else(|| manager.take_first_group_deferred_intent());
            if let Some(message) = next {
                manager.handle_update(message);
            } else if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            } else if manager.optional_destination_retirement_active() {
                manager.advance_optional_destination_retirement();
            } else if manager.source_departure.is_some() {
                manager.advance_source_departure();
            } else if !manager.advance_denial_records() {
                manager.advance_pending_initial_registration();
                manager.resync_dirty_peers_bounded();
                quiet += 1;
                exchange.read();
                continue;
            }
            quiet = 0;
            exchange.read();
        }
        // Clients with a limit move on their own.
        let pending = reloaded.try_recv().unwrap().unwrap();
        assert_eq!(pending, [deleted, limited]);
        finish_paced_replacements(&mut exchange.manager, pending, &policy);
        exchange.read();
        while exchange.manager.resync_tick_pending() {
            exchange.manager.resync_dirty_peers_bounded();
            exchange.read();
        }
        prepared.try_recv().unwrap().unwrap();
        stage.try_recv().unwrap().unwrap();
        commit.try_recv().unwrap().unwrap();
        let limit = |peer| {
            let rows = exchange.manager.outbound_prefix_limit_rows(peer);
            rows.iter().find_map(|row| row.limit)
        };
        assert_eq!((limit(deleted), limit(limited)), (None, Some(9)));
        exchange.wire.iter().map(Wire::len).collect::<Vec<_>>()
    };
    let all = usize::from(ROWS);
    let expected = [all, all, 9, all, all, all, all, all];
    assert_eq!(
        (run(true), run(false)),
        (expected.to_vec(), expected.to_vec())
    );
}

/// Clients join while input never stops and the records of the last reload
/// are still written, with or without a reload that waits for those. A
/// client that catches up borrows the slot of the input, not that of the
/// records. Everything ends, and the tables and records are complete.
///
/// The order of the turns does not depend on the speed of the build: the
/// timers stand still, and pages and messages are taken one at a time.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one run with steady input, with and without the waiting reload"
)]
async fn joining_clients_records_and_a_waiting_reload_all_end_under_steady_input() {
    const JOINERS: u8 = 1;
    const FIRST: u8 = 30;
    const ROWS: u16 = 1024;
    const HOT: u16 = 96;
    const PAGE: u16 = 16;
    thread_local! {
        /// Turns in which a reload waited.
        static WAITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Catch-up turns that wrote a page of records too.
        static BESIDE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Catch-ups and record entries before the current turn.
        static LAST: std::cell::Cell<[usize; 2]> = const { std::cell::Cell::new([0; 2]) };
        /// Whether nothing is left to end.
        static ENDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    fn catch_ups() -> usize {
        let work = group_work();
        work.get("initial_replay_catch_ups").copied().unwrap_or(0)
    }
    let permitted = |rows: std::ops::Range<u16>, lap: u32| {
        let address = Ipv4Addr::new(192, 0, 2, 4);
        let routes = rows.map(|i| make_route_with_lp(prefix(i), address, 200 + lap));
        test_routes_received(source(4), routes.collect())
    };
    for reload in [false, true] {
        WAITS.set(0);
        let before = catch_ups();
        BESIDE.set(0);
        crate::loc_rib::TEST_PAGE_ROWS.set(usize::from(PAGE));
        let (mut exchange, _) = moved(12, ROWS);
        exchange.manager.handle_update(permitted(0..ROWS, 0));
        drain_route_chunks(&mut exchange.manager);
        exchange.read();
        let Exchange {
            mut manager,
            primary,
            mut members,
            mut feeds,
            mut wire,
        } = exchange;
        let older = members.clone();
        manager.actor_turn_check = Some(|manager| {
            let owed = manager.denial_records_runnable();
            let now = [catch_ups(), entries()];
            let last = LAST.replace(now);
            BESIDE.set(BESIDE.get() + usize::from(now[0] > last[0] && now[1] > last[1]));
            WAITS.set(WAITS.get() + usize::from(manager.held_for_denial_records().is_some()));
            let joined = |n| {
                let peer = peer_v4(Ipv4Addr::new(198, 51, 100, n));
                manager.grouped_member_of(peer).is_some() && !manager.is_initial_member_replay(peer)
            };
            ENDED.set(!owed && (FIRST..=FIRST + JOINERS).all(joined));
        });
        // Only clients without a policy get their first table in pages. One
        // of them is there before, and its table is complete.
        for n in FIRST..=FIRST + JOINERS {
            let ([control, mut up], rx) = client_up(n, 0, &community_chain(OLD), PER_CLIENT_BEST);
            let RibUpdate::PeerUp {
                peer,
                export_policy,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *export_policy = None;
            members.push(*peer);
            feeds.push(rx);
            wire.push(Wire::new());
            if n == FIRST {
                manager.handle_update(control);
                manager.handle_update(up);
                while manager.registration_runnable() || manager.first_group_build.is_some() {
                    manager.advance_pending_initial_registration();
                    if manager.first_group_build.is_some() {
                        manager.advance_first_group_build();
                    }
                }
                let first = manager.grouped_member_of(members[older.len()]);
                assert!(first.is_some());
                manager.initial_member_replays.min_routes = Some(1);
                manager.flush_poll_budget = std::time::Duration::ZERO;
            } else {
                primary.try_send(control).unwrap();
                primary.try_send(up).unwrap();
            }
        }
        let next = community_chain(OLD + 7);
        let mut response = reload.then(|| {
            let (command, response) = reload_command(&older, &next);
            primary.try_send(command).unwrap();
            response
        });
        let (mut primary, mut sent, mut polls) = (Some(primary), 0_u16, 0);
        // A joining client sends pages between distribution windows. How many
        // messages one window takes would depend on the speed of the build.
        manager.distribution_window_limits.messages = 1;
        LAST.set([catch_ups(), entries()]);
        // A run takes about seven polls for each page of the first records.
        let most_polls = 16 * older.len() * usize::from(ROWS / PAGE);
        let mut actor = Box::pin(manager.run_actor());
        let manager = std::future::poll_fn(|cx| {
            cx.waker().wake_by_ref();
            polls += 1;
            assert!(polls < most_polls, "reload={reload}");
            while let Some(input) = &primary
                && input.capacity() > 256
            {
                let first = sent % 2 * (HOT / 2);
                let lap = u32::from(sent / 2 % 2) + 1;
                input
                    .try_send(permitted(first..first + HOT / 2, lap))
                    .unwrap();
                sent = sent.wrapping_add(1);
            }
            let polled = std::future::Future::poll(actor.as_mut(), cx);
            for (rx, wire) in feeds.iter_mut().zip(&mut wire) {
                read_feed(rx, wire);
            }
            if let Some(waiting) = &mut response
                && let Ok(answer) = waiting.try_recv()
            {
                assert_eq!(answer.unwrap(), []);
                response = None;
            }
            // Input stops once nothing is left to end.
            if response.is_none() && ENDED.get() {
                primary.take();
            }
            polled
        })
        .await;
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        assert_eq!(WAITS.get() > 0, reload);
        let turns = catch_ups() - before;
        assert!(turns > 0);
        assert!(
            reload || BESIDE.get() == turns,
            "{} of {turns}",
            BESIDE.get()
        );
        assert_paced_fallbacks_where(&manager.metrics, |job| job == "initial_replay", &[]);
        let denied = (0..ROWS).map(|i| (source(3), Prefix::V4(prefix(i))));
        let denied: HashSet<_> = denied.collect();
        for (ix, &member) in members.iter().enumerate() {
            // Only the older clients that did not move again deny anything.
            let moved = reload || ix >= older.len();
            let record = retained_policy_rejection_keys(&manager, member);
            let record: HashSet<_> = record.iter().map(|k| (k.source_peer, k.prefix)).collect();
            assert!(
                if moved {
                    record.is_empty()
                } else {
                    record == denied
                },
                "client {ix}"
            );
            let like = &wire[if ix < older.len() { 0 } else { older.len() }];
            assert!(wire[ix] == *like, "client {ix}");
            let sent = wire[ix].iter().map(|(key, row)| (*key, row.0));
            let best = manager
                .loc_rib
                .iter()
                .map(|row| ((row.prefix, 0), row.peer));
            assert!(sent.eq(best.collect::<BTreeMap<_, _>>()), "client {ix}");
        }
    }
}
