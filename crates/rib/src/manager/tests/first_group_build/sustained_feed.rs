//! A cold first-member build on 16,384 routes while another peer keeps
//! sending route messages that each span several route chunks. Work counts.

use super::*;

const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const TABLE_PER_FAMILY: u16 = 8192;
const PAGE: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Feed {
    /// Every row is a new prefix, so the table grows by the whole feed.
    Announce,
    /// Every row withdraws a prefix whose only path is the sender's. The
    /// table starts with every row the feed will withdraw.
    Withdraw,
    /// Every row replaces a best path, in blocks that rotate through 16,384
    /// prefixes the table already holds. The table keeps its size, so the
    /// stream can be any length, and a block comes round again only after
    /// more distinct keys than the repair log holds.
    Replace,
    /// Alternating multi-chunk withdrawals and re-announcements over the
    /// same 16,384-prefix pool.
    WithdrawReannounce,
}

/// Blocks of `rows` prefixes a replacing feed rotates through.
fn replace_blocks(rows: u32) -> u32 {
    (16384 / rows).max(1)
}

fn feed_key(n: u32) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32))
}

fn feed_message(feed: Feed, message: u32, rows: u32) -> RibUpdate {
    let announce = |keys: std::ops::Range<u32>, pref| {
        test_routes_received(
            peer_v4(OTHER),
            keys.map(|n| route(feed_key(n), OTHER, pref)).collect(),
        )
    };
    let block = message * rows..(message + 1) * rows;
    match feed {
        Feed::Announce => announce(block, 100),
        Feed::Replace => {
            let blocks = replace_blocks(rows);
            let block = message % blocks;
            announce(block * rows..(block + 1) * rows, 100 + message / blocks % 2)
        }
        Feed::Withdraw => {
            let mut update = test_routes_received(peer_v4(OTHER), Vec::new());
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            *withdrawn = block.map(|n| (feed_key(n), 0)).collect();
            update
        }
        Feed::WithdrawReannounce => {
            let blocks = replace_blocks(rows);
            let block = (message / 2) % blocks;
            let keys = block * rows..(block + 1) * rows;
            if message.is_multiple_of(2) {
                let mut update = test_routes_received(peer_v4(OTHER), Vec::new());
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                *withdrawn = keys.map(|n| (feed_key(n), 0)).collect();
                update
            } else {
                announce(keys, 100)
            }
        }
    }
}

/// Returns the manager, its primary sender and the prefix an unrelated third
/// peer announces in the middle of the feed.
fn feed_fixture(
    feed: Feed,
    messages: u32,
    rows: u32,
) -> (RibManager, mpsc::Sender<RibUpdate>, Prefix) {
    let (mut manager, _tx, _) = fixture(TABLE_PER_FAMILY);
    register_test_peer(&mut manager, peer_v4(THIRD), 0);
    let installed = match feed {
        Feed::Announce => 0,
        Feed::Replace | Feed::WithdrawReannounce => replace_blocks(rows) * rows,
        Feed::Withdraw => messages * rows,
    };
    if installed > 0 {
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            (0..installed)
                .map(|n| route(feed_key(n), OTHER, 99))
                .collect(),
        ));
        drain_route_chunks(&mut manager);
    }
    let (primary, rx) = mpsc::channel(messages as usize + 16);
    manager.rx = rx;
    let marker = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    (manager, primary, marker)
}

fn marker_message(marker: Prefix) -> RibUpdate {
    test_routes_received(peer_v4(THIRD), vec![route(marker, THIRD, 100)])
}

#[derive(Debug, Default)]
struct Counts {
    primary_turns: usize,
    build_turns: usize,
    starts: usize,
    overflows: usize,
    discarded_scan_pages: usize,
    retire_turns: usize,
    max_slots_retired_in_a_turn: usize,
    marker_primary_turn: usize,
    grouped_primary_turn: Option<usize>,
    feed_end_primary_turn: usize,
}

impl Counts {
    fn grouped_during_feed(&self) -> bool {
        self.grouped_primary_turn
            .is_some_and(|turn| turn < self.feed_end_primary_turn)
    }
}

/// The run loop's registration branch (`run_actor`: "Private construction
/// alternates with queued primary work"), with the production
/// `drain_ready_updates`, `advance_busy_first_group` and
/// `advance_pending_initial_registration`, one call per owner turn. The
/// staging turn itself asserts its page bound. The third peer's message is
/// queued ahead of the feed's message `marker_at`.
async fn feed_counts(feed: Feed, messages: u32, rows: u32, marker_at: u32, joiner: bool) -> Counts {
    let (mut manager, primary, marker) = feed_fixture(feed, messages, rows);
    // Compare primary turns at identical input positions, without allowing
    // the independent marker to pass the feed in either arm.
    manager.parked.strict_fifo = true;
    let table = manager.loc_rib.len();
    let mut counts = Counts::default();
    let founder = receiver(1);
    let mut founder_rx = None;
    if joiner {
        founder_rx = Some(join(&mut manager, founder, 1, &DUAL));
        assert!(manager.first_group_build.is_some());
        counts.starts = 1;
    }
    for message in 0..messages {
        if message == marker_at {
            primary.try_send(marker_message(marker)).unwrap();
        }
        primary.try_send(feed_message(feed, message, rows)).unwrap();
    }

    let mut primary_due = true;
    let mut search = 0;
    let mut attempt_pages = 0usize;
    let mut feed_ended = false;
    loop {
        assert!(counts.primary_turns + counts.build_turns < 4_000_000);
        if let Some(rx) = &mut founder_rx {
            while rx.try_recv().is_ok() {}
        }
        if counts.marker_primary_turn == 0 && manager.loc_rib.get(&marker).is_some() {
            counts.marker_primary_turn = counts.primary_turns;
        }
        if counts.grouped_primary_turn.is_none() && manager.grouped_member_of(founder).is_some() {
            counts.grouped_primary_turn = Some(counts.primary_turns);
        }
        let busy = !manager.pending_route_batches.is_empty() || manager.primary_backlog() > 0;
        if !busy && !feed_ended {
            feed_ended = true;
            counts.feed_end_primary_turn = counts.primary_turns;
        }
        let registration_branch = manager.first_group_build.is_some()
            || !manager.pending_initial_registrations.is_empty();
        if !registration_branch {
            if !manager.drain_ready_updates().await {
                break;
            }
            counts.primary_turns += 1;
            continue;
        }
        if primary_due && manager.drain_ready_updates().await {
            primary_due = false;
            counts.primary_turns += 1;
            continue;
        }
        primary_due = true;
        let had_build = manager.first_group_build.is_some();
        let was_retiring = manager.first_group_retiring_slots();
        let accept_primary = manager.can_receive_release_primary();
        if !manager.pending_route_batches.is_empty()
            || (accept_primary && manager.primary_backlog() > 0)
        {
            manager.advance_busy_first_group(&mut search);
        } else {
            manager.advance_pending_initial_registration();
        }
        counts.build_turns += 1;
        let building = manager.first_group_build.is_some();
        let retiring = manager.first_group_retiring_slots();
        let grouped = manager.grouped_member_of(founder).is_some();
        if let Some(old) = was_retiring {
            // A later retirement page. Slot counts are physical slab slots.
            counts.retire_turns += 1;
            counts.max_slots_retired_in_a_turn = counts
                .max_slots_retired_in_a_turn
                .max(old.saturating_sub(retiring.unwrap_or(0)));
        } else if !had_build && building {
            counts.starts += 1;
            attempt_pages = 1;
        } else if had_build && (retiring.is_some() || (!building && !grouped)) {
            // The turn that saw the overflow also retired the first page.
            counts.overflows += 1;
            counts.discarded_scan_pages += attempt_pages;
            attempt_pages = 0;
            counts.retire_turns += 1;
        } else if had_build {
            attempt_pages += 1;
        }
    }
    assert!(manager.loc_rib.get(&marker).is_some());
    let total = (messages * rows) as usize;
    let final_len = match feed {
        Feed::Announce => table + total + 1,
        Feed::Withdraw => table - total + 1,
        Feed::Replace | Feed::WithdrawReannounce => table + 1,
    };
    assert_eq!(manager.loc_rib.len(), final_len);
    assert_eq!(joiner, manager.grouped_member_of(founder).is_some());
    counts
}

/// Rows per message: 2, 4 and 16 route chunks. 16,378 is the largest run of
/// /24 withdrawals one Extended Message UPDATE carries.
const MULTI_CHUNK_ROWS: [u32; 3] = [2048, 4096, 16378];

/// A message of one chunk already could not outrun the build.
#[tokio::test]
async fn single_chunk_messages_never_restart_the_cold_build() {
    for feed in [Feed::Announce, Feed::Withdraw, Feed::Replace] {
        for messages in [64, 160] {
            let c = feed_counts(feed, messages, 1024, messages / 2, true).await;
            eprintln!("{feed:?} {messages}x1024 {c:?}");
            assert_eq!(
                (c.starts, c.overflows),
                (1, 0),
                "{feed:?} {messages}: {c:?}"
            );
            // The withdrawal table (16,384 plus every row the feed withdraws)
            // needs more pages than the feed has turns.
            if feed != Feed::Withdraw && messages == 160 {
                assert!(c.grouped_during_feed(), "{feed:?} {messages}: {c:?}");
            }
        }
    }
}

/// The build keeps its one table however long a multi-chunk stream lasts, in
/// the three ways a row can change the Loc-RIB.
#[tokio::test]
async fn multi_chunk_messages_never_restart_the_cold_build() {
    let mut failures = Vec::new();
    for feed in [Feed::Announce, Feed::Withdraw, Feed::Replace] {
        for rows in MULTI_CHUNK_ROWS {
            let chunks = rows.div_ceil(1024);
            for messages in [48 / chunks, 96 / chunks] {
                let c = feed_counts(feed, messages, rows, messages / 2, true).await;
                let row = format!("{feed:?} {messages}x{rows} {c:?}");
                eprintln!("{row}");
                if (
                    c.starts,
                    c.overflows,
                    c.discarded_scan_pages,
                    c.retire_turns,
                ) != (1, 0, 0, 0)
                {
                    failures.push(row);
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "the cold build restarted during a multi-chunk feed:\n{}",
        failures.join("\n")
    );
}

/// A stream that only replaces best paths leaves the table its size, so
/// the build's own work is fixed. The joiner registers during the stream, at
/// a turn that does not depend on the length of the stream: streams that
/// start with the same messages, the third peer's included, register it at
/// the same turn. A message of sixteen chunks leaves discovery one turn in
/// seventeen.
#[tokio::test]
async fn joiner_registers_during_a_multi_chunk_stream_of_any_length() {
    let mut failures = Vec::new();
    for (rows, lengths) in [(2048, &[128, 192][..]), (4096, &[96, 128]), (16378, &[80])] {
        let mut registered = Vec::new();
        for &messages in lengths {
            let marker_at = lengths[0] / 2;
            let c = feed_counts(Feed::Replace, messages, rows, marker_at, true).await;
            eprintln!("Replace {messages}x{rows} {c:?}");
            if !c.grouped_during_feed() || c.overflows > 0 {
                failures.push(format!("{messages}x{rows}: {c:?}"));
            }
            registered.push(c.grouped_primary_turn.unwrap_or(usize::MAX));
        }
        if registered.iter().any(|&turn| turn != registered[0]) {
            failures.push(format!("x{rows}: registered at {registered:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "the joiner's registration depends on the length of the stream:\n{}",
        failures.join("\n")
    );
}

/// An unrelated peer's UPDATE in the middle of the feed is installed at the
/// same primary turn with and without the cold joiner.
#[tokio::test]
async fn unrelated_update_keeps_its_turn_during_a_multi_chunk_feed() {
    for feed in [Feed::Announce, Feed::Withdraw, Feed::Replace] {
        for (messages, rows) in [(48, 1024), (24, 2048), (3, 16378)] {
            let with = feed_counts(feed, messages, rows, messages / 2, true).await;
            let without = feed_counts(feed, messages, rows, messages / 2, false).await;
            assert_eq!(
                with.marker_primary_turn, without.marker_primary_turn,
                "{feed:?} {messages}x{rows}: {with:?}"
            );
            assert!(with.max_slots_retired_in_a_turn <= PAGE, "{with:?}");
        }
    }
}

/// The real actor loop with the whole feed queued. FIFO queries record the
/// joiner's group before the last quarter of the feed and after it; the
/// joiner's channel is read to the end and compared with the Loc-RIB.
async fn actor_case(feed: Feed, messages: u32, rows: u32) -> (String, String) {
    let (mut manager, primary, marker) = feed_fixture(feed, messages, rows);
    let founder = receiver(1);
    let mut founder_rx = join(&mut manager, founder, 1, &DUAL);
    assert!(manager.first_group_build.is_some());
    let query = |tx: &mpsc::Sender<RibUpdate>| {
        let (reply, response) = oneshot::channel();
        tx.try_send(RibUpdate::QueryPeerUpdateGroup {
            peer: founder,
            reply,
        })
        .unwrap();
        response
    };
    let mut during = None;
    for message in 0..messages {
        if message == messages / 2 {
            primary.try_send(marker_message(marker)).unwrap();
        }
        if message == messages * 3 / 4 {
            during = Some(query(&primary));
        }
        primary.try_send(feed_message(feed, message, rows)).unwrap();
    }
    let mut during = during.unwrap();
    let mut after = query(&primary);

    let mut actor = tokio::spawn(manager.run_actor());
    let mut view = Inventory::new();
    let mut ends = Vec::new();
    let mut apply = |update: OutboundRouteUpdate, ends: &mut Vec<(Afi, Safi)>| {
        for (prefix, _) in update.unicast_withdrawals() {
            view.remove(prefix);
        }
        for row in update.announce.iter() {
            view.insert(row.prefix, (row.peer, row.local_pref()));
        }
        ends.extend(update.end_of_rib);
    };
    let (mut at_during, mut at_after) = (None, None);
    tokio::time::timeout(Duration::from_secs(300), async {
        while at_after.is_none() || ends.len() < DUAL.len() {
            tokio::select! {
                biased;
                update = founder_rx.recv() => apply(update.unwrap(), &mut ends),
                reply = &mut during, if at_during.is_none() => at_during = Some(reply.unwrap()),
                reply = &mut after, if at_after.is_none() => at_after = Some(reply.unwrap()),
            }
        }
    })
    .await
    .expect("the joiner got its table and End-of-RIB");
    // Rows that followed the initial table are sent before the actor returns.
    drop(primary);
    let manager = loop {
        tokio::select! {
            biased;
            Some(update) = founder_rx.recv() => apply(update, &mut ends),
            manager = &mut actor => break manager.unwrap(),
        }
    };
    while let Ok(update) = founder_rx.try_recv() {
        apply(update, &mut ends);
    }
    assert!(
        ends.len() == DUAL.len() && DUAL.iter().all(|family| ends.contains(family)),
        "{feed:?} {messages}x{rows}: one End-of-RIB per family, got {ends:?}"
    );
    let wanted: Inventory = manager
        .loc_rib
        .iter()
        .map(|route| (route.prefix, (route.peer, route.local_pref())))
        .collect();
    assert!(
        view == wanted,
        "{feed:?} {messages}x{rows}: final view differs"
    );
    assert!(manager.grouped_member_of(founder).is_some());
    (at_during.unwrap(), at_after.unwrap())
}

#[tokio::test]
async fn actor_registers_the_joiner_during_a_multi_chunk_stream() {
    for (messages, rows) in [(128, 2048)] {
        let (during, after) = actor_case(Feed::Replace, messages, rows).await;
        assert!(
            !during.is_empty() && during == after,
            "x{rows}: group {during:?} with a quarter of the stream left, {after:?} after it"
        );
    }
    // The table-sized feeds only have to end with one complete table.
    for feed in [Feed::Announce, Feed::Withdraw] {
        for (messages, rows) in [(24, 2048), (3, 16378)] {
            actor_case(feed, messages, rows).await;
        }
    }
}

/// Sustained multi-chunk withdraw/re-announce input through the real actor
/// loop: the founder finishes its first-group build while input continues,
/// within a bounded discovery and repair budget (zero restarts).
#[tokio::test]
async fn actor_finishes_first_group_build_during_withdraw_reannounce_stream() {
    let before = crate::manager::slice_timing::group_work();
    // 32,768 routes (65,536 buckets = 64 discovery pages). Alternating
    // discovery with repairs on 2-chunk messages completes 64 discovery pages
    // within ~44 messages (~128 build turns); querying at message 60 (3/4 of
    // 80) fails if repairs preempt discovery whenever the repair log is
    // non-empty (which requires 64 messages).
    let (during, after) = actor_case(Feed::WithdrawReannounce, 80, 2048).await;
    let work = crate::manager::slice_timing::group_work();
    let delta = |stage: &str| {
        work.get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
    };
    let discovery_buckets = delta("first_group_discovery");
    let repair_keys = delta("first_group_repairs");
    let retired_slots = delta("first_group_retired_slots");

    assert!(
        !during.is_empty() && during == after,
        "founder should finish before message 60 while withdraw/re-announce continues: during={during:?} after={after:?}"
    );
    assert_eq!(
        retired_slots, 0,
        "multi-chunk flap must not restart the build"
    );
    assert_eq!(
        discovery_buckets, 65_536,
        "expected exact 64 discovery pages with no rewound or discarded pages"
    );
    // At most 96 repair pages (98,304 keys); without discovery turns beside
    // repairs the build needs >= 128 repair pages before finishing.
    assert!(
        repair_keys <= 96 * PAGE,
        "repair work {repair_keys} exceeded bounded build turns ({} pages)",
        repair_keys.div_ceil(PAGE)
    );
}

/// Sustained multi-chunk new-prefix growth through the real actor loop: once
/// growth stops, the founder finishes within a bounded number of discovery and
/// repair pages, with zero restarts, exact routes, and one End-of-RIB per
/// family.
#[tokio::test]
async fn actor_finishes_first_group_build_after_sustained_new_prefix_growth_stops() {
    let before = crate::manager::slice_timing::group_work();
    // 6 x 16,378 = 98,268 new prefixes spread evenly across shards, raising
    // the table from 16,384 to 114,653 routes (262,144 buckets across 16
    // shards) before input stops.
    let (_during, at_feed_end) = actor_case(Feed::Announce, 6, 16378).await;
    let work = crate::manager::slice_timing::group_work();
    let delta = |stage: &str| {
        work.get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
    };
    let discovery_buckets = delta("first_group_discovery");
    let repair_keys = delta("first_group_repairs");
    let retired_slots = delta("first_group_retired_slots");

    assert!(
        at_feed_end.is_empty(),
        "new-prefix growth postpones the join until the feed ends, got {at_feed_end:?}"
    );
    assert_eq!(
        retired_slots, 0,
        "new-prefix growth must not overflow or restart the build"
    );
    // Final table has 262,144 buckets (256 pages); allow one full shard-growth
    // pass of rewound buckets on top of the final scan.
    assert!(
        discovery_buckets <= 2 * 262_144,
        "discovery buckets {discovery_buckets} exceeded bounded completion"
    );
    // Every new route (98,268 + 1 marker) is repaired at most once.
    assert!(
        repair_keys <= 6 * 16_378 + PAGE,
        "repair keys {repair_keys} exceeded bounded new-prefix repairs"
    );
}

/// A cold founder is already scanning when the rest of the fleet reconnects.
/// Count actual setup dispatches and discovery work, not wall-clock time.
#[tokio::test]
async fn cold_reconnect_burst_admits_an_unrelated_update_before_publication() {
    use crate::manager::slice_timing::group_work;
    use crate::manager::tests::lifecycle::{session_peer_up, test_session_routes_received};

    let mut costs = Vec::new();
    // Without and with routes of their own behind each registration.
    for (clients, own_routes) in [
        (8, 0),
        (32, 0),
        (64, 0),
        (65, 0),
        (100, 0),
        (65, 1),
        (100, 4),
    ] {
        let (mut manager, _, mut expected) = fixture(4096);
        let (tx, rx) = mpsc::channel(1024);
        manager.rx = rx;
        manager.initial_dump_defer_min_routes = 0;
        manager.initial_member_replays.min_routes = Some(1);
        let mut founder = join(&mut manager, receiver(1), 1, &DUAL);
        assert!(manager.first_group_build.is_some());
        let discovery = || {
            group_work()
                .get("first_group_discovery")
                .copied()
                .unwrap_or(0)
        };
        let before = discovery();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        manager.test_primary_update_hook = Some(Arc::new(move |update| {
            let work = (update.session_peer() == Some(peer_v4(OTHER))).then(discovery);
            seen.lock().unwrap().push(work);
        }));
        let mut writers = Vec::new();
        for index in 2..=clients + 1 {
            let peer = receiver(index);
            let (out, rx) = mpsc::channel(64);
            writers.push(rx);
            let up = session_peer_up(peer, 1, out, DUAL.to_vec());
            for message in reconnect_registration(peer, 1, up) {
                if !matches!(message, RibUpdate::SetPeerWithheldFamilies { .. }) {
                    tx.try_send(message).unwrap();
                }
            }
            if own_routes > 0 {
                // They lose to the table's, like the last member's below.
                let routes = (1..=own_routes)
                    .map(|at| route(prefixes(at)[0], MEMBER(index), 50))
                    .collect();
                tx.try_send(test_session_routes_received(peer, 1, routes))
                    .unwrap();
            }
        }
        let marker = prefixes(u16::MAX)[0];
        // A losing alternative leaves the founder's view independent of
        // whether its replay finishes before the last registration.
        let own = prefixes(1)[1];
        // The last member's own UPDATE is first in line for a chance
        // to pass. It must wait for its registration; the next one need not.
        let last = clients + 1;
        tx.try_send(test_session_routes_received(
            receiver(last),
            1,
            vec![route(own, MEMBER(last), 50)],
        ))
        .unwrap();
        tx.try_send(test_routes_received(
            peer_v4(OTHER),
            vec![route(marker, OTHER, 190)],
        ))
        .unwrap();
        let (reply, count) = oneshot::channel();
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
        let actor = tokio::spawn(manager.run_actor());
        assert_eq!(count.await.unwrap(), expected.len() + 1, "lost the marker");
        let (ahead, work) = log
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .find_map(|(i, &work)| work.map(|w| (i, w - before)))
            .unwrap();
        costs.push((clients, own_routes, ahead, work));
        expected.insert(marker, (peer_v4(OTHER), 190));
        assert_initial(&mut founder, &expected, &DUAL).await;
        drop(tx);
        let manager = actor.await.unwrap();
        assert!(
            manager.ribs[&receiver(last)]
                .iter_prefix(&own)
                .next()
                .is_some()
        );
        assert_paced_fallbacks_where(&manager.metrics, |job| job == "first_group_build", &[]);
    }
    eprintln!("clients, own routes, setup dispatches, discovery buckets: {costs:?}");
    assert!(
        costs
            .iter()
            .all(|&(_, _, ahead, work)| ahead < 8 && work <= 8 * PAGE),
        "{costs:?}"
    );
}

/// The 512-message read budget costs one dispatch for a second seam.
/// Queued routes and a retained GR table cost different probes.
#[tokio::test]
async fn cold_reconnect_markers_do_not_delay_an_unrelated_update() {
    use crate::manager::tests::inbound_overtake::overtakes;
    // (clients, setup messages, retained tables, queued rows per peer, dispatches)
    for (clients, setup, retained, own, dispatches) in [
        (32, 0, 0, 0, 0),
        (65, 0, 0, 0, 0),
        (100, 0, 0, 0, 0),
        (32, 8, 0, 0, 0),
        (65, 8, 0, 0, 1),
        (100, 8, 0, 0, 1),
        (100, 8, 0, 4, 1),
        (100, 8, 64, 0, 1),
        (100, 8, 65, 0, 1),
        (100, 8, 100, 0, 1),
        // 256 full setups exceed the 1,024-message window. Keep only
        // the GR context, PeerUp and marker for this many retained tables.
        (256, 2, 256, 0, 1),
    ] {
        let (ahead, manager) = Box::pin(marker_burst(clients, setup, retained, own)).await;
        let passed = overtakes(&manager);
        eprintln!(
            "{clients} clients, {setup} setup, {retained} retained, {own} queued: {ahead} dispatches, {passed:?}"
        );
        assert_eq!(ahead, dispatches);
        assert_eq!(passed, [("drain".to_owned(), 1.0)]);
    }
}

async fn marker_burst(clients: u16, setup: usize, retained: u16, own: u16) -> (usize, RibManager) {
    use crate::manager::tests::lifecycle::{session_peer_up, test_session_routes_received};

    let address = |index: u16| Ipv4Addr::from(u32::from(MEMBER(2)) + u32::from(index));
    let (mut manager, _, expected) = fixture(4096);
    for index in 0..retained {
        let peer = peer_v4(address(index));
        register_test_peer(&mut manager, peer, 0);
        manager.handle_update(test_routes_received(
            peer,
            vec![route(prefixes(0)[0], address(index), 50)],
        ));
        drain_route_chunks(&mut manager);
        manager.handle_update(gr_with_llgr(peer, 120, DUAL.to_vec(), vec![], 0));
        assert_eq!(manager.ribs[&peer].len(), 1);
    }
    let (tx, rx) = mpsc::channel(1024);
    manager.rx = rx;
    manager.initial_dump_defer_min_routes = 0;
    manager.initial_member_replays.min_routes = Some(1);
    if setup == 0 {
        for index in 0..clients {
            register_test_peer(&mut manager, peer_v4(address(index)), 1);
        }
    }
    let _founder = join(&mut manager, receiver(1), 1, &DUAL);
    assert!(manager.first_group_build.is_some());

    let mut writers = Vec::new();
    for index in 0..clients {
        let peer = peer_v4(address(index));
        if setup != 0 {
            let (out, rx) = mpsc::channel(64);
            writers.push(rx);
            let up = session_peer_up(peer, 1, out, DUAL.to_vec());
            for message in reconnect_registration(peer, 1, up) {
                if matches!(message, RibUpdate::SetPeerWithheldFamilies { .. }) {
                    continue;
                }
                if setup == 8
                    || matches!(
                        message,
                        RibUpdate::SetPeerGracefulRestartContext { .. } | RibUpdate::PeerUp { .. }
                    )
                {
                    tx.try_send(message).unwrap();
                }
            }
        }
        if own > 0 {
            let routes = (1..=own)
                .map(|at| route(prefixes(at)[0], address(index), 50))
                .collect();
            tx.try_send(test_session_routes_received(peer, 1, routes))
                .unwrap();
        }
        tx.try_send(RibUpdate::EndOfRib {
            peer,
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .unwrap();
    }
    tx.try_send(test_routes_received(
        peer_v4(OTHER),
        vec![route(prefixes(u16::MAX)[0], OTHER, 190)],
    ))
    .unwrap();
    let (reply, count) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    manager.test_primary_update_hook = Some(Arc::new(move |update| {
        seen.lock().unwrap().push(update.session_peer());
    }));
    let actor = tokio::spawn(manager.run_actor());
    assert_eq!(count.await.unwrap(), expected.len() + 1);
    drop(tx);
    let manager = actor.await.unwrap();
    let ahead = log
        .lock()
        .unwrap()
        .iter()
        .position(|peer| *peer == Some(peer_v4(OTHER)))
        .unwrap();
    (ahead, manager)
}

/// A writer claiming the founder keeps its FIFO and reads nothing ahead.
#[tokio::test]
async fn a_first_group_writer_keeps_the_overtake_lane_closed() {
    use crate::manager::Overtake;
    let (mut manager, primary, _writers) = gr_writer_fixture(prefixes(1)[0], prefixes(2)[0]);
    primary.try_send(marker_message(feed_key(1))).unwrap();
    assert!(matches!(
        manager.take_overtake(RibInboundOvertakeSeam::Drain),
        Overtake::Keep
    ));
    assert_eq!(manager.parked.len(), 0, "a closed lane reads nothing");
}
