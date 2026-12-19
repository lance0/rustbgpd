//! Changes that overflow the ordered log coalesce into scan repairs.
use super::*;
use crate::update::{RoutePageError, RouteQueryScope};

/// New prefixes in the oversized UPDATE, within the sparse admission overlay.
const NEW: u16 = 900;

fn listing_refused(manager: &mut RibManager, peer: PeerId) -> bool {
    let (reply, mut response) = oneshot::channel();
    let scope = RouteQueryScope::Advertised { peer };
    manager.handle_query_routes_page_versioned(scope, None, None, None, 10_000, reply);
    matches!(
        response.try_recv().unwrap(),
        Err(RoutePageError::ResyncInProgress)
    )
}

fn withdraw(source: Ipv4Addr, keys: &[Prefix]) -> RibUpdate {
    let mut update = test_routes_received(peer_v4(source), Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.extend(keys.iter().map(|&key| (key, 0)));
    update
}

/// Release the held first page, run to End-of-RIB and return the final
/// inventory, per-key announcement counts and whether no resync was built.
async fn finish(
    mut manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    mut rx: mpsc::Receiver<OutboundRouteUpdate>,
    first: OutboundRouteUpdate,
    peer: PeerId,
) -> (Inventory, BTreeMap<Prefix, usize>, bool) {
    let mut state: Inventory = BTreeMap::new();
    let mut announced = BTreeMap::new();
    for row in first.announce.iter() {
        state.insert(row.prefix, (row.peer, row.local_pref()));
        *announced.entry(row.prefix).or_default() += 1;
    }
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);
    manager.wake_initial_member_replay();
    let actor = tokio::spawn(manager.run_actor());
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let page = rx.recv().await.unwrap();
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
                *announced.entry(row.prefix).or_default() += 1;
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                break;
            }
        }
    })
    .await
    .expect("End-of-RIB");
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(rx.is_empty());
    let clean = manager.adj_rib_out_commit_stats.resync_builds == builds
        && !manager.dirty_peers.contains(&peer);
    (state, announced, clean)
}

// One UPDATE that replaces every admitted key and adds new prefixes publishes
// a stage larger than a page. All of its keys are left to their repairs; the
// member still receives the exact table. New keys stay within the sparse
// admission overlay, whose own cap still hands larger bursts to a resync.
#[tokio::test(start_paused = true)]
async fn oversized_update_mid_replay_coalesces_into_repairs() {
    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let replaced: BTreeSet<_> = first.announce.iter().map(|row| row.prefix).collect();
    assert!(
        replaced.len() + usize::from(NEW) > 1024,
        "the stage exceeds a page"
    );
    let mut routes: Vec<_> = (0..NEW)
        .map(|i| route(prefixes(V4_ROWS + i)[0], OTHER, 100))
        .collect();
    routes.extend(replaced.iter().map(|&key| route(key, OTHER, 200)));
    manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    assert!(manager.initial_member_replay_changes_pending(peer));
    assert!(
        listing_refused(&mut manager, peer),
        "listing read unsent rows"
    );
    for i in 0..NEW {
        expected.insert(prefixes(V4_ROWS + i)[0], (peer_v4(OTHER), 100));
    }
    for &key in &replaced {
        expected.insert(key, (peer_v4(OTHER), 200));
    }
    let (state, announced, clean) = Box::pin(finish(manager, tx, rx, first, peer)).await;
    assert!(clean, "the stage handed the replay to a whole-table resync");
    assert_eq!(state, expected);
    for (prefix, count) in announced {
        let allowed = if replaced.contains(&prefix) { 2 } else { 1 };
        assert!(count <= allowed, "{prefix} announced {count} times");
    }
}

// More changes to admitted keys than the log holds, followed by withdrawals
// of other admitted keys: the overflow keeps each key's latest state and the
// withdrawals reach the receiver from the repair pages.
#[tokio::test(start_paused = true)]
async fn change_log_overflow_mid_replay_keeps_latest_state_and_withdrawals() {
    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let sent: Vec<_> = first.announce.iter().map(|row| row.prefix).collect();
    let (replaced, removed) = sent.split_at(sent.len() - 50);
    // Enough rounds to overflow the 1,024-entry log.
    let rounds = u32::try_from(1024 / replaced.len() + 2).unwrap();
    let last = 100 + 100 * rounds;
    for pref in (1..=rounds).map(|round| 100 + 100 * round) {
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            replaced
                .iter()
                .map(|&key| route(key, OTHER, pref))
                .collect(),
        ));
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(withdraw(SOURCE, removed));
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    for &key in replaced {
        expected.insert(key, (peer_v4(OTHER), last));
    }
    for key in removed {
        expected.remove(key);
    }
    let (state, _, clean) = Box::pin(finish(manager, tx, rx, first, peer)).await;
    assert_eq!(state, expected);
    assert!(
        clean,
        "the log overflow handed the replay to a whole-table resync"
    );
}

// The ordered log's body budget is inclusive: a change whose charge exactly
// fills the remaining bytes is logged; one byte less coalesces it into the
// scan repair. Both still reach the member. The private body counter is set
// on purpose: no staged route's charge lands on the byte boundary otherwise.
#[tokio::test(start_paused = true)]
async fn a_change_that_fills_the_body_budget_exactly_is_logged() {
    for (room_short, logged) in [(0, true), (1, false)] {
        let (mut manager, tx, mut expected) = replay_fixture();
        let peer = receiver(1);
        let mut rx = member(&mut manager, peer, 1, false, false);
        let first = first_page(&mut manager, &mut rx);
        let route = route(prefixes(V4_ROWS)[0], OTHER, 200);
        let charge = RibManager::initial_member_replay_body_charge(&route)
            .expect("a route with a retained body charge");
        manager.set_initial_member_replay_body_room(peer, charge - room_short);
        manager.handle_update(test_routes_received(peer_v4(OTHER), vec![route.clone()]));
        drain_route_chunks(&mut manager);
        assert!(manager.initial_member_replay_changes_pending(peer));
        assert_eq!(
            manager.initial_member_replay_has_ordered_change(peer),
            logged,
            "charge {charge}, room {}",
            charge - room_short
        );
        expected.insert(route.prefix, (peer_v4(OTHER), 200));
        let (state, announced, clean) = Box::pin(finish(manager, tx, rx, first, peer)).await;
        assert!(clean);
        assert_eq!(state, expected);
        assert_eq!(
            announced.get(&route.prefix),
            Some(&1),
            "the route arrives once"
        );
    }
}

// The log sends one change per writer operation. Churn of two changes per
// operation must not hold pages back: once the log overflows, later changes
// coalesce, the log drains and the remaining table reaches the member while the
// churn continues. Once the churn stops, the replay completes within a bounded
// number of operations.
#[tokio::test(start_paused = true)]
async fn churn_above_the_log_drain_rate_still_delivers_pages() {
    const CHURN_OPS: u32 = 3_000;
    const SETTLE_OPS: u32 = 64;
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let churned = [first.announce[0].prefix, first.announce[1].prefix];
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);
    let mut eor = false;
    // One writer operation: release the page, then let the replay take a turn.
    let mut operate = |manager: &mut RibManager, state: &mut Inventory, eor: &mut bool| {
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                state.remove(&prefix);
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            *eor |= !page.end_of_rib.is_empty();
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
    };
    let mut pref = 200;
    for _ in 0..CHURN_OPS {
        pref = if pref == 200 { 300 } else { 200 };
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            churned.iter().map(|&key| route(key, OTHER, pref)).collect(),
        ));
        drain_route_chunks(&mut manager);
        operate(&mut manager, &mut state, &mut eor);
    }
    let delivered = expected
        .keys()
        .filter(|key| state.contains_key(*key))
        .count();
    assert_eq!(
        delivered,
        expected.len(),
        "{CHURN_OPS} operations of churn delivered {delivered} of {} rows",
        expected.len()
    );
    let mut settle = 0;
    while !eor && settle < SETTLE_OPS {
        operate(&mut manager, &mut state, &mut eor);
        settle += 1;
    }
    assert!(
        eor,
        "no End-of-RIB within {SETTLE_OPS} operations after churn stopped"
    );
    for key in churned {
        expected.insert(key, (peer_v4(OTHER), pref));
    }
    assert_eq!(state, expected);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
}

// A repair recorded while earlier journal entries are draining must follow
// every queued version of the same prefix.
#[tokio::test(start_paused = true)]
async fn a_refilled_ordered_log_drains_before_its_repair() {
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let key = first.announce[0].prefix;
    let mut table: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let publish = |manager: &mut RibManager, pref| {
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            vec![route(key, OTHER, pref)],
        ));
        drain_route_chunks(manager);
    };
    for pref in 200..212 {
        publish(&mut manager, pref);
    }
    drop(first);
    let mut prefs = Vec::new();
    for _ in 0..128 {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(page) = rx.try_recv() {
            assert!(page.unicast_withdrawals().next().is_none());
            for row in page.announce.iter() {
                table.insert(row.prefix, (row.peer, row.local_pref()));
                if row.prefix == key {
                    prefs.push(row.local_pref());
                    if prefs.len() == 8 {
                        publish(&mut manager, 300);
                        assert!(listing_refused(&mut manager, peer));
                    }
                }
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(prefs, (200..212).chain([300]).collect::<Vec<_>>());
                expected.insert(key, (peer_v4(OTHER), 300));
                assert_eq!(table, expected);
                assert!(!manager.is_initial_member_replay(peer));
                assert!(rx.is_empty());
                return;
            }
        }
    }
    panic!("no initial End-of-RIB");
}

fn apply_logged_publication_kind(
    manager: &mut RibManager,
    expected: &mut Inventory,
    kind: &str,
    targets: &[Prefix],
) {
    match kind {
        "withdraw" => {
            manager.handle_update(withdraw(SOURCE, targets));
            for &k in targets {
                expected.remove(&k);
            }
        }
        "announce" => {
            let routes = targets.iter().map(|&k| route(k, OTHER, 200)).collect();
            manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
            for &k in targets {
                expected.insert(k, (peer_v4(OTHER), 200));
            }
        }
        "mixed" => {
            let (w, a) = targets.split_at(targets.len() / 2);
            let mut update = test_routes_received(
                peer_v4(SOURCE),
                a.iter().map(|&k| route(k, SOURCE, 200)).collect(),
            );
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.extend(w.iter().map(|&k| (k, 0)));
            manager.handle_update(update);
            for &k in w {
                expected.remove(&k);
            }
            for &k in a {
                expected.insert(k, (peer_v4(SOURCE), 200));
            }
        }
        _ => unreachable!(),
    }
    drain_route_chunks(manager);
}

fn measure_logged_publication(kind: &str, count: usize) -> (usize, usize) {
    use crate::loc_rib::REGISTRATION_PAGE_SIZE;
    use crate::manager::slice_timing;

    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let initial_keys: BTreeSet<Prefix> = state.keys().copied().collect();
    let targets: Vec<Prefix> = expected.keys().copied().take(count).collect();
    assert_eq!(targets.len(), count);
    apply_logged_publication_kind(&mut manager, &mut expected, kind, &targets);
    assert!(manager.is_initial_member_replay(peer));
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let target_set: BTreeSet<Prefix> = targets.iter().copied().collect();
    drop(first);

    let visits = || {
        slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0)
    };
    let mut turns = 0usize;
    let mut first_discovery_turn = None;
    let mut eor_turn = None;
    let mut peak_visits = 0usize;
    for _ in 0..128 {
        manager.wake_initial_member_replay();
        let before = visits();
        if manager.service_initial_member_replay() {
            turns += 1;
            peak_visits = peak_visits.max(visits() - before);
        }
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
            }
            for row in page.announce.iter() {
                if !initial_keys.contains(&row.prefix)
                    && !target_set.contains(&row.prefix)
                    && first_discovery_turn.is_none()
                {
                    first_discovery_turn = Some(turns);
                }
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                eor_turn = Some(turns);
            }
        }
        if eor_turn.is_some() {
            break;
        }
    }
    assert_eq!(state, expected, "kind={kind} count={count}");
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(
        peak_visits <= REGISTRATION_PAGE_SIZE,
        "kind={kind} count={count}: peak visits {peak_visits} exceeded page budget"
    );
    (
        first_discovery_turn.expect("discovery resumed"),
        eor_turn.expect("End-of-RIB"),
    )
}

// One publication of 256 or 1,024 distinct changes drains in one batched log
// turn rather than one turn per change, so discovery and End-of-RIB stay flat
// across logged publication sizes and every turn stays within one page budget.
#[tokio::test(start_paused = true)]
async fn logged_publication_completes_discovery_and_eor_in_flat_turns() {
    for kind in ["withdraw", "announce", "mixed"] {
        let (disc_256, eor_256) = measure_logged_publication(kind, 256);
        let (disc_1024, eor_1024) = measure_logged_publication(kind, 1024);
        assert_eq!(
            disc_256, disc_1024,
            "kind={kind}: discovery turns must stay flat (256={disc_256}, 1024={disc_1024})"
        );
        assert!(
            disc_1024 <= 4,
            "kind={kind}: discovery took {disc_1024} turns (expected <= 4)"
        );
        assert_eq!(
            eor_256, eor_1024,
            "kind={kind}: End-of-RIB turns must stay flat (256={eor_256}, 1024={eor_1024})"
        );
        assert!(
            eor_1024 <= 16,
            "kind={kind}: End-of-RIB took {eor_1024} turns (expected <= 16)"
        );
    }
}

type KeyEvents = BTreeMap<Prefix, Vec<Option<(PeerId, u32)>>>;

fn xorshift64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[derive(Default)]
struct OracleRef {
    expected: Inventory,
    events: KeyEvents,
    admitted: BTreeSet<Prefix>,
    absent: BTreeSet<Prefix>,
}

impl OracleRef {
    fn apply_pub(
        &mut self,
        manager: &mut RibManager,
        source: Ipv4Addr,
        announces: Vec<(Prefix, u32)>,
        withdraws: Vec<Prefix>,
    ) {
        let mut update = test_routes_received(
            peer_v4(source),
            announces
                .iter()
                .map(|&(p, lp)| route(p, source, lp))
                .collect(),
        );
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.extend(withdraws.iter().map(|&p| (p, 0)));
        manager.handle_update(update);
        drain_route_chunks(manager);

        for p in withdraws {
            self.expected.remove(&p);
            if self.admitted.remove(&p) {
                self.events.entry(p).or_default().push(None);
            }
            self.absent.insert(p);
        }
        for (p, lp) in announces {
            self.expected.insert(p, (peer_v4(source), lp));
            self.admitted.insert(p);
            self.absent.remove(&p);
            self.events
                .entry(p)
                .or_default()
                .push(Some((peer_v4(source), lp)));
        }
    }

    fn finish_undiscovered(&mut self) {
        for (&p, &val) in &self.expected {
            if !self.admitted.contains(&p) && !self.absent.contains(&p) {
                self.events.entry(p).or_default().push(Some(val));
            }
        }
    }
}

fn drain_oracle_replay(
    manager: &mut RibManager,
    peer: PeerId,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    actual_state: &mut Inventory,
    actual_events: &mut KeyEvents,
    seed: u64,
) -> (bool, bool, usize) {
    let (mut eor, mut saw_batched, mut log_turns) = (false, false, 0usize);
    for _ in 0..128 {
        let had_ordered = manager.initial_member_replay_has_ordered_change(peer);
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            let mut rows = 0usize;
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(
                    actual_state.remove(&prefix).is_some(),
                    "seed={seed:#x}: withdrew unsent {prefix}"
                );
                actual_events.entry(prefix).or_default().push(None);
                rows += 1;
            }
            for row in page.announce.iter() {
                let entry = (row.peer, row.local_pref());
                actual_state.insert(row.prefix, entry);
                actual_events
                    .entry(row.prefix)
                    .or_default()
                    .push(Some(entry));
                rows += 1;
            }
            if had_ordered {
                log_turns += 1;
                saw_batched |= rows > 1;
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                eor = true;
            }
        }
        if eor {
            break;
        }
    }
    (eor, saw_batched, log_turns)
}

fn run_wire_order_oracle_seed(seed: u64) {
    let mut rng = seed;
    let (mut manager, _tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);

    let mut actual_events: KeyEvents = BTreeMap::new();
    let mut actual_state: Inventory = BTreeMap::new();
    let mut reference = OracleRef {
        expected,
        ..OracleRef::default()
    };
    for row in first.announce.iter() {
        let entry = (row.peer, row.local_pref());
        actual_state.insert(row.prefix, entry);
        actual_events
            .entry(row.prefix)
            .or_default()
            .push(Some(entry));
        reference
            .events
            .entry(row.prefix)
            .or_default()
            .push(Some(entry));
        reference.admitted.insert(row.prefix);
    }

    let sent_keys: Vec<Prefix> = reference.admitted.iter().copied().collect();
    let unseen_keys: Vec<Prefix> = reference
        .expected
        .keys()
        .copied()
        .filter(|k| !reference.admitted.contains(k))
        .collect();
    let pick = |pool: &[Prefix], rng: &mut u64, n: usize| -> Vec<Prefix> {
        let start =
            usize::try_from(xorshift64(rng) % u64::try_from(pool.len() - n).unwrap()).unwrap();
        pool[start..start + n].to_vec()
    };
    let sent = pick(&sent_keys, &mut rng, 80);
    let unseen = pick(&unseen_keys, &mut rng, 80);

    // Pub 1: mixed batch touching sent and unseen keys (including unseen withdraw).
    let mut pub1_ann: Vec<_> = sent[4..40].iter().map(|&p| (p, 210)).collect();
    pub1_ann.extend(unseen[8..44].iter().map(|&p| (p, 215)));
    let mut pub1_wd = Vec::new();
    pub1_wd.extend_from_slice(&sent[0..4]);
    pub1_wd.extend_from_slice(&sent[40..80]);
    pub1_wd.extend_from_slice(&unseen[0..8]);
    pub1_wd.extend_from_slice(&unseen[44..80]);
    reference.apply_pub(&mut manager, SOURCE, pub1_ann, pub1_wd);

    // Pub 2: withdraw->reannounce on sent[0..4] and unseen[0..4], announce->withdraw
    // on sent[4..8], multi-version on sent[8..12].
    let mut pub2_ann: Vec<_> = sent[0..4].iter().map(|&p| (p, 220)).collect();
    pub2_ann.extend(sent[8..12].iter().map(|&p| (p, 225)));
    pub2_ann.extend(unseen[0..4].iter().map(|&p| (p, 230)));
    reference.apply_pub(&mut manager, SOURCE, pub2_ann, sent[4..8].to_vec());

    // Pub 3: further versions on sent[0..4] and sent[8..12].
    let mut pub3_ann: Vec<_> = sent[0..4].iter().map(|&p| (p, 240)).collect();
    pub3_ann.extend(sent[8..12].iter().map(|&p| (p, 245)));
    reference.apply_pub(&mut manager, SOURCE, pub3_ann, Vec::new());
    reference.finish_undiscovered();

    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);

    let (eor, saw_batched, log_turns) = drain_oracle_replay(
        &mut manager,
        peer,
        &mut rx,
        &mut actual_state,
        &mut actual_events,
        seed,
    );
    assert!(
        eor && saw_batched && log_turns <= 5,
        "seed={seed:#x}: eor={eor} batched={saw_batched} log_turns={log_turns}"
    );
    assert_eq!(actual_state, reference.expected, "seed={seed:#x}: table");
    assert_eq!(actual_events, reference.events, "seed={seed:#x}: events");
    for &p in &unseen[4..8] {
        assert!(
            !actual_events.contains_key(&p),
            "unseen withdraw leaked {p}"
        );
    }
    for &p in &unseen[0..4] {
        assert_eq!(actual_events[&p], [Some((peer_v4(SOURCE), 230))]);
    }
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
}

// Strict 3-seed per-key wire-order oracle: compares every emitted announce and
// withdraw per prefix against an independent reference trace across batched
// multi-prefix publications, withdraw-then-reannounce, announce-then-withdraw,
// multi-version updates, and changes to keys the scan has not reached yet.
#[tokio::test(start_paused = true)]
async fn batched_log_matches_per_key_wire_order_oracle() {
    for seed in [0x51a7_0001u64, 0x51a7_0002, 0x51a7_0003] {
        run_wire_order_oracle_seed(seed);
    }
}

fn queue_two_split_logged_batches(
    manager: &mut RibManager,
    expected: &mut Inventory,
    repeated: Prefix,
    batch1_keys: &[Prefix],
    batch2_keys: &[Prefix],
) {
    let mut pub1 = test_routes_received(
        peer_v4(SOURCE),
        batch1_keys.iter().map(|&k| route(k, SOURCE, 210)).collect(),
    );
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut pub1 else {
        unreachable!()
    };
    withdrawn.push((repeated, 0));
    manager.handle_update(pub1);
    drain_route_chunks(manager);

    let mut pub2_routes: Vec<_> = batch2_keys.iter().map(|&k| route(k, SOURCE, 220)).collect();
    pub2_routes.push(route(repeated, SOURCE, 250));
    manager.handle_update(test_routes_received(peer_v4(SOURCE), pub2_routes));
    drain_route_chunks(manager);

    for &k in batch1_keys {
        expected.insert(k, (peer_v4(SOURCE), 210));
    }
    for &k in batch2_keys {
        expected.insert(k, (peer_v4(SOURCE), 220));
    }
    expected.insert(repeated, (peer_v4(SOURCE), 250));
}

fn record_page_for_key(
    page: &OutboundRouteUpdate,
    state: &mut Inventory,
    key: Prefix,
    events: &mut Vec<Option<(PeerId, u32)>>,
) -> bool {
    for &(prefix, _) in page.unicast_withdrawals() {
        assert!(state.remove(&prefix).is_some());
        if prefix == key {
            events.push(None);
        }
    }
    for row in page.announce.iter() {
        state.insert(row.prefix, (row.peer, row.local_pref()));
        if row.prefix == key {
            events.push(Some((row.peer, row.local_pref())));
        }
    }
    !page.end_of_rib.is_empty()
}

// A writer that fills mid-log parks cleanly without dropping queued batches or
// falling back to a whole-table resync, then resumes in exact per-key order.
#[tokio::test(start_paused = true)]
async fn writer_fills_mid_logged_drain_parks_and_resumes_cleanly() {
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let sent: Vec<Prefix> = state.keys().copied().collect();
    let repeated = sent[0];
    queue_two_split_logged_batches(
        &mut manager,
        &mut expected,
        repeated,
        &sent[1..129],
        &sent[129..257],
    );
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);

    // First turn sends batch 1 into the capacity-1 channel and holds it there.
    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    // Next turn sees the full channel and parks cleanly without draining batch 2.
    manager.service_initial_member_replay();
    assert!(manager.initial_member_replays.parked());
    assert!(!manager.initial_member_replays.runnable());
    assert!(manager.initial_member_replay_has_ordered_change(peer));

    let batch1 = rx.try_recv().expect("first logged batch");
    let mut repeated_events = vec![Some((peer_v4(SOURCE), 100))];
    assert!(!record_page_for_key(
        &batch1,
        &mut state,
        repeated,
        &mut repeated_events
    ));
    assert_eq!(
        repeated_events,
        [Some((peer_v4(SOURCE), 100)), None],
        "batch 1 must stop before re-announcing the repeated key"
    );
    drop(batch1);

    let mut eor = false;
    for _ in 0..64 {
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            eor |= record_page_for_key(&page, &mut state, repeated, &mut repeated_events);
        }
        if eor {
            break;
        }
    }
    assert!(eor, "resumed replay reached End-of-RIB");
    assert_eq!(
        repeated_events,
        [
            Some((peer_v4(SOURCE), 100)),
            None,
            Some((peer_v4(SOURCE), 250)),
        ]
    );
    assert_eq!(state, expected);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
}

// A peer flap mid-logged drain aborts the old replay cleanly, sends nothing
// further on the retired channel, and replays the full current table on the
// replacement session.
#[tokio::test(start_paused = true)]
async fn peer_flap_mid_logged_drain_aborts_and_replays_current_table() {
    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut old_rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut old_rx);
    let sent: Vec<Prefix> = first.announce.iter().map(|row| row.prefix).collect();
    let repeated = sent[0];
    queue_two_split_logged_batches(
        &mut manager,
        &mut expected,
        repeated,
        &sent[1..65],
        &sent[65..129],
    );

    // Drain only the first logged batch so the ordered log is half-drained.
    drop(first);
    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    let in_flight = old_rx.try_recv().expect("first logged batch");

    // Peer flaps mid-drain: PeerDown followed by PeerUp on a fresh session.
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 7,
    });
    assert!(!manager.is_initial_member_replay(peer));
    let (new_out, mut new_rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 8, new_out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    manager.handle_update(up);
    drop(in_flight);

    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut new_rx, &expected, &[FAMILY]).await;
    assert!(
        old_rx.try_recv().is_err(),
        "flapped session received a later logged batch or page"
    );
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(old_rx.is_empty() && new_rx.is_empty());
}

// Sustained multi-prefix publications before every turn hit MAX_ORDERED_TURNS
// and coalesce to scan repairs, so discovery finishes without starvation.
#[tokio::test(start_paused = true)]
async fn sustained_batched_publications_do_not_starve_discovery() {
    let (mut manager, _tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let hot: Vec<Prefix> = state.keys().copied().take(64).collect();
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);

    let mut pref = 200u32;
    for _ in 0..64 {
        pref = if pref == 200 { 300 } else { 200 };
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            hot.iter().map(|&k| route(k, OTHER, pref)).collect(),
        ));
        drain_route_chunks(&mut manager);
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                state.remove(&prefix);
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
        }
    }
    let delivered = expected.keys().filter(|k| state.contains_key(*k)).count();
    assert_eq!(
        delivered,
        expected.len(),
        "sustained 64-key publications starved discovery ({delivered}/{})",
        expected.len()
    );
    let mut eor = false;
    for _ in 0..32 {
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                state.remove(&prefix);
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            eor |= !page.end_of_rib.is_empty();
        }
        if eor {
            break;
        }
    }
    assert!(eor, "no End-of-RIB after sustained publications stopped");
    for &k in &hot {
        expected.insert(k, (peer_v4(OTHER), pref));
    }
    assert_eq!(state, expected);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
}
