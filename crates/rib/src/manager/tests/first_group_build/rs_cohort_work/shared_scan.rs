//! Joiners of one group table ride one scan of that table. Its rows do not
//! grow with the riders, a late joiner completes one pass after it joined,
//! and a rider that falls a whole log behind reconciles on its own.
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry, SetStore};
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

use super::*;
use crate::manager::distribution::rs_control::rs_control_route_tagged;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::manager::tests::update_groups::deny_statement;

/// Loc-RIB buckets every registration scan has visited on this thread.
fn buckets() -> usize {
    crate::loc_rib::REGISTRATION_VISITS.with(|visits| visits.get().0)
}

// Rows scanned per cohort: the table rows a mass rejoin visits stay flat as
// the cohort grows. With one scan per member they grow with it. No member has
// a denied key to publish, so nobody reads the Loc-RIB buckets.
#[tokio::test]
async fn a_join_cohort_scans_its_table_once_whatever_its_size() {
    let rows = || work("initial_member_replay_visits") - work("initial_member_proof_walk_rows");
    // What building the published group reads.
    let before = buckets();
    drop(published());
    let build = buckets() - before;
    let mut scanned = Vec::new();
    for joiners in [8, 32] {
        let before = (rows(), buckets());
        Box::pin(rejoin(joiners)).await;
        assert_eq!(buckets() - before.1, build);
        scanned.push(rows() - before.0);
    }
    eprintln!("table rows scanned at 8 and 32 joiners: {scanned:?}");
    assert!(
        (ROWS..=2 * ROWS).contains(&scanned[0]),
        "one pass, and one more for members that registered late: {scanned:?}"
    );
    // The scan moves on by a few pages while the further members register.
    assert!(
        scanned[1] <= scanned[0] + 2 * REGISTRATION_PAGE_SIZE,
        "rows scanned grew with the cohort: {scanned:?}"
    );
}

/// One rider's wire state: each prefix's source as last delivered.
struct Rider {
    n: u8,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: HashMap<Prefix, PeerId>,
    // Every row delivered, in order.
    rows: Vec<(Prefix, PeerId)>,
    // Delivered rows that carry a control community for the RS ASN.
    control_tagged: usize,
    markers: usize,
    // Route-bearing envelopes with the cohort's encode cell, and without.
    shared: usize,
    private: usize,
}

impl Rider {
    fn join(manager: &mut RibManager, n: u8, capacity: usize) -> Self {
        Self::new(n, rs_client(manager, n, capacity))
    }

    fn new(n: u8, rx: mpsc::Receiver<OutboundRouteUpdate>) -> Self {
        Self {
            n,
            rx,
            table: HashMap::new(),
            rows: Vec::new(),
            control_tagged: 0,
            markers: 0,
            shared: 0,
            private: 0,
        }
    }

    fn read(&mut self) {
        while let Ok(update) = self.rx.try_recv() {
            assert_eq!(self.markers, 0, "rider {}: update after End-of-RIB", self.n);
            for (prefix, _) in update.unicast_withdrawals() {
                self.table.remove(prefix);
            }
            if !update.announce.is_empty() {
                if update.shared_group_encode.is_some() {
                    self.shared += 1;
                } else {
                    self.private += 1;
                }
            }
            for row in update
                .announce
                .iter()
                .filter(|row| update.announce_source_exclusion != Some(row.peer))
            {
                self.table.insert(row.prefix, row.peer);
                self.rows.push((row.prefix, row.peer));
                self.control_tagged += usize::from(rs_control_route_tagged(
                    row.communities(),
                    row.large_communities(),
                    RS_ASN,
                ));
            }
            self.markers += update.end_of_rib.len();
        }
    }
}

/// Take replay and registration turns, reading every rider but those in
/// `parked`, until `done`.
fn run(
    manager: &mut RibManager,
    riders: &mut [Rider],
    parked: &[u8],
    done: impl Fn(&RibManager, &[Rider]) -> bool,
) {
    for _ in 0..100_000 {
        for rider in riders.iter_mut().filter(|rider| !parked.contains(&rider.n)) {
            rider.read();
        }
        if done(manager, riders) {
            return;
        }
        turn(manager);
    }
    panic!("the cohort never reached its condition");
}

fn complete(_: &RibManager, riders: &[Rider]) -> bool {
    riders.iter().all(|rider| rider.markers == 1)
}

/// Every row of the published table, from `source`.
fn table_from(source: Ipv4Addr, rows: usize) -> HashMap<Prefix, PeerId> {
    (0..u16::try_from(rows).unwrap())
        .map(|index| (prefixes(index)[0], peer_v4(source)))
        .collect()
}

fn after_shrink(original: u16, live: u16) -> Published {
    let mut published = published_with(usize::from(original));
    shrink(&mut published, original, live);
    published
}

fn shrink(published: &mut Published, original: u16, live: u16) {
    let Published {
        manager, founder, ..
    } = published;
    let gid = manager.grouped_member_of(receiver(200)).unwrap();
    let withdrawn: Vec<_> = (live..original).map(|i| (prefixes(i)[0], 0)).collect();
    for chunk in withdrawn.chunks(128) {
        let mut update = test_routes_received(peer_v4(SOURCE), Vec::new());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.extend_from_slice(chunk);
        manager.handle_update(update);
        drain_route_chunks(manager);
        while founder.try_recv().is_ok() {}
    }
    assert_eq!(manager.grouped_member_of(receiver(200)), Some(gid));
    let group = &manager.group_ribs[&gid];
    assert_eq!(group.table.unicast_slot_count(), usize::from(original));
    assert_eq!(group.table.len(), usize::from(live));
    assert_eq!(manager.loc_rib.len(), usize::from(live));
    manager.first_group_build_min_routes = crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES;
    manager.initial_dump_defer_min_routes = crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES;
    manager.initial_member_replays.min_routes = None;
}

#[test]
fn sparse_join_prices_the_older_cohorts_mask_after_withdrawals() {
    let mut published = published_with(32_768);
    let holder = rs_client(&mut published.manager, 1, 1);
    settle(&mut published.manager);
    assert!(published.manager.is_initial_member_replay(receiver(1)));
    shrink(&mut published, 32_768, 1);
    let manager = &mut published.manager;
    let ledger = &mut manager.pending_group_admitted;
    // A one-row proof fits. The mask over the holder's 32,768 keys does not.
    ledger.set_test_daemon_limit(ledger.bytes() + 2_048);
    let mut joiner = rs_client(manager, 2, 64);
    assert!(joiner.try_recv().is_err(), "must not dump inline");
    assert!(manager.pending_initial_registrations.contains(&receiver(2)));
    drop(holder);
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(1),
        session_id: 1,
    });
    let (_, paced) = advance_until_complete(manager, &mut [(2, joiner)], 1, 1);
    assert!(paced[0]);
}

#[test]
fn sparse_join_waits_for_proof_credit_for_its_own_control_view() {
    let mut published = after_shrink(8_192, 1_142);
    let manager = &mut published.manager;
    let before = manager.pending_group_admitted.bytes();
    let holder = client(manager, 1, 1, None, &V4);
    assert!(manager.is_initial_member_replay(receiver(1)));
    let ledger = &mut manager.pending_group_admitted;
    // Room for a shared mask but not a second table. The RS-control client
    // cannot use the transparent holder's proof even though it joins its group.
    let charge = ledger.bytes() - before;
    ledger.set_test_daemon_limit(ledger.bytes() + charge / 2);
    let mut joiner = rs_client(manager, 2, 64);
    settle(manager);
    assert!(joiner.try_recv().is_err(), "must not dump inline");
    assert!(manager.pending_initial_registrations.contains(&receiver(2)));
    advance_until_complete(manager, &mut [(1, holder)], 1_142, 1);
    let (peak, paced) = advance_until_complete(manager, &mut [(2, joiner)], 1_142, 1);
    assert!(paced[0] && peak <= REGISTRATION_PAGE_SIZE);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

#[tokio::test]
async fn a_warm_rs_join_bounds_slots_visited_after_the_group_shrinks() {
    let mut counts = Vec::new();
    for (original, live, joiners) in [
        (128, 128, 1),
        (8_192, 128, 1),
        (32_768, 128, 1),
        // Fourteen producers return together before restoring their routes.
        (32_000, 1_142, 14),
    ] {
        let Published {
            manager,
            tx,
            founder: _founder,
            ..
        } = after_shrink(original, live);
        let gid = manager.grouped_member_of(receiver(200)).unwrap();

        let mut riders = Vec::new();
        for n in 1..=joiners {
            let peer = receiver(n);
            tx.try_send(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 1,
                rs_control_asn: Some(RS_ASN),
            })
            .unwrap();
            let (out, rx) = mpsc::channel(64);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp { peer_asn, .. } = &mut up else {
                unreachable!()
            };
            *peer_asn = 64_600 + u32::from(n);
            tx.try_send(up).unwrap();
            riders.push(Rider::new(n, rx));
        }
        let mut actor = Box::pin(manager.run_actor());
        let mut tx = Some(tx);
        let (mut peak, mut peak_rows) = (0, 0);
        let lookups = work("pending_group_lookup");
        let run = poll_fn(|cx| {
            let before = work("initial_member_replay_visits");
            let result = actor.as_mut().poll(cx);
            peak = peak.max(work("initial_member_replay_visits") - before);
            let mut rows = 0;
            for rider in &mut riders {
                let old = rider.rows.len();
                rider.read();
                rows += rider.rows.len() - old;
            }
            peak_rows = peak_rows.max(rows);
            if riders.iter().all(|r| r.markers != 0) && tx.take().is_some() {
                cx.waker().wake_by_ref();
            }
            result
        });
        let manager = tokio::time::timeout(std::time::Duration::from_secs(30), run)
            .await
            .expect("the warm join must finish");
        assert_eq!(work("pending_group_lookup"), lookups, "no registry rescan");
        let expected = table_from(SOURCE, usize::from(live));
        for rider in riders {
            let peer = receiver(rider.n);
            assert_eq!(manager.grouped_member_of(peer), Some(gid));
            assert_eq!(manager.peer_rs_control.get(&peer), Some(&RS_ASN));
            assert_eq!(rider.table, expected);
            assert_eq!((rider.rows.len(), rider.markers), (usize::from(live), 1));
        }
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
        counts.push((original, joiners, peak, peak_rows));
    }
    eprintln!("(original slots, joiners, peak visits, peak delivered): {counts:?}");
    for (_, _, visits, delivered) in &counts {
        assert!((1..=REGISTRATION_PAGE_SIZE).contains(visits), "{counts:?}");
        assert!(*delivered <= REGISTRATION_PAGE_SIZE, "{counts:?}");
    }
}

// The cohort resolves each page of its scan once: one universe lookup and
// one winner per key, whatever the riders. Each rider then takes the page's
// rows as one shared payload with one encode cell.
#[test]
fn a_cohort_resolves_each_page_once_and_every_rider_shares_its_rows() {
    let mut resolved = Vec::new();
    for joiners in [8_u8, 32] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let before = [work("cohort_page_resolves"), work("cohort_shared_rows")];
        let mut riders: Vec<_> = (1..=joiners)
            .map(|n| Rider::join(&mut manager, n, 1 << 12))
            .collect();
        run(&mut manager, &mut riders, &[], complete);
        for rider in &riders {
            assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
            assert!(
                rider.shared >= usize::from(PAGES) && rider.private == 0,
                "rider {}: {} shared, {} private",
                rider.n,
                rider.shared,
                rider.private
            );
        }
        // Every row reached every rider through the shared payload.
        assert_eq!(
            work("cohort_shared_rows") - before[1],
            usize::from(joiners) * ROWS
        );
        resolved.push(work("cohort_page_resolves") - before[0]);
        assert!(
            manager.cohort_scan_riders().is_empty(),
            "a scan outlived its riders"
        );
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
    }
    eprintln!("keys resolved at 8 and 32 riders: {resolved:?}");
    // One resolve per page of the pass, and one more for each page of the
    // next pass that a rider registered too late for: never more than the
    // two passes, whatever the riders.
    assert!(
        resolved.iter().all(|keys| (ROWS..=2 * ROWS).contains(keys)),
        "{resolved:?}"
    );
}

// Proof lookups per rider per shared page. The cohort resolves each page
// key's universe position once; a rider that takes the page's shared rows
// reserves, counts and admits them from those positions. Each further rider
// page therefore costs a constant number of proof key comparisons, not one
// or more per key, whatever the riders.
#[test]
fn a_rider_admits_a_shared_page_without_a_proof_lookup_per_key() {
    use crate::manager::update_groups::admitted_recovery::KEY_COMPARISONS;

    let mut counts = Vec::new();
    for joiners in [8_u8, 32] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        // The lookup of each page key's position, once per cohort page.
        let count = || KEY_COMPARISONS.with(std::cell::Cell::get) - work("cohort_page_resolves");
        let before = count();
        let mut riders: Vec<_> = (1..=joiners)
            .map(|n| Rider::join(&mut manager, n, 1 << 12))
            .collect();
        run(&mut manager, &mut riders, &[], complete);
        let comparisons = count() - before;
        for rider in &riders {
            assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
            assert_eq!(rider.private, 0, "rider {}", rider.n);
        }
        let pages: usize = riders.iter().map(|rider| rider.shared).sum();
        counts.push((comparisons, pages));
    }
    let [(small, small_pages), (large, large_pages)] = counts[..] else {
        unreachable!()
    };
    // The marginal cost of a rider page, net of the work done once per
    // cohort: the universe walk and each page's positions.
    let per_page = large.saturating_sub(small) / (large_pages - small_pages);
    eprintln!(
        "proof key comparisons: {small} for {small_pages} rider pages, \
         {large} for {large_pages}: {per_page} per further rider page"
    );
    // A lookup per key is at least a page of comparisons per rider page.
    assert!(
        per_page <= 4,
        "proof lookups grew with the keys of each rider page: {per_page} per page"
    );
    // What is left is paid once per cohort, a few comparisons per table
    // key: the universe walk and each page's positions over two passes.
    assert!(
        large <= 6 * ROWS,
        "{large} comparisons for {large_pages} rider pages"
    );
}

// Changes behind the scan, on one page of repairs: a withdrawal, a better row
// from a rider itself, a row kept back from one rider, and plain changes. The
// riders share the page, except for the prefixes where their own view differs.
#[test]
fn riders_share_a_page_of_repairs_and_keep_their_own_view() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut riders: Vec<_> = (1..=3)
        .map(|n| Rider::join(&mut manager, n, 1 << 12))
        .collect();
    run(&mut manager, &mut riders, &[], |_, riders| {
        riders
            .iter()
            .all(|rider| rider.table.len() >= REGISTRATION_PAGE_SIZE)
    });
    let key = |index: u16| prefixes(index)[0];
    let mut update = test_routes_received(peer_v4(SOURCE), Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((key(0), 0));
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let own = vec![route(key(1), MEMBER(1), 200)];
    manager.handle_update(test_session_routes_received(receiver(1), 1, own));
    drain_route_chunks(&mut manager);
    let mut changed: Vec<_> = (2..100)
        .map(|index| route(key(index), OTHER, 200))
        .collect();
    // Kept back from the second rider's AS.
    AttrSet::edit(&mut changed[0].attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![64_602]));
    });
    manager.handle_update(test_routes_received(peer_v4(OTHER), changed));
    drain_route_chunks(&mut manager);
    let private: Vec<_> = riders.iter().map(|rider| rider.private).collect();
    run(&mut manager, &mut riders, &[], |manager, riders| {
        // What a rider is counted to hold is what it was sent.
        for rider in riders {
            if let Some(counts) = manager.initial_group_admitted_counts(receiver(rider.n)) {
                assert_eq!(counts[0], rider.table.len(), "rider {}", rider.n);
            }
        }
        complete(manager, riders)
    });
    for (rider, before) in riders.iter().zip(private) {
        let mut expected = table_from(SOURCE, ROWS);
        expected.remove(&key(0));
        expected.extend((2..100).map(|index| (key(index), peer_v4(OTHER))));
        match rider.n {
            1 => expected.remove(&key(1)),
            _ => expected.insert(key(1), receiver(1)),
        };
        if rider.n == 2 {
            expected.remove(&key(2));
        }
        assert!(rider.table == expected, "rider {}", rider.n);
        // At most the page of the prefixes that only this rider can resolve.
        assert!(rider.private - before <= 1, "rider {}", rider.n);
    }
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// A rider is the source of some rows of the pages it shares. Transport
// drops those rows for it, and its admitted counts leave them out: after
// every page the keys and prefixes it is counted to hold are the rows it
// was sent.
#[test]
fn a_riders_admitted_counts_leave_out_the_shared_rows_it_sourced() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut riders: Vec<_> = (1..=2)
        .map(|n| Rider::join(&mut manager, n, 1 << 12))
        .collect();
    // Rider 1 wins every fifth key before any page goes out.
    let sourced: Vec<_> = (0..u16::try_from(ROWS).unwrap())
        .step_by(5)
        .map(|index| route(prefixes(index)[0], MEMBER(1), 200))
        .collect();
    let own = sourced.len();
    manager.handle_update(test_session_routes_received(receiver(1), 1, sourced));
    drain_route_chunks(&mut manager);
    let counted = std::cell::Cell::new(0);
    run(&mut manager, &mut riders, &[], |manager, riders| {
        for rider in riders {
            if let Some(counts) = manager.initial_group_admitted_counts(receiver(rider.n)) {
                assert_eq!(
                    [counts[0], counts[4]],
                    [rider.table.len(); 2],
                    "rider {}",
                    rider.n
                );
                counted.set(counted.get() + 1);
            }
        }
        complete(manager, riders)
    });
    assert!(counted.get() > usize::from(PAGES), "no count was checked");
    assert_eq!(riders[0].table.len(), ROWS - own);
    assert_eq!(riders[1].table.len(), ROWS);
    assert!(
        riders
            .iter()
            .all(|rider| rider.shared >= usize::from(PAGES)),
        "a rider took no shared page"
    );
}

// Keys resolved per cohort under churn. One winner changes every turn, at a
// key every rider already holds, so no page still to be shared contains it.
// Only a page that holds a changed key is resolved again: the resolves do
// not grow with the riders.
#[test]
fn a_change_per_turn_resolves_no_other_page_again_whatever_the_cohort_size() {
    let mut resolved = Vec::new();
    for joiners in [8_u8, 32] {
        let Published {
            mut manager,
            tx: _tx,
            ..
        } = published();
        let before = work("cohort_page_resolves");
        let mut riders: Vec<_> = (1..=joiners)
            .map(|n| Rider::join(&mut manager, n, 1 << 12))
            .collect();
        let held = |riders: &[Rider]| {
            let mut keys = riders[0].table.keys().copied();
            keys.find(|key| riders.iter().all(|rider| rider.table.contains_key(key)))
        };
        run(&mut manager, &mut riders, &[], |_, riders| {
            held(riders).is_some()
        });
        let hot = held(&riders).unwrap();
        assert!(riders.iter().all(|rider| rider.table.len() < ROWS));
        let mut changes = 0_u32;
        for _ in 0..100_000 {
            // A rider that has completed takes the later changes live.
            for rider in riders.iter_mut().filter(|rider| rider.markers == 0) {
                rider.read();
            }
            if complete(&manager, &riders) {
                break;
            }
            changes += 1;
            manager.handle_update(test_routes_received(
                peer_v4(SOURCE),
                vec![route(hot, SOURCE, 100 + changes % 2)],
            ));
            drain_route_chunks(&mut manager);
            turn(&mut manager);
        }
        assert!(complete(&manager, &riders), "the cohort never completed");
        assert!(changes > u32::from(joiners), "too few changes: {changes}");
        for rider in &riders {
            assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
        }
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
        resolved.push(work("cohort_page_resolves") - before);
    }
    eprintln!("keys resolved under a change per turn at 8 and 32 riders: {resolved:?}");
    // The bound without churn: the scan's two passes, whatever the riders.
    assert!(
        resolved.iter().all(|keys| (ROWS..=2 * ROWS).contains(keys)),
        "keys resolved grew with the cohort: {resolved:?}"
    );
}

// A late joiner starts at the scan's position and completes when the scan
// comes back around to it. Completing at the end of the pass it joined would
// leave it without the rows the scan had already passed.
#[test]
fn a_late_joiner_completes_when_the_scan_returns_to_where_it_joined() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut riders = vec![Rider::join(&mut manager, 1, 1 << 12)];
    run(&mut manager, &mut riders, &[], |_, riders| {
        riders[0].table.len() >= ROWS / 2
    });
    assert!(riders[0].table.len() < ROWS && manager.rides_cohort_scan(receiver(1)));
    riders.push(Rider::join(&mut manager, 3, 1 << 12));
    settle(&mut manager);
    assert!(manager.rides_cohort_scan(receiver(3)));
    assert_eq!(manager.pending_group_admitted.replay_universes(), 1);
    assert_eq!(
        manager
            .cohort_scan_riders()
            .iter()
            .map(|scan| scan.0)
            .collect::<Vec<_>>(),
        [2],
        "the late joiner started a scan of its own"
    );
    let reconciles = work("initial_replay_reconciles");
    run(&mut manager, &mut riders, &[], complete);
    for rider in &riders {
        assert!(
            rider.table == table_from(SOURCE, ROWS),
            "rider {}: {} rows",
            rider.n,
            rider.table.len()
        );
    }
    assert_eq!(work("initial_replay_reconciles"), reconciles);
    assert!(manager.dirty_peers.is_empty());
    assert_eq!(manager.cohort_scan_riders(), Vec::new());
}

// A rider whose writer stays full while the others advance falls behind in
// the cohort's log. Once it is a whole log behind, it leaves the scan and
// rescans on its own in pages. The others never wait for it, and nobody
// takes a whole-table turn.
#[test]
fn a_rider_a_whole_log_behind_leaves_into_its_own_reconcile() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    manager.initial_member_replays.cohort_log_pages = Some(2);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let lagged = work("cohort_lag");
    let before = [
        work("cohort_scan_evictions"),
        work("initial_replay_reconciles"),
    ];
    // Rider 2's one-slot writer parks it behind its first page.
    let mut riders = vec![
        Rider::join(&mut manager, 1, 1 << 12),
        Rider::join(&mut manager, 2, 1),
    ];
    settle(&mut manager);
    assert!(manager.rides_cohort_scan(receiver(2)));
    // Drive the scan page by page. The laggard stays behind a log of two
    // pages; the request for the next page releases it. Its writer is never
    // read (it is parked), and `pages` counts the cohort pages produced.
    let before_pages = work("cohort_scan_pages");
    let pages = || work("cohort_scan_pages") - before_pages;
    let mut turns = 0;
    while pages() < 3 {
        riders[0].read();
        turn(&mut manager);
        turns += 1;
        assert!(turns < 10_000, "the cohort produced too few pages");
    }
    riders[0].read();
    assert!(
        manager.rides_cohort_scan(receiver(2)),
        "the laggard stays behind the two-page log"
    );
    assert_eq!(work("cohort_scan_evictions") - before[0], 0);
    while pages() < 4 {
        riders[0].read();
        turn(&mut manager);
        turns += 1;
        assert!(turns < 10_000, "the cohort did not request another page");
    }
    riders[0].read();
    assert_eq!(pages(), 4);
    assert!(
        !manager.rides_cohort_scan(receiver(2)),
        "the next page request releases the laggard"
    );
    assert_eq!(work("cohort_scan_evictions") - before[0], 1);
    assert_eq!(work("initial_replay_reconciles") - before[1], 1);
    // The reconcile names the cohort's log as its cause, not the scan's
    // repair log.
    assert_eq!(work("cohort_lag") - lagged, 1);
    assert!(manager.is_initial_member_replay(receiver(2)));
    assert!(
        manager.rides_cohort_scan(receiver(1)),
        "the others keep the scan"
    );
    assert!(riders[0].markers == 0 && riders[0].table.len() < ROWS);

    riders[1].read();
    assert!((1..ROWS).contains(&riders[1].rows.len()));
    riders[1].rows.clear();
    run(&mut manager, &mut riders, &[], complete);
    assert_eq!(riders[1].rows.len(), ROWS);
    assert!(riders[1].rows.is_sorted(), "laggard lost prefix order");
    for rider in &riders {
        assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
    }
    assert!(manager.dirty_peers.is_empty());
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "cohort_lag", 1.0)],
    );
    assert_eq!(manager.cohort_scan_riders(), Vec::new());
}

// Hold every writer after one page, then rewind each one. The shared
// discovery is over: each private pass owes exactly one visit per live
// prefix and one sweep of that writer's admission proof.
#[test]
fn private_rewind_work_per_live_row_is_flat_from_8_to_32_clients() {
    use crate::manager::initial_member_replay::PacedFallbackCause;

    let expected = table_from(SOURCE, ROWS);
    for count in [8, 32] {
        let mut published = published();
        let manager = &mut published.manager;
        let mut riders: Vec<_> = (1..=count).map(|n| Rider::join(manager, n, 1)).collect();
        let parked: Vec<_> = (1..=count).collect();
        run(manager, &mut riders, &parked, |_, riders| {
            riders.iter().all(|rider| !rider.rx.is_empty())
        });
        for rider in &mut riders {
            rider.read();
            assert!((1..ROWS).contains(&rider.rows.len()));
            rider.rows.clear();
            assert!(manager.recover_initial_member_replay(
                receiver(rider.n),
                PacedFallbackCause::ChangeOutsideScan,
            ));
        }
        let visits = || work("initial_member_replay_visits");
        let units = || work("initial_member_replay_units");
        let start = (visits(), units(), buckets());
        let mut peak = 0;
        for _ in 0..100_000 {
            let before = (visits(), units());
            turn(manager);
            peak = peak.max(visits() - before.0).max(units() - before.1);
            for rider in &mut riders {
                rider.read();
            }
            if complete(manager, &riders) {
                break;
            }
        }
        assert!(complete(manager, &riders));
        let live = usize::from(count) * ROWS;
        let total = (visits() - start.0, units() - start.1);
        eprintln!("clients={count} rows={live} visits/units={total:?} peak={peak}");
        assert_eq!(total, (2 * live, 2 * live));
        assert_eq!(buckets(), start.2);
        assert!(peak <= REGISTRATION_PAGE_SIZE);
        for rider in riders {
            assert_eq!(rider.rows.len(), ROWS);
            assert!(rider.rows.is_sorted());
            assert_eq!(rider.table, expected, "rider {}", rider.n);
        }
    }
}

// One rider starts the proof walk before the others register. More than
// a repair log of changes arrives before anyone has a page to repair.
#[test]
fn a_lone_enrollment_needs_no_rewind_before_discovery() {
    let mut rewinds = Vec::new();
    for joiners in [8, 32] {
        const SIZE: u16 = 6 * 1024;
        let mut group = published_with(usize::from(SIZE));
        let manager = &mut group.manager;
        let before = work("initial_replay_reconciles");
        let proof = work("initial_member_proof_walk_rows");
        let mut riders = vec![Rider::join(manager, 1, 64)];
        settle(manager);
        run(manager, &mut riders, &[], |_, _| {
            work("initial_member_proof_walk_rows") > proof
        });
        assert!(riders[0].table.is_empty());
        let start = buckets();

        // Replace winners, insert a new tail key and withdraw the first.
        let rows = (1..=SIZE)
            .map(|i| route(prefixes(i)[0], OTHER, 200))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(OTHER), rows));
        drain_route_chunks(manager);
        let mut loss = test_routes_received(peer_v4(SOURCE), vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut loss else {
            unreachable!()
        };
        withdrawn.push((prefixes(0)[0], 0));
        manager.handle_update(loss);
        drain_route_chunks(manager);
        turn(manager);
        assert_eq!(buckets(), start, "the lone rider was still preparing");
        riders.extend((2..=joiners).map(|n| Rider::join(manager, n, 64)));
        settle(manager);
        let resolves = work("cohort_page_resolves");
        run(manager, &mut riders, &[], complete);
        assert_eq!(work("cohort_page_resolves") - resolves, usize::from(SIZE));
        let mut expected = table_from(OTHER, usize::from(SIZE) + 1);
        expected.remove(&prefixes(0)[0]);
        for rider in &riders {
            assert!(rider.table == expected, "wrong table for {}", rider.n);
            assert_eq!(rider.private, 0, "rider {} left the shared scan", rider.n);
        }
        rewinds.push(work("initial_replay_reconciles") - before);
    }
    assert_eq!(rewinds, [0, 0], "pre-discovery reconciles at K=8,32");
}

// A source departure mid-cohort changes every winner. Its keys queue into
// the cohort's one repair log, every rider reconciles them in pages, and
// each ends with the surviving source's table. Nobody leaves the scan.
#[test]
fn a_source_departure_mid_cohort_queues_into_the_shared_log() {
    const SMALL: usize = 3 * REGISTRATION_PAGE_SIZE;
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published_with(SMALL);
    let backup = (0..u16::try_from(SMALL).unwrap())
        .map(|index| route(prefixes(index)[0], OTHER, 50))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(OTHER), backup));
    drain_route_chunks(&mut manager);
    let reconciles = work("initial_replay_reconciles");
    let mut riders = vec![
        Rider::join(&mut manager, 1, 1 << 12),
        Rider::join(&mut manager, 2, 1 << 12),
    ];
    run(&mut manager, &mut riders, &[], |_, riders| {
        riders.iter().all(|rider| !rider.table.is_empty())
    });
    assert!(riders.iter().all(|rider| rider.table.len() < SMALL));
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    });
    drain_source_departure(&mut manager);
    assert!(
        [1, 2]
            .iter()
            .all(|n| manager.rides_cohort_scan(receiver(*n)))
    );
    run(&mut manager, &mut riders, &[], complete);
    for rider in &riders {
        assert!(rider.table == table_from(OTHER, SMALL), "rider {}", rider.n);
    }
    assert_eq!(work("initial_replay_reconciles"), reconciles);
    assert!(manager.dirty_peers.is_empty());
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// One rider flaps and another regroups mid-cohort. The flapped session
// drops its place on the scan and its new session joins as a late joiner;
// the regrouped member leaves for its new group's table. The rider that
// stays keeps its pages and its place, and the scan stops with its last rider.
#[test]
fn a_flap_and_a_regroup_leave_the_other_riders_on_the_scan() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut riders = vec![
        Rider::join(&mut manager, 1, 1 << 12),
        Rider::join(&mut manager, 2, 1 << 12),
        Rider::join(&mut manager, 3, 1 << 12),
    ];
    run(&mut manager, &mut riders, &[], |_, riders| {
        riders.iter().all(|rider| !rider.table.is_empty())
    });
    let scanning = |manager: &RibManager| {
        let scans = manager.cohort_scan_riders();
        scans.iter().map(|scan| scan.0).collect::<Vec<_>>()
    };
    assert_eq!(scanning(&manager), [3]);
    // Rider 2's session ends; its replacement starts from an empty table.
    manager.handle_update(RibUpdate::PeerDown {
        peer: receiver(2),
        session_id: 1,
    });
    drain_source_departure(&mut manager);
    assert_eq!(scanning(&manager), [2]);
    riders[1] = Rider {
        rx: {
            let peer = receiver(2);
            manager.handle_update(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 2,
                rs_control_asn: Some(RS_ASN),
            });
            let (out, rx) = mpsc::channel(1 << 12);
            let mut up = test_peer_up(peer, 2, out);
            let RibUpdate::PeerUp {
                peer_asn,
                sendable_families,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = 64_602;
            *sendable_families = V4.to_vec();
            manager.handle_update(up);
            rx
        },
        ..Rider::join(&mut manager, 99, 1)
    };
    riders[1].n = 2;
    settle(&mut manager);
    assert!(
        manager.rides_cohort_scan(receiver(2)),
        "the new session rejoined"
    );
    // Rider 3's export policy changes: another group's table. Its move is
    // still a counted fallback to the resync tick.
    let (reply, _result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: receiver(3),
        export_policy: Some(crate::manager::tests::update_groups::community_chain(
            REGROUP_TAG,
        )),
        reply,
    });
    assert!(!manager.rides_cohort_scan(receiver(3)));
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "group_changed", 1.0)],
    );
    assert!(manager.rides_cohort_scan(receiver(1)));
    run(&mut manager, &mut riders[..2], &[], complete);
    for rider in &riders[..2] {
        assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
    }
    assert!(!manager.dirty_peers.contains(&receiver(1)));
    assert!(!manager.dirty_peers.contains(&receiver(2)));
}

/// A joiner under export `policy`, RS-control for `rs`.
fn policy_client(
    manager: &mut RibManager,
    n: u8,
    rs: Option<u32>,
    policy: &PolicyChain,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = receiver(n);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn: rs,
    });
    let (out, rx) = mpsc::channel(1 << 14);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = 64_600 + u32::from(n);
    *sendable_families = V4.to_vec();
    *export_policy = Some(policy.clone());
    manager.handle_update(up);
    rx
}

/// [`published_with`] for a group under export `policy`: member 200
/// publishes it, and rider 1 joins it.
fn published_under(rows: usize, rs: Option<u32>, policy: &PolicyChain) -> (Published, Vec<Rider>) {
    let (mut manager, tx, _) = fixture(0);
    let table = (0..u16::try_from(rows).unwrap())
        .map(|index| route(prefixes(index)[0], SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), table));
    drain_route_chunks(&mut manager);
    let mut founder = policy_client(&mut manager, 200, rs, policy);
    settle(&mut manager);
    let gid = manager.grouped_member_of(receiver(200));
    assert!(gid.is_some());
    while founder.try_recv().is_ok() {}
    manager.initial_member_replays.min_routes = Some(1);
    manager.initial_dump_defer_min_routes = 0;
    tx.try_send(test_routes_received(peer_v4(SOURCE), vec![]))
        .unwrap();
    let riders = vec![Rider::new(1, policy_client(&mut manager, 1, rs, policy))];
    settle(&mut manager);
    for rider in &riders {
        assert_eq!(manager.grouped_member_of(receiver(rider.n)), gid);
        assert!(manager.rides_cohort_scan(receiver(rider.n)));
    }
    let published = Published {
        manager,
        tx,
        founder,
        _dual_founder: None,
    };
    (published, riders)
}

/// Rider 1 rides alone until it holds rows. Rider 2 then registers, and
/// rider 1 takes one more page before rider 2's first turn. Returns a key
/// of that page. Rider 2 has yet to take the page and has not sent, so no
/// change is recorded for it: only the cohort's page can tell it that a row
/// has changed.
fn page_ahead_of_a_late_joiner(
    manager: &mut RibManager,
    riders: &mut Vec<Rider>,
    join: impl FnOnce(&mut RibManager) -> Rider,
) -> Prefix {
    run(manager, riders, &[], |_, riders| {
        !riders[0].table.is_empty()
    });
    riders.push(join(manager));
    for _ in 0..64 {
        if manager.rides_cohort_scan(receiver(2)) {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(
        manager.rides_cohort_scan(receiver(2)),
        "rider 2 never joined"
    );
    riders[0].read();
    let (rows, shared) = (riders[0].rows.len(), riders[0].shared);
    manager.wake_initial_member_replay();
    assert!(manager.service_initial_member_replay());
    riders[0].read();
    assert!(riders[0].shared > shared, "rider 1 took no shared page");
    riders[1].read();
    assert!(riders[1].table.is_empty(), "rider 2 has sent");
    riders[0].rows[rows].0
}

// Rider A takes a page as shared rows, then a winner in that page changes.
// Rider B has yet to take the page. It gets the new row, never the row the
// cohort resolved for A.
#[test]
fn a_winner_change_drops_the_rows_a_page_resolved_for_an_earlier_rider() {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut riders = vec![Rider::join(&mut manager, 1, 1 << 12)];
    let reconciles = work("initial_replay_reconciles");
    let key = page_ahead_of_a_late_joiner(&mut manager, &mut riders, |manager| {
        Rider::join(manager, 2, 1 << 12)
    });
    let b = 1;
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(key, OTHER, 200)],
    ));
    drain_route_chunks(&mut manager);
    run(&mut manager, &mut riders, &[], complete);
    assert!(
        !riders[b].rows.contains(&(key, peer_v4(SOURCE))),
        "rider {} took a row resolved before the change",
        riders[b].n
    );
    assert!(riders[b].shared > 0);
    let mut expected = table_from(SOURCE, ROWS);
    expected.insert(key, peer_v4(OTHER));
    for rider in &riders {
        assert!(rider.table == expected, "rider {}", rider.n);
    }
    assert_eq!(work("initial_replay_reconciles"), reconciles);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

/// An export policy that rejects the prefixes of a dataset, empty at first.
fn blocked_policy() -> (Arc<DatasetHandle>, PolicyChain) {
    let handle = Arc::new(DatasetHandle::new(
        "blocked",
        DatasetKind::Prefix,
        DatasetData::Prefix(PrefixSet::new([])),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let compiled = RpolFile::parse(
        "dataset prefix-set blocked\n\
         policy p { term t { if route.prefix in blocked { reject } accept } }",
    )
    .unwrap()
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .unwrap()
    .unwrap();
    let chain = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )]);
    (handle, chain)
}

#[derive(Clone, Copy)]
enum Waiter {
    Founder,
    Successor,
    Cancelled,
}

fn finish_competing_build(manager: &mut RibManager) {
    assert!(manager.first_group_pending_writer().is_some());
    for _ in 0..256 {
        if let Some(command) = manager.take_first_group_deferred_intent() {
            manager.handle_update(command);
            assert!(manager.pending_replay_rows(receiver(102)).1.is_some());
            return;
        }
        manager.advance_first_group_build();
    }
    panic!("refresh never replayed");
}

// Publication can finish before the first member has a replay slot. A
// dataset-only reload in that interval must affect even the first page.
fn waiting_founder_dataset_change(block: bool, waiter: Waiter) {
    use crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES;
    use crate::manager::tests::cursor_presize::prefix_dataset;

    let Published {
        mut manager,
        tx: _tx,
        founder: _founder,
        ..
    } = published_with(INITIAL_DUMP_DEFER_MIN_ROUTES);
    manager.first_group_build_min_routes = INITIAL_DUMP_DEFER_MIN_ROUTES;
    manager.initial_member_replays.min_routes = None;
    manager.initial_dump_defer_min_routes = INITIAL_DUMP_DEFER_MIN_ROUTES;
    let mut parked = fill_replay_slots(&mut manager);
    let (handle, policy) = blocked_policy();
    let key = prefixes(0)[0];
    if !block {
        handle.refresh(prefix_dataset([key])).unwrap();
    }
    let peer = receiver(100);
    let founder = policy_client(&mut manager, 100, None, &policy);
    settle(&mut manager);
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(!manager.outbound_peers.contains_key(&peer));
    assert!(founder.is_empty());
    let gid = manager.pending_replay_rows(peer).1.expect("published");
    let group = &manager.group_ribs[&gid];
    assert!(group.members.is_empty());
    assert_eq!(group.table.get(&key, 0).is_some(), block);
    let old_rows = group.table.len();
    let mut peers = vec![peer];
    let successor = matches!(waiter, Waiter::Successor).then(|| {
        peers.push(receiver(101));
        policy_client(&mut manager, 101, None, &policy)
    });
    // Also exercise the shared build slot: the refresh must follow this
    // unrelated cold build without discarding its policy-free table.
    let other =
        matches!(waiter, Waiter::Successor).then(|| client(&mut manager, 102, 64, None, &DUAL));
    let slots = work("first_group_retired_slots");
    let builds = work("synchronous_group_builds");
    let frees = work("group_table_retired_rows");

    // As in generation publication: pin the prior, publish the content,
    // then settle the established dependent with the actual swap.
    let prior = handle.pin();
    handle
        .refresh(prefix_dataset(block.then_some(key)))
        .unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers,
        swaps: (!matches!(waiter, Waiter::Cancelled))
            .then(|| vec![crate::update::DatasetSwap { handle, prior }]),
        reply,
    });
    if other.is_some() {
        finish_competing_build(&mut manager);
    }
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    assert!(founder.is_empty());
    assert!(!manager.group_ribs.contains_key(&gid));
    assert_eq!(work("first_group_retired_slots"), slots);
    assert_eq!(work("group_table_retired_rows"), frees);
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("first_group_build", "policy_evaluation", 1.0)],
    );
    if !matches!(waiter, Waiter::Founder) {
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 1,
        });
    }
    release(&mut manager, &mut parked);
    while manager.optional_destination_retirement_active() {
        let before = work("first_group_retired_slots");
        let charged = manager.advance_optional_destination_retirement();
        assert!((1..=REGISTRATION_PAGE_SIZE).contains(&charged));
        assert!(work("first_group_retired_slots") - before <= charged);
    }
    assert!(work("first_group_retired_slots") - slots >= old_rows);
    let mut rider = match waiter {
        Waiter::Founder => Rider::new(100, founder),
        Waiter::Successor => Rider::new(101, successor.unwrap()),
        Waiter::Cancelled => {
            settle(&mut manager);
            assert!(!manager.group_ribs.contains_key(&gid));
            assert!(!manager.pending_initial_registrations.contains(&peer));
            assert!(manager.first_group_slot_available());
            Rider::new(101, policy_client(&mut manager, 101, None, &policy))
        }
    };
    run(
        &mut manager,
        std::slice::from_mut(&mut rider),
        &[],
        complete,
    );
    assert_eq!(work("synchronous_group_builds"), builds);
    assert_refreshed_table(&rider, key, block);
}

fn assert_refreshed_table(rider: &Rider, key: Prefix, block: bool) {
    assert_eq!(
        rider
            .rows
            .iter()
            .filter(|(prefix, _)| *prefix == key)
            .count(),
        usize::from(!block),
        "announcements of {key} through End-of-RIB"
    );
    let mut expected = table_from(SOURCE, crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES);
    if block {
        expected.remove(&key);
    }
    assert_eq!(rider.table, expected);
}

#[test]
fn waiting_founder_dataset_removes_prefix() {
    waiting_founder_dataset_change(true, Waiter::Founder);
}

#[test]
fn waiting_founder_dataset_adds_prefix() {
    waiting_founder_dataset_change(false, Waiter::Founder);
}

#[test]
fn waiting_founder_dataset_successor_uses_new_verdict_after_competing_build() {
    waiting_founder_dataset_change(true, Waiter::Successor);
    waiting_founder_dataset_change(false, Waiter::Successor);
}

#[test]
fn waiting_founder_dataset_cancellation_leaves_no_table_for_a_later_join() {
    waiting_founder_dataset_change(false, Waiter::Cancelled);
    waiting_founder_dataset_change(true, Waiter::Cancelled);
}

// As in the queued-rejoin test, changing the other of two crowded prefixes
// while one is ranked never invalidates the active rank or fills the repair
// log. A dataset refresh waiting for this competing per-client-best build's
// slot must still reach its bounded handoff.
#[test]
fn two_alternating_crowded_prefixes_cannot_starve_a_waiting_dataset_refresh() {
    use crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES;
    use crate::manager::tests::cursor_presize::prefix_dataset;

    // Include discovery of all 10,000 winners and paged retirement.
    const TURNS: usize = 4096;
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published_with(INITIAL_DUMP_DEFER_MIN_ROUTES);
    manager.first_group_build_min_routes = INITIAL_DUMP_DEFER_MIN_ROUTES;
    manager.initial_member_replays.min_routes = None;
    manager.initial_dump_defer_min_routes = INITIAL_DUMP_DEFER_MIN_ROUTES;
    let _parked = fill_replay_slots(&mut manager);
    let (handle, policy) = blocked_policy();
    let key = prefixes(0)[0];
    let peer = receiver(100);
    let _founder = policy_client(&mut manager, 100, None, &policy);
    settle(&mut manager);
    assert!(manager.pending_initial_registrations.contains(&peer));
    let gid = manager.pending_replay_rows(peer).1.expect("published");
    assert!(manager.group_ribs[&gid].members.is_empty());

    // Two crowded prefixes of the competing per-client-best build, with the
    // losing path changing between preferences 101 and 102.
    let pcb_peer = 102;
    let client_asn = 64_600 + u32::from(pcb_peer);
    super::super::pcb_work::seed_crowded_prefixes(&mut manager, 2, 128, client_asn);
    let _pcb_rx = shaped_client(&mut manager, pcb_peer, 64, Some(RS_ASN), &V4, true);
    assert!(manager.first_group_build.is_some());

    // The refresh waits behind the competing build without changing the
    // waiting founder until that build gives up the slot.
    let prior = handle.pin();
    handle.refresh(prefix_dataset([key])).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![peer],
        swaps: Some(vec![crate::update::DatasetSwap { handle, prior }]),
        reply,
    });
    assert!(response.try_recv().is_err(), "refresh did not wait");
    assert!(
        manager.first_group_pending_writer().is_some(),
        "the build did not hold the waiting refresh"
    );

    let mut next = 0;
    let mut changes = 0;
    let mut replayed = false;
    for _ in 0..TURNS {
        if let Some(command) = manager.take_first_group_deferred_intent() {
            manager.handle_update(command);
            replayed = true;
            break;
        }
        let prefix = prefixes(next)[0];
        if !manager.loc_rib.registration_candidate_queued(&prefix) {
            let losing = route(prefix, OTHER, 101 + (changes / 2) % 2);
            manager.handle_update(test_routes_received(peer_v4(OTHER), vec![losing]));
            drain_route_chunks(&mut manager);
            changes += 1;
        }
        let queued = manager.loc_rib.registration_candidate_queued(&prefix);
        manager.advance_first_group_build();
        if queued && !manager.loc_rib.registration_candidate_queued(&prefix) {
            next ^= 1;
        }
    }
    assert!(changes > 2);
    assert!(
        replayed,
        "the dataset refresh still waits after {TURNS} turns"
    );
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    assert!(!manager.group_ribs.contains_key(&gid));
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "per_client_best_build",
        &[("per_client_best_build", "lag", 1.0)],
    );
}

// A reload of the export policy's dataset mid-cohort restages the group
// with no Loc-RIB write: a row rider A already took in a shared page is now
// rejected. A keeps its place on the scan and withdraws the row from the
// cohort's repair log. Rider B, which has yet to take the page, never
// receives the row.
#[test]
fn a_dataset_reload_mid_cohort_restages_a_page_another_rider_has_taken() {
    const SMALL: usize = 3 * REGISTRATION_PAGE_SIZE;
    let (handle, policy) = blocked_policy();
    let (
        Published {
            mut manager,
            tx: _tx,
            ..
        },
        mut riders,
    ) = published_under(SMALL, None, &policy);
    let reconciles = work("initial_replay_reconciles");
    let key = page_ahead_of_a_late_joiner(&mut manager, &mut riders, |manager| {
        Rider::new(2, policy_client(manager, 2, None, &policy))
    });
    let b = 1;
    let Prefix::V4(blocked) = key else {
        unreachable!()
    };
    handle
        .refresh(DatasetData::Prefix(PrefixSet::new([PrefixSetEntry {
            prefix: Prefix::V4(blocked),
            ge: None,
            le: None,
        }])))
        .expect("the dataset changed");
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![receiver(200), receiver(1), receiver(2)],
        swaps: None,
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    assert!(
        riders
            .iter()
            .all(|rider| manager.rides_cohort_scan(receiver(rider.n))),
        "a rider left the scan at the reload"
    );
    run(&mut manager, &mut riders, &[], complete);
    assert!(
        riders[b].rows.iter().all(|(prefix, _)| *prefix != key),
        "rider {} took a row resolved before the reload",
        riders[b].n
    );
    assert!(riders[b].shared > 0);
    let mut expected = table_from(SOURCE, SMALL);
    expected.remove(&key);
    for rider in &riders {
        assert!(rider.table == expected, "rider {}", rider.n);
    }
    assert_eq!(work("initial_replay_reconciles"), reconciles);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

/// A permit-all export policy that edits the route's communities.
fn editing_chain(edit: impl FnOnce(&mut rustbgpd_policy::RouteModifications)) -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    edit(&mut statement.modifications);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

// The source tags a row "do not announce to rider B" after rider A took its
// page. The export policy strips that community, so the staged row is
// unchanged and only its source-control input moves. B, which has yet to
// take the page, never receives the row the cohort resolved for A.
#[test]
fn a_tag_only_change_drops_the_rows_a_page_resolved_for_an_earlier_rider() {
    // `0:ASN` suppresses the row toward that member.
    let tags = [64_601_u32, 64_602];
    let policy = editing_chain(|edit| edit.communities_remove.extend(tags));
    let (
        Published {
            mut manager,
            tx: _tx,
            ..
        },
        mut riders,
    ) = published_under(ROWS, Some(RS_ASN), &policy);
    let reconciles = work("initial_replay_reconciles");
    let key = page_ahead_of_a_late_joiner(&mut manager, &mut riders, |manager| {
        Rider::new(2, policy_client(manager, 2, Some(RS_ASN), &policy))
    });
    let (a, b) = (0, 1);
    let mut tagged = route(key, SOURCE, 100);
    AttrSet::edit(&mut tagged.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![tags[b]]));
    });
    manager.handle_update(test_routes_received(peer_v4(SOURCE), vec![tagged]));
    drain_route_chunks(&mut manager);
    run(&mut manager, &mut riders, &[], complete);
    assert!(
        riders[b].rows.iter().all(|(prefix, _)| *prefix != key),
        "rider {} took a row resolved before the tag",
        riders[b].n
    );
    assert!(riders[b].shared > 0);
    let full = table_from(SOURCE, ROWS);
    assert!(riders[a].table == full, "rider {}", riders[a].n);
    let mut suppressed = full;
    suppressed.remove(&key);
    assert!(riders[b].table == suppressed, "rider {}", riders[b].n);
    assert_eq!(work("initial_replay_reconciles"), reconciles);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// The export policy adds a control community for the riders' route-server
// ASN. RFC 7947 scrubs it toward each member, so no such row is the same
// toward every rider: each resolves its own slot, and none receives the
// community.
#[test]
fn a_control_community_the_policy_adds_keeps_a_row_out_of_the_shared_page() {
    let tag = (RS_ASN << 16) | 7;
    let policy = editing_chain(|edit| edit.communities_add.push(tag));
    let (
        Published {
            mut manager,
            tx: _tx,
            ..
        },
        mut riders,
    ) = published_under(ROWS, Some(RS_ASN), &policy);
    riders.push(Rider::new(
        2,
        policy_client(&mut manager, 2, Some(RS_ASN), &policy),
    ));
    run(&mut manager, &mut riders, &[], complete);
    for rider in &riders {
        assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
        assert_eq!(rider.control_tagged, 0, "rider {}", rider.n);
        assert_eq!(rider.shared, 0, "rider {}", rider.n);
    }
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// Three quarters of the rows change before the scan reaches them, so each
// rider takes them as repairs first. A discovery page then holds keys the
// rider has and keys it lacks: it takes the rest key by key. Skipping a
// page it holds only part of would leave it short.
#[test]
fn a_rider_holding_part_of_a_page_takes_the_rest_key_by_key() {
    const SMALL: usize = 3 * REGISTRATION_PAGE_SIZE;
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published_with(SMALL);
    let mut riders = vec![
        Rider::join(&mut manager, 1, 1 << 12),
        Rider::join(&mut manager, 2, 1 << 12),
    ];
    settle(&mut manager);
    assert!(manager.rides_cohort_scan(receiver(1)) && manager.rides_cohort_scan(receiver(2)));
    let reconciles = work("initial_replay_reconciles");
    let changed = (0..u16::try_from(SMALL).unwrap())
        .filter(|index| index % 4 != 0)
        .map(|index| route(prefixes(index)[0], SOURCE, 150))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), changed));
    drain_route_chunks(&mut manager);
    run(&mut manager, &mut riders, &[], complete);
    for rider in &riders {
        assert!(
            rider.table == table_from(SOURCE, SMALL),
            "rider {}: {} rows",
            rider.n,
            rider.table.len()
        );
    }
    assert_eq!(work("initial_replay_reconciles"), reconciles);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

// An outbound prefix limit lands on one rider mid-cohort. Its commits meet
// the limit on pages the riders before and after it take as the same
// shared rows; they still receive every row.
#[test]
fn a_prefix_limit_caps_one_riders_commit_of_a_page_the_others_share() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    const LIMIT: u32 = 2_000;
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published();
    let mut riders: Vec<_> = (1..=3)
        .map(|n| Rider::join(&mut manager, n, 1 << 12))
        .collect();
    run(&mut manager, &mut riders, &[], |_, riders| {
        riders.iter().all(|rider| !rider.table.is_empty())
    });
    assert!(
        riders
            .iter()
            .all(|rider| rider.table.len() < LIMIT as usize)
    );
    prepare(
        &mut manager,
        1,
        limit_config(&[(receiver(2), Some(LIMIT), None)], &[]),
    )
    .expect("the admitted pages fit the limit");
    apply(&mut manager, 1, true).expect("applied mid-cohort");
    assert!((1..=3).all(|n| manager.rides_cohort_scan(receiver(n))));
    run(&mut manager, &mut riders, &[], complete);
    assert_eq!(riders[1].table.len(), LIMIT as usize);
    for rider in [&riders[0], &riders[2]] {
        assert!(rider.table == table_from(SOURCE, ROWS), "rider {}", rider.n);
        assert!(
            rider.shared >= usize::from(PAGES) && rider.private == 0,
            "rider {}: {} shared, {} private",
            rider.n,
            rider.shared,
            rider.private
        );
    }
    assert_eq!(manager.cohort_scan_riders(), Vec::new());
}

// Count only turns offered to the registered replay with a draining writer.
// A separate clean pass at each size supplies the discovery work bound.
fn transparent_replay_turns(rows: usize, churn_budget: Option<usize>) -> usize {
    let Published {
        mut manager,
        tx: _tx,
        ..
    } = published_with(rows);
    let mut riders = [Rider::new(1, client(&mut manager, 1, 4096, None, &V4))];
    run(&mut manager, &mut riders, &[], |_, riders| {
        !riders[0].table.is_empty()
    });
    let rider = &mut riders[0];
    assert!(rider.table.len() < rows);
    let hot = rider.rows[0].0;
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let mut expected = table_from(SOURCE, rows);
    let mut hot_history = Vec::new();
    let original = route(hot, SOURCE, 100);
    let alternate = route(hot, OTHER, 200);
    for step in 0..churn_budget.unwrap_or(256) {
        if churn_budget.is_some() {
            let pref = if step % 2 == 0 { 200 } else { 50 };
            manager.handle_update(test_routes_received(
                peer_v4(OTHER),
                vec![route(hot, OTHER, pref)],
            ));
            drain_route_chunks(&mut manager);
            expected.insert(
                hot,
                if pref == 200 {
                    alternate.peer
                } else {
                    original.peer
                },
            );
        }
        turn(&mut manager);
        while let Ok(update) = rider.rx.try_recv() {
            assert_eq!(rider.markers, 0, "rows after initial End-of-RIB");
            assert!(update.unicast_withdrawals().next().is_none());
            for row in update.announce.iter() {
                let source = if row.peer == alternate.peer {
                    &alternate
                } else {
                    &original
                };
                assert_eq!(
                    (row.peer, row.path_id, row.next_hop, &*row.attributes),
                    (source.peer, 0, source.next_hop, &*source.attributes)
                );
                rider.table.insert(row.prefix, row.peer);
                if row.prefix == hot {
                    hot_history.push(row.peer);
                }
            }
            if !update.end_of_rib.is_empty() {
                assert_eq!(update.end_of_rib, V4);
                assert!(
                    rider.table == expected,
                    "inexact receiver table at initial End-of-RIB"
                );
                rider.markers += 1;
            }
        }
        if rider.markers == 1 {
            assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
            crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
            if churn_budget.is_some() {
                assert!(hot_history.starts_with(&[
                    alternate.peer,
                    original.peer,
                    alternate.peer,
                    original.peer
                ]));
            }
            return step + 1;
        }
    }
    panic!(
        "no initial End-of-RIB after {churn_budget:?} turns, delivered {} of {rows} prefixes",
        rider.table.len()
    );
}

#[test]
fn a_transparent_joiner_finishes_its_initial_replay_during_steady_updates() {
    for pages in [8, 32] {
        let rows = pages * REGISTRATION_PAGE_SIZE;
        let clean = transparent_replay_turns(rows, None);
        // Discovery alternates with repairs for the single changed key.
        let budget = 2 * clean + 8 + 2;
        let churn = transparent_replay_turns(rows, Some(budget));
        eprintln!("pages={pages} clean_turns={clean} churn_turns={churn} bound={budget}");
    }
}

mod steady_changes;
mod table_order;
