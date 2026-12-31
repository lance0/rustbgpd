use std::collections::{HashMap, HashSet};

use super::{
    FastSet, Ipv4Addr, LocRib, Prefix, REGISTRATION_PAGE_SIZE, REGISTRATION_VISITS,
    RegistrationPage, RegistrationScanStatus, Route, ScanBoundary, ScanPosition,
    registration_route,
};
use crate::PeerId;
use crate::adj_rib_out::AdjRibOut;

/// Finish physical discovery on a populated, stable layout. Each later change
/// replaces an already discovered winner and can only reach the build by repair.
fn discovered_winners(count: usize) -> (LocRib, Vec<Route>) {
    let mut loc = LocRib::with_capacity(count);
    let routes: Vec<_> = (0..u32::try_from(count).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    loc.start_registration_scan();
    let mut discovered = FastSet::default();
    while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
        let page = loc.take_registration_page();
        assert!(page.bucket_visits <= REGISTRATION_PAGE_SIZE);
        assert_eq!(page.repairs, 0);
        discovered.extend(page.keys);
    }
    assert_eq!(discovered.len(), count);
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Ready
    );
    (loc, routes)
}

#[test]
fn candidate_only_changes_belong_to_the_per_client_best_founder() {
    let mut loc = LocRib::new();
    let route = registration_route(0);
    let prefix = route.prefix;
    let affected = std::collections::HashSet::from([prefix]);
    assert!(loc.recompute(prefix, [&route].into_iter()));
    loc.start_registration_scan();
    loc.start_member_replay_scan(route.peer, None);

    loc.record_registration_candidate_changes(&affected);
    assert!(!loc.registration_candidate_queued(&prefix));
    loc.track_registration_candidates();
    loc.record_registration_candidate_changes(&affected);
    loc.record_registration_candidate_changes(&affected);
    assert!(loc.registration_candidate_queued(&prefix));
    assert!(!loc.member_replay_change_recorded(route.peer, prefix));

    let discovery = loc.take_registration_page();
    assert!(discovery.keys.is_empty(), "the repair owns this prefix");
    let repair = loc.take_registration_page();
    assert_eq!(repair.keys, [prefix]);
    assert_eq!(repair.repairs, 1);
    assert!(!loc.registration_candidate_queued(&prefix));

    // A later mutation must invalidate even a prefix already handed to a
    // candidate walk. Such a walk may still be between source or path visits.
    loc.record_registration_candidate_changes(&affected);
    assert!(loc.registration_candidate_queued(&prefix));
    assert_eq!(loc.take_registration_page().keys, [prefix]);
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Ready
    );
}

#[test]
fn bulk_candidate_overflow_invalidates_an_unqueued_partial_walk() {
    let mut loc = LocRib::new();
    let prefix = registration_route(0).prefix;
    loc.start_registration_scan();
    loc.track_registration_candidates();
    assert!(loc.begin_bulk_candidate_changes(1));
    assert!(!loc.registration_candidate_queued(&prefix));

    assert!(!loc.begin_bulk_candidate_changes(super::REGISTRATION_REPAIR_LIMIT + 1));
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Overflow
    );
    assert!(loc.registration_candidate_queued(&prefix));
}

/// A recorded batch fits exactly up to [`REGISTRATION_REPAIR_LIMIT`] distinct
/// keys; the first excess overflows, and the bulk fast path takes the same
/// bound.
#[test]
fn batch_repair_changes_accept_exactly_the_limit() {
    use super::REGISTRATION_REPAIR_LIMIT;
    let keys = |count: usize| -> std::collections::HashSet<Prefix> {
        (0..u32::try_from(count).unwrap())
            .map(|n| registration_route(n).prefix)
            .collect()
    };
    let mut loc = LocRib::new();
    loc.start_registration_scan();
    loc.track_registration_candidates();
    loc.record_registration_candidate_changes(&keys(REGISTRATION_REPAIR_LIMIT - 1));
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Scanning
    );
    loc.record_registration_candidate_changes(&keys(REGISTRATION_REPAIR_LIMIT));
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Scanning
    );
    {
        let scan = loc
            .registration_scans
            .as_ref()
            .unwrap()
            .build
            .as_ref()
            .unwrap();
        assert_eq!(scan.repairs.len(), REGISTRATION_REPAIR_LIMIT);
    }
    loc.record_registration_candidate_changes(&keys(REGISTRATION_REPAIR_LIMIT + 1));
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Overflow
    );

    let mut loc = LocRib::new();
    loc.start_registration_scan();
    loc.track_registration_candidates();
    assert!(loc.begin_bulk_candidate_changes(REGISTRATION_REPAIR_LIMIT));
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Scanning
    );
    assert!(!loc.begin_bulk_candidate_changes(REGISTRATION_REPAIR_LIMIT + 1));
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Overflow
    );
}

fn change_next_hops(loc: &mut LocRib, routes: &mut [Route], last_octet: u8) {
    for route in routes {
        route.next_hop = Ipv4Addr::new(192, 0, 2, last_octet).into();
        assert!(loc.recompute(route.prefix, [&*route].into_iter()));
    }
}

#[test]
fn registration_repairs_cold_winners_amid_a_full_page_of_hot_changes() {
    let (mut loc, mut routes) = discovered_winners(REGISTRATION_PAGE_SIZE + 2);
    let (cold, hot) = routes.split_at_mut(2);
    change_next_hops(&mut loc, cold, 1);
    let mut repaired = FastSet::default();
    for turn in 0..4 {
        change_next_hops(&mut loc, hot, 1 + turn % 2);
        let page = loc.take_registration_page();
        assert_eq!(page.bucket_visits, 0);
        assert_eq!(page.repairs, REGISTRATION_PAGE_SIZE);
        repaired.extend(page.keys);
        if loc.registration_scan_status() == RegistrationScanStatus::Ready {
            break;
        }
    }
    assert!(
        cold.iter().all(|r| repaired.contains(&r.prefix)),
        "both older changes must get a repair visit while hot changes continue"
    );
    assert_eq!(repaired.len(), cold.len() + hot.len());
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Ready
    );
}

#[test]
fn registration_repairs_over_one_page_of_hot_changes_finish_when_arrivals_stop() {
    let (mut loc, mut routes) = discovered_winners(REGISTRATION_PAGE_SIZE + 1);
    let mut repaired = FastSet::default();
    let mut last_page = Vec::new();
    for turn in 0..4 {
        change_next_hops(&mut loc, &mut routes, 1 + turn % 2);
        let page = loc.take_registration_page();
        assert_eq!(page.bucket_visits, 0);
        assert_eq!(page.repairs, REGISTRATION_PAGE_SIZE);
        last_page = page.keys;
        repaired.extend(last_page.iter().copied());
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Scanning
        );
    }
    assert_eq!(repaired.len(), routes.len(), "each hot key gets service");
    let tail = loc.take_registration_page();
    assert_eq!(tail.bucket_visits, 0);
    assert_eq!(tail.repairs, 1);
    let last_changes: FastSet<_> = last_page.into_iter().chain(tail.keys).collect();
    assert_eq!(last_changes.len(), routes.len());
    assert_eq!(
        loc.registration_scan_status(),
        RegistrationScanStatus::Ready
    );
}

/// A route message of sixteen chunks changes a full page of keys on every
/// turn but the one that receives it. Alternating with discovery serves half
/// of that and overflows the log within a dozen turns.
#[test]
fn registration_keeps_up_with_a_full_page_of_changes_on_sixteen_turns_in_seventeen() {
    const ROUTES: usize = 8 * REGISTRATION_PAGE_SIZE;
    let mut loc = LocRib::with_capacity(ROUTES);
    let mut routes: Vec<_> = (0..u32::try_from(ROUTES).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    loc.start_registration_scan();
    let mut built = FastSet::default();
    let (mut discovery_pages, mut changed) = (0, 0);
    for turn in 0..4096 {
        if turn % 17 != 0 {
            let start = changed % ROUTES;
            let octet = u8::try_from(1 + changed / ROUTES % 2).unwrap();
            change_next_hops(
                &mut loc,
                &mut routes[start..start + REGISTRATION_PAGE_SIZE],
                octet,
            );
            changed += REGISTRATION_PAGE_SIZE;
        }
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Scanning,
            "turn {turn}"
        );
        let page = loc.take_registration_page();
        assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
        discovery_pages += usize::from(page.bucket_visits > 0);
        let discovery_done = page.bucket_visits > 0 && {
            built.extend(page.keys);
            built.len() == ROUTES
        };
        if discovery_done {
            // Every route was discovered while the changes continued, on the
            // turns the log left free: about one per message.
            assert!(changed > 4 * ROUTES, "changes outlasted the repair log");
            assert!(
                discovery_pages <= turn / 17 + 3,
                "{discovery_pages} of {turn}"
            );
            while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
                loc.take_registration_page();
            }
            assert_eq!(
                loc.registration_scan_status(),
                RegistrationScanStatus::Ready
            );
            return;
        }
    }
    panic!("discovery did not finish under sustained changes");
}

#[test]
fn member_replay_tracks_changed_keys_and_keeps_each_cursor_independent() {
    let (mut loc, mut routes) = discovered_winners(2 * REGISTRATION_PAGE_SIZE);
    let [a, b] = [1, 2].map(|n| crate::PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, n)));
    let mut table = AdjRibOut::new(a);
    for route in &routes {
        table.insert(route.clone());
    }
    loc.start_member_replay_scan(a, None);
    let first = loc.take_member_replay_page(a, &table, false, Vec::new);
    assert_eq!(first.bucket_visits, REGISTRATION_PAGE_SIZE);
    let prefix = first.keys[0];
    let route = routes.iter_mut().find(|r| r.prefix == prefix).unwrap();
    route.next_hop = Ipv4Addr::new(198, 51, 100, 1).into();
    assert!(loc.recompute(prefix, [&*route].into_iter()));

    loc.start_member_replay_scan(b, None);
    assert!(loc.recompute(prefix, std::iter::empty()));
    let a_page = loc.take_member_replay_page(a, &table, false, Vec::new);
    assert_eq!(a_page.keys, [prefix]);
    assert!(a_page.displaced.is_empty());
    loc.stop_member_replay_scan(a);
    // Finishing a different member does not consume this member's repair.
    let discovery = loc.take_member_replay_page(b, &table, false, Vec::new);
    assert_eq!(discovery.bucket_visits, REGISTRATION_PAGE_SIZE);
    assert!(!discovery.keys.contains(&prefix));
    let repair = loc.take_member_replay_page(b, &table, false, Vec::new);
    assert_eq!(repair.keys, [prefix]);
    assert!(repair.displaced.is_empty());
    loc.stop_member_replay_scan(b);
    // Both members coexisted with the private group scan.
    assert_eq!(loc.take_registration_page().keys, [prefix]);
    loc.stop_registration_scan();
    assert!(loc.registration_scans.is_none());

    // Replacing the session under the same peer begins a fresh discovery.
    loc.start_member_replay_scan(a, None);
    assert_eq!(
        loc.member_replay_scan_status(a),
        RegistrationScanStatus::Scanning
    );
    let page = loc.take_member_replay_page(a, &table, false, Vec::new);
    assert_eq!(page.bucket_visits, REGISTRATION_PAGE_SIZE);
    assert_eq!(page.repairs, 0);
    assert!(!page.keys.contains(&prefix));
    let surviving = page.keys[0];
    loc.record_targeted_replay_changes(&[a].into(), &[], &[surviving].into());
    let repair = loc.take_member_replay_page(a, &table, false, Vec::new);
    assert_eq!(repair.keys, [surviving]);
    assert_eq!(repair.repairs, 1);
}

// The pass is cut, and more routes than one page are gone while the member is
// still marked as refused: each of them must be named, to end its mark.
#[test]
fn a_cut_pass_names_every_refused_key_without_a_route() {
    let peer = PeerId::LOCAL;
    let rows = u32::try_from(2 * REGISTRATION_PAGE_SIZE).unwrap();
    let mut loc = LocRib::new();
    let mut table = AdjRibOut::new(peer);
    let add = |loc: &mut LocRib, table: &mut AdjRibOut, n| {
        let route = registration_route(n);
        assert!(loc.recompute(route.prefix, [&route].into_iter()));
        table.insert(route);
    };
    for n in 0..rows {
        add(&mut loc, &mut table, 4 * n);
    }
    let gone: Vec<_> = (0..rows + 5)
        .map(|n| registration_route(4 * rows + 4 * n + 3).prefix)
        .collect();
    loc.start_member_replay_scan(peer, None);
    loc.take_member_replay_page(peer, &table, true, || gone.clone());
    for n in rows / 2..rows {
        for offset in [1, 2] {
            add(&mut loc, &mut table, 4 * n + offset);
        }
    }
    let (mut named, mut copies) = (FastSet::default(), 0);
    for _ in 0..64 {
        let page = loc.take_member_replay_page(peer, &table, true, || {
            copies += 1;
            gone.clone()
        });
        assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
        named.extend(page.keys);
        if loc.member_replay_scan_status(peer) == RegistrationScanStatus::Ready {
            assert_eq!(copies, 1);
            assert_eq!(gone.iter().filter(|key| !named.contains(*key)).count(), 0);
            return;
        }
    }
    panic!("the pass did not end");
}

// More rows appear ahead than the pass can visit. Even with no denials
// the untouched suffix must reach the member, via the buckets, before Ready.
#[test]
fn private_rewind_cuts_a_growing_table_without_losing_its_suffix() {
    use crate::prefix_map::WALKED;

    let peer = PeerId::LOCAL;
    let rows = 2 * REGISTRATION_PAGE_SIZE;
    let mut loc = LocRib::new();
    let mut table = AdjRibOut::new(peer);
    let mut expected = FastSet::default();
    for n in 0..u32::try_from(rows).unwrap() {
        let route = registration_route(4 * n);
        assert!(loc.recompute(route.prefix, [&route].into_iter()));
        expected.insert(route.prefix);
        table.insert(route);
    }
    loc.start_member_replay_scan(peer, None);
    let start = WALKED.get();
    let first = loc.take_member_replay_page(peer, &table, false, Vec::new);
    assert_eq!(first.keys.len(), REGISTRATION_PAGE_SIZE);
    let first: FastSet<_> = first.keys.into_iter().collect();
    let mut seen = first.clone();
    for n in u32::try_from(REGISTRATION_PAGE_SIZE).unwrap()..u32::try_from(rows).unwrap() {
        for offset in [1, 2] {
            let route = registration_route(4 * n + offset);
            assert!(loc.recompute(route.prefix, [&route].into_iter()));
            expected.insert(route.prefix);
            table.insert(route);
        }
    }
    let buckets = REGISTRATION_VISITS.get().0;
    for _ in 0..64 {
        let before = WALKED.get();
        let page = loc.take_member_replay_page(peer, &table, false, Vec::new);
        assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
        assert!(WALKED.get() - before <= page.bucket_visits);
        // The buckets do not repeat what the table part sent.
        assert!(page.keys.iter().all(|key| !first.contains(key)));
        seen.extend(page.keys);
        if loc.member_replay_scan_status(peer) == RegistrationScanStatus::Ready {
            assert_eq!(
                WALKED.get() - start,
                rows + rows / 4 + REGISTRATION_PAGE_SIZE
            );
            assert!(REGISTRATION_VISITS.get().0 > buckets);
            assert_eq!(expected.difference(&seen).count(), 0, "lost live suffix");
            return;
        }
    }
    panic!("private discovery did not stop on its first wrap");
}

/// The next page of cohort scan `id` when the group table holds no row, so
/// that every key comes from the Loc-RIB buckets.
fn bucket_page(loc: &mut LocRib, id: u32, discover: bool) -> RegistrationPage {
    loc.take_cohort_replay_page(id, discover, &AdjRibOut::new(PeerId::LOCAL), true)
}

/// Start cohort scan `id` and take it past the empty group table.
fn start_bucket_scan(loc: &mut LocRib, id: u32) {
    loc.start_cohort_replay_scan(id);
    let page = bucket_page(loc, id, true);
    assert_eq!((page.keys.len(), page.bucket_visits), (0, 0));
}

/// Take discovery pages of cohort scan `id` until it reaches `end`,
/// returning every key they carried.
fn ride_until(loc: &mut LocRib, id: u32, end: ScanBoundary) -> FastSet<Prefix> {
    let mut seen = FastSet::default();
    for _ in 0..10_000 {
        if loc.cohort_replay_lap_reached(id, end) {
            return seen;
        }
        let page = bucket_page(loc, id, true);
        assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
        seen.extend(page.keys);
    }
    panic!("the scan never came back around");
}

// A cohort's scan wraps. A rider that joins before its first page completes
// after one pass. A late joiner completes one pass after the next shard
// boundary, having seen every key, including those the scan had passed
// before it joined.
#[test]
fn a_cohort_scan_wraps_and_serves_a_late_joiner_one_whole_pass() {
    // Enough rows for the table to have split into shards.
    let count = 3 * crate::fast_hash::SHARD_SPLIT_AT / 2;
    let mut loc = LocRib::new();
    let routes: Vec<_> = (0..u32::try_from(count).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    assert!(loc.routes.shards().len() > 1);
    let all: FastSet<_> = routes.iter().map(|route| route.prefix).collect();
    let buckets = || REGISTRATION_VISITS.with(|visits| visits.get().0);
    let mut total = 0;
    for shard in loc.routes.shards() {
        total += shard.num_buckets();
    }

    let first = ScanBoundary::FIRST_LAP;
    start_bucket_scan(&mut loc, 7);
    let before = buckets();
    // The first rider is part of the way round when the late one joins,
    // inside a shard.
    let mut early = FastSet::default();
    for _ in 0..3 {
        early.extend(bucket_page(&mut loc, 7, true).keys);
    }
    let late = loc.cohort_replay_lap_end(7);
    assert!(late > first && !loc.cohort_replay_lap_reached(7, first));
    let joined = buckets();

    // What the scan carried between the late rider's joining and the end
    // of the first rider's pass.
    let between = ride_until(&mut loc, 7, first);
    early.extend(between.iter().copied());
    assert_eq!(early, all, "the first rider's pass missed keys");
    assert_eq!(
        buckets() - before,
        total,
        "one pass visits each bucket once"
    );

    // The late joiner rides on from where the first rider's pass ended.
    let mut seen: FastSet<_> = ride_until(&mut loc, 7, late);
    assert!(
        seen.len() < all.len(),
        "the rest of the pass was the whole table"
    );
    seen.extend(between);
    assert!(seen == all, "the late joiner missed keys");
    let ridden = buckets() - joined;
    assert!(
        (total..total + total / 4).contains(&ridden),
        "a late joiner rides one pass and the rest of a shard: {ridden} of {total}"
    );
    loc.stop_cohort_replay_scan(7);
    assert!(loc.registration_scans.is_none());
}

// Growth that rehashes the single table mid-pass rewinds the cohort's
// cursor. A rider that joined inside the pass still sees every key before
// the scan reaches its boundary, and each new key is queued as a repair.
#[test]
fn a_rehash_mid_pass_leaves_a_late_joiner_no_missed_key() {
    let count = 3 * REGISTRATION_PAGE_SIZE;
    let mut loc = LocRib::new();
    let routes: Vec<_> = (0..u32::try_from(8 * count).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes[..count] {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    start_bucket_scan(&mut loc, 1);
    let first = bucket_page(&mut loc, 1, true);
    assert_eq!(first.bucket_visits, REGISTRATION_PAGE_SIZE);
    let late = loc.cohort_replay_lap_end(1);
    let buckets = loc.routes.shards()[0].num_buckets();
    let mut grown = count;
    while loc.routes.shards()[0].num_buckets() == buckets && loc.routes.shards().len() == 1 {
        let route = &routes[grown];
        assert!(loc.recompute(route.prefix, [route].into_iter()));
        grown += 1;
    }
    let mut seen = FastSet::default();
    for _ in 0..10_000 {
        if loc.cohort_replay_lap_reached(1, late) && loc.cohort_replay_repairs(1) == 0 {
            break;
        }
        assert!(!loc.cohort_replay_overflowed(1));
        seen.extend(bucket_page(&mut loc, 1, true).keys);
    }
    let all: FastSet<_> = routes[..grown].iter().map(|route| route.prefix).collect();
    assert_eq!(seen, all);
}

// A shard that rehashes while the cohort's scan is inside it rewinds the
// scan to that shard's first bucket. On a table split into shards, the
// first rider and a late joiner whose pass ends at the next shard boundary
// both pass the rehashed shard once, and both still see every key.
#[test]
fn a_rehash_of_the_shard_under_the_scan_rewinds_it_for_riders_that_pass_it_once() {
    let count = 3 * crate::fast_hash::SHARD_SPLIT_AT / 2;
    let mut loc = LocRib::new();
    let routes: Vec<_> = (0..u32::try_from(4 * count).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes[..count] {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    assert!(loc.routes.shards().len() > 1);
    let cursor = |loc: &LocRib| {
        let scan = &loc.registration_scans.as_ref().unwrap().cohorts[&1];
        (scan.shard, scan.bucket)
    };
    // What the first rider and the late joiner have seen.
    let mut seen = [FastSet::default(), FastSet::default()];
    let mut take = |loc: &mut LocRib, discover: bool, riders: std::ops::Range<usize>| {
        let page = bucket_page(loc, 1, discover);
        for rider in riders {
            seen[rider].extend(page.keys.iter().copied());
        }
    };

    let first = ScanBoundary::FIRST_LAP;
    start_bucket_scan(&mut loc, 1);
    take(&mut loc, true, 0..1);
    // The late rider joins inside shard 0: its pass ends at shard 1.
    assert!(cursor(&loc).0 == 0 && cursor(&loc).1 != 0);
    let late = loc.cohort_replay_lap_end(1);
    assert_eq!(
        late,
        ScanBoundary {
            lap: 1,
            position: ScanPosition::Buckets(1),
        }
    );
    while cursor(&loc).0 < 2 || cursor(&loc).1 == 0 {
        take(&mut loc, true, 0..2);
    }
    assert_eq!(cursor(&loc).0, 2, "the scan is not inside shard 2");

    // Grow the table until shard 2 rehashes. Each new key is a repair.
    let buckets = loc.routes.shards()[2].num_buckets();
    let mut grown = count;
    while loc.routes.shards()[2].num_buckets() == buckets {
        let route = &routes[grown];
        assert!(loc.recompute(route.prefix, [route].into_iter()));
        grown += 1;
        while loc.cohort_replay_repairs(1) != 0 {
            take(&mut loc, false, 0..2);
        }
    }
    assert!(!loc.cohort_replay_overflowed(1));
    assert_eq!(cursor(&loc).0, 2);

    for (rider, end) in [first, late].into_iter().enumerate() {
        for _ in 0..10_000 {
            if loc.cohort_replay_lap_reached(1, end) && loc.cohort_replay_repairs(1) == 0 {
                break;
            }
            take(&mut loc, true, rider..2);
        }
        assert!(loc.cohort_replay_lap_reached(1, end));
    }
    let all: FastSet<_> = routes[..grown].iter().map(|route| route.prefix).collect();
    assert!(seen[0] == all, "the first rider missed keys");
    assert!(seen[1] == all, "the late joiner missed keys");
}

// The single table splits into shards while the cohort's scan is inside
// it, which moves every key. The scan rewinds to the first bucket of shard
// 0, so the rider that started the pass sees every key before its pass
// ends. Without the rewind it would miss the keys of shard 0 that sat past
// the cursor in the single table.
#[test]
fn a_split_under_the_scan_rewinds_it_for_the_rider_that_started_the_pass() {
    let split = crate::fast_hash::SHARD_SPLIT_AT;
    let count = split - 512;
    let mut loc = LocRib::new();
    let routes: Vec<_> = (0..u32::try_from(split + 512).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes[..count] {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    assert_eq!(loc.routes.shards().len(), 1);
    let end = ScanBoundary::FIRST_LAP;
    start_bucket_scan(&mut loc, 1);
    let mut seen = FastSet::default();
    for _ in 0..8 {
        seen.extend(bucket_page(&mut loc, 1, true).keys);
    }
    assert!(!seen.is_empty() && seen.len() < count);
    for route in &routes[count..] {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    assert!(loc.routes.shards().len() > 1, "the table never split");
    for _ in 0..10_000 {
        if loc.cohort_replay_lap_reached(1, end) && loc.cohort_replay_repairs(1) == 0 {
            break;
        }
        assert!(!loc.cohort_replay_overflowed(1));
        seen.extend(bucket_page(&mut loc, 1, true).keys);
    }
    assert!(loc.cohort_replay_lap_reached(1, end));
    let all: FastSet<_> = routes.iter().map(|route| route.prefix).collect();
    assert!(
        seen == all,
        "the rider missed {} keys",
        all.len() - seen.len()
    );
}

/// `count` Loc-RIB winners, and a group table with a row for each of them
/// but every fifth, which the export policy denies.
fn table_with_denials(count: u32) -> (LocRib, AdjRibOut, Vec<Route>) {
    let mut loc = LocRib::new();
    let mut table = AdjRibOut::new(PeerId::LOCAL);
    let routes: Vec<_> = (0..count).map(registration_route).collect();
    for (route, n) in routes.iter().zip(0_u32..) {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
        if n % 5 != 0 {
            table.insert(route.clone());
        }
    }
    (loc, table, routes)
}

#[test]
fn replay_repairs_follow_a_reinstalled_boundary_after_slot_reuse() {
    let count = 2 * u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut loc, mut table, _) = table_with_denials(count);
    let peer = PeerId::LOCAL;
    loc.start_cohort_replay_scan(1);
    loc.start_member_replay_scan(peer, Some((super::Afi::Ipv4, table.unicast_slot_count())));
    let first = loc.take_cohort_replay_page(1, true, &table, true);
    let boundary = *first.keys.last().unwrap();
    let member = loc.take_member_replay_page(peer, &table, false, Vec::new);
    assert!(member.keys.contains(&boundary));

    // Reuse both the group and winner slots before either reader resumes.
    let mut restored = loc.get(&boundary).unwrap().clone();
    let slot = loc.routes[&boundary];
    assert!(table.withdraw(&boundary, 0));
    assert!(loc.recompute(boundary, std::iter::empty()));
    let fresh = registration_route(count);
    assert!(loc.recompute(fresh.prefix, [&fresh].into_iter()));
    assert_eq!(loc.routes[&fresh.prefix], slot);
    table.insert(fresh.clone());
    restored.path_id = 42;
    assert!(loc.recompute(boundary, [&restored].into_iter()));
    table.insert(restored);

    for repair in [
        loc.take_cohort_replay_page(1, true, &table, true),
        loc.take_member_replay_page(peer, &table, false, Vec::new),
    ] {
        assert_eq!(repair.repairs, 2);
        let winners = repair.keys.iter().map(|key| {
            let route = loc.get(key).unwrap();
            (route.prefix, route.path_id)
        });
        assert!(winners.eq([(boundary, 42), (fresh.prefix, fresh.path_id)]));
    }
}

// A pass reads the group table in prefix order, then the keys that have no
// row there. One member joins in the table and one among the buckets, and the
// row at the first one's boundary leaves the table. Each sees every key.
#[test]
fn a_cohort_scan_reads_the_table_in_order_and_then_the_denied_keys() {
    let count = 4 * u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut loc, mut table, routes) = table_with_denials(count);
    let all: FastSet<_> = routes.iter().map(|route| route.prefix).collect();
    loc.start_cohort_replay_scan(1);
    // Each member's boundary and the keys of the pages after it joined.
    let mut members = vec![(ScanBoundary::FIRST_LAP, Vec::new())];
    for _ in 0..1_000 {
        let scan = loc.cohort_scan(1);
        let (cursor, bucket) = (scan.circle.unwrap(), scan.bucket);
        if members.iter().all(|(end, _)| cursor >= *end) {
            break;
        }
        match (cursor.position, members.len()) {
            (ScanPosition::Table(Some(at)), 1) => {
                members.push((loc.cohort_replay_lap_end(1), Vec::new()));
                assert!(table.withdraw(&at, 0));
            }
            (ScanPosition::Buckets(_), 2) if bucket != 0 => {
                members.push((loc.cohort_replay_lap_end(1), Vec::new()));
            }
            _ => {}
        }
        let page = loc.take_cohort_replay_page(1, true, &table, true);
        assert!(page.bucket_visits <= REGISTRATION_PAGE_SIZE);
        if matches!(cursor.position, ScanPosition::Table(_)) {
            assert!(page.keys.is_sorted(), "the table goes out in prefix order");
        }
        for (end, seen) in &mut members {
            if cursor < *end {
                seen.extend(page.keys.iter().copied());
            }
        }
    }
    assert_eq!(members.len(), 3);
    for (index, (_, seen)) in members.iter().enumerate() {
        let distinct: FastSet<_> = seen.iter().copied().collect();
        assert!(distinct == all, "member {index} missed keys");
        // A key that lost its row comes again among the buckets. The last
        // member reads the shard it joined in twice, here all the denied keys.
        let denied = all.len() - table.len();
        let again = if index == 2 { denied } else { 1 };
        assert!(
            seen.len() <= all.len() + again,
            "member {index} saw {} keys",
            seen.len()
        );
    }
}

// Without a member that needs them the buckets are left out, also halfway
// through, and the next pass starts at the head of the table.
#[test]
fn a_cohort_scan_leaves_out_the_buckets_no_member_needs() {
    let count = 2 * u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut loc, table, _) = table_with_denials(count);
    let buckets = || REGISTRATION_VISITS.with(|visits| visits.get().0);
    let before = buckets();
    loc.start_cohort_replay_scan(1);
    let mut rows = 0;
    while !loc.cohort_replay_lap_reached(1, ScanBoundary::FIRST_LAP) {
        rows += loc
            .take_cohort_replay_page(1, true, &table, false)
            .keys
            .len();
    }
    assert_eq!((rows, buckets() - before), (table.len(), 0));

    // A member needs them in the second pass and leaves among them.
    let position = |loc: &LocRib| loc.cohort_scan(1).circle.unwrap().position;
    while matches!(position(&loc), ScanPosition::Table(_)) {
        loc.take_cohort_replay_page(1, true, &table, true);
    }
    loc.take_cohort_replay_page(1, true, &table, true);
    assert_ne!(loc.cohort_scan(1).bucket, 0);
    let late = loc.cohort_replay_lap_end(1);
    let page = loc.take_cohort_replay_page(1, true, &table, false);
    assert_eq!(page.keys, []);
    assert_eq!(position(&loc), ScanPosition::Table(None));
    let scan = loc.cohort_scan(1);
    assert_eq!((scan.shard, scan.bucket), (0, 0));
    let mut rows = 0;
    while !loc.cohort_replay_lap_reached(1, late) {
        rows += loc
            .take_cohort_replay_page(1, true, &table, false)
            .keys
            .len();
    }
    assert_eq!(rows, table.len(), "the late member saw the whole table");
}

// Every row of the first page has a pending repair. The page is empty, the
// cursor moves on, and the pass has not ended.
#[test]
fn a_page_of_queued_rows_moves_the_cursor_without_ending_the_pass() {
    let count = 2 * u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut loc, table, _) = table_with_denials(count);
    let first: Vec<_> = table
        .unicast_prefixes_after(None)
        .take(REGISTRATION_PAGE_SIZE)
        .collect();
    loc.start_cohort_replay_scan(1);
    for prefix in &first {
        assert!(loc.record_cohort_replay_change(1, *prefix));
    }
    let page = loc.take_cohort_replay_page(1, true, &table, true);
    assert_eq!(
        (page.keys.len(), page.bucket_visits),
        (0, REGISTRATION_PAGE_SIZE)
    );
    assert_eq!(
        loc.cohort_scan(1).circle.unwrap().position,
        ScanPosition::Table(first.last().copied())
    );
    let repairs = loc.take_cohort_replay_page(1, true, &table, true);
    assert_eq!(repairs.keys, first);
    let next = loc.take_cohort_replay_page(1, true, &table, true);
    assert_eq!(
        next.keys.first().copied(),
        table.unicast_prefixes_after(first.last().copied()).next()
    );
}

// A page charges every row it reads, also where it resumes and where it
// stops. An exactly full last page is followed by an empty one.
#[test]
fn a_cohort_page_charges_each_row_it_reads() {
    use crate::prefix_map::WALKED;
    let count = 4 * u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut loc, table, _) = table_with_denials(count);
    loc.start_cohort_replay_scan(1);
    let mut total = 0;
    while !loc.cohort_replay_lap_reached(1, ScanBoundary::FIRST_LAP) {
        let before = WALKED.get();
        let page = loc.take_cohort_replay_page(1, true, &table, false);
        assert_eq!(WALKED.get() - before, page.bucket_visits);
        assert!(page.bucket_visits <= REGISTRATION_PAGE_SIZE);
        total += page.bucket_visits;
    }
    assert_eq!(total, table.len());
}

/// Two passes with a member joining before every page. On its second page
/// pass `n` finds `extra[n]` rows more than the table had, just ahead of the
/// cursor, and loses them when it ends. No other key changes, so the scan owes
/// each member all of them, by the end of the pass after the one it joined.
/// Returns whether each of the two was cut.
fn passes_with(extra: [usize; 2], denied: bool) -> [bool; 2] {
    let count = 3 * crate::fast_hash::SHARD_SPLIT_AT / 2;
    let mut loc = LocRib::new();
    let mut table = AdjRibOut::new(PeerId::LOCAL);
    for n in 0..u32::try_from(count).unwrap() {
        let route = registration_route(4 * n);
        assert!(loc.recompute(route.prefix, [&route].into_iter()));
        if !denied || n % 5 != 0 {
            table.insert(route);
        }
    }
    assert!(loc.routes.shards().len() > 1);
    let address = |prefix: &Prefix| {
        let Prefix::V4(prefix) = prefix else {
            unreachable!()
        };
        u32::from(prefix.addr)
    };
    loc.start_cohort_replay_scan(1);
    let mut cuts = [false; 2];
    let mut added: Vec<Prefix> = Vec::new();
    let mut lap = 0;
    let mut pages: Vec<Vec<Prefix>> = Vec::new();
    // Each member's boundary, first page and latest end.
    let mut members = Vec::new();
    loop {
        let cursor = loc.cohort_scan(1).circle.unwrap();
        members.retain(|&(boundary, joined, latest)| {
            if !loc.cohort_replay_lap_reached(1, boundary) {
                assert!(cursor < latest, "a member rides on at {cursor:?}");
                return true;
            }
            let mut seen = vec![false; count];
            for key in pages[joined..].iter().flatten().map(address) {
                if key % 4 == 0 {
                    seen[usize::try_from(key / 4).unwrap()] = true;
                }
            }
            let missed = seen.iter().filter(|seen| !**seen).count();
            assert_eq!(missed, 0, "{extra:?}: joined before page {joined}");
            false
        });
        if cursor.lap >= 2 && members.is_empty() {
            return cuts;
        }
        if cursor.lap < 2 {
            let boundary = if pages.is_empty() {
                ScanBoundary::FIRST_LAP
            } else {
                loc.cohort_replay_lap_end(1)
            };
            let latest = ScanBoundary {
                lap: cursor.lap + 2,
                position: ScanPosition::Table(None),
            };
            members.push((boundary, pages.len(), latest));
        }
        if cursor.lap != lap {
            for prefix in added.drain(..) {
                assert!(table.withdraw(&prefix, 0));
            }
            lap = cursor.lap;
        }
        let pass = usize::try_from(lap).unwrap();
        if let ScanPosition::Table(Some(at)) = cursor.position
            && pass < 2
            && added.is_empty()
        {
            let free = (address(&at) + 1..).filter(|address| address % 4 != 0);
            for address in free.take(extra[pass]) {
                let route = registration_route(address);
                added.push(route.prefix);
                table.insert(route);
            }
        }
        pages.push(loc.take_cohort_replay_page(1, true, &table, denied).keys);
        if pass < 2 {
            cuts[pass] |= loc.cohort_scan(1).cut.is_some();
        }
    }
}

// Rows added ahead of the cursor cut a pass once it has read a quarter more
// than the table had. A member that joined among the buckets of an uncut pass
// owes itself the keys behind the cut of the next, also in earlier shards.
#[test]
fn a_member_sees_every_unchanged_key_whichever_passes_are_cut() {
    for denied in [false, true] {
        assert_eq!(passes_with([0, 0], denied), [false; 2]);
        assert_eq!(passes_with([4_000, 0], denied), [false; 2]);
        assert_eq!(passes_with([0, 20_000], denied), [false, true]);
        assert_eq!(passes_with([20_000, 0], denied), [true, false]);
        // More rows cut the pass at a lower key.
        assert_eq!(passes_with([12_000, 24_000], denied), [true, true]);
        assert_eq!(passes_with([24_000, 12_000], denied), [true, true]);
    }
}

/// A Loc-RIB and its group table, with the version of each live row.
struct Churned {
    loc: LocRib,
    table: AdjRibOut,
    live: std::collections::BTreeMap<u32, u32>,
    version: u32,
    /// Denied keys, whether or not they are live.
    denied: std::collections::BTreeSet<u32>,
}

fn churned_key(n: u32) -> Prefix {
    if n.is_multiple_of(3) {
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            std::net::Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 64)),
            64,
        ))
    } else {
        registration_route(n).prefix
    }
}

impl Churned {
    /// Deny key `n`, or lift its denial. The Loc-RIB row stays.
    fn deny(&mut self, peer: PeerId, n: u32) {
        let lifted = self.denied.remove(&n);
        if !lifted {
            self.denied.insert(n);
        }
        let prefix = churned_key(n);
        if let Some(version) = self.live.get_mut(&n) {
            self.version += 1;
            *version = self.version;
            if lifted {
                let mut route = registration_route(n);
                route.prefix = prefix;
                self.table.insert(route);
            } else {
                self.table.withdraw(&prefix, 0);
            }
            assert!(self.loc.record_member_replay_change(peer, prefix));
        }
    }

    fn set(&mut self, n: u32, keep: bool) {
        let mut route = registration_route(n);
        route.prefix = churned_key(n);
        if keep {
            self.version += 1;
            route.attributes =
                crate::attr_set::AttrSet::new(vec![rustbgpd_wire::PathAttribute::LocalPref(
                    self.version,
                )]);
            assert!(self.loc.recompute(route.prefix, [&route].into_iter()));
            self.live.insert(n, self.version);
            if !self.denied.contains(&n) {
                self.table.insert(route);
            }
        } else if self.live.remove(&n).is_some() {
            assert!(self.loc.recompute(route.prefix, std::iter::empty()));
            self.table.withdraw(&route.prefix, 0);
        }
    }

    /// The next page of `peer`'s scan. A page may read `limit` keys. `ends`
    /// counts the pages behind the table: from the buckets, or as a list.
    fn page(&mut self, peer: PeerId, limit: usize, ends: &mut [usize; 2]) -> RegistrationPage {
        use crate::prefix_map::WALKED;

        let denied = &self.denied;
        let before = WALKED.get();
        let page = self
            .loc
            .take_member_replay_page(peer, &self.table, !denied.is_empty(), || {
                ends[usize::from(denied.len() <= limit)] += 1;
                denied.iter().map(|&n| churned_key(n)).collect()
            });
        assert!(WALKED.get() - before <= limit);
        page
    }
}

/// Random changes of the Loc-RIB and the group table between the pages of one
/// client's own scan, and of what is denied. At its end the client has read
/// every row and every denied key as it is now. No page reads more keys than
/// it may.
#[test]
#[expect(clippy::too_many_lines, reason = "one match arm per change")]
fn random_changes_between_private_pages_reach_the_client() {
    use crate::loc_rib::TEST_PAGE_ROWS;
    use std::collections::BTreeMap;

    let setting = |name: &str, default| {
        std::env::var(name).map_or(default, |value| value.parse::<u64>().unwrap())
    };
    let peer = PeerId::LOCAL;
    let page_rows = TEST_PAGE_ROWS.get();
    let first = setting("SCAN_FIRST", 0);
    let mut ends = [0; 2];
    for seed in first..first + setting("SCAN_SEEDS", 300) {
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5bd1_e995;
        let mut next = |bound: u32| {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u32::try_from((rng >> 33) % u64::from(bound)).unwrap()
        };
        let limit = 1 + next(8) as usize;
        TEST_PAGE_ROWS.set(limit);
        let space = [40, 400, 3_000][next(3) as usize];
        let names: BTreeMap<Prefix, u32> = (0..space).map(|n| (churned_key(n), n)).collect();
        let mut state = Churned {
            loc: LocRib::new(),
            table: AdjRibOut::new(peer),
            live: BTreeMap::new(),
            version: 0,
            denied: std::collections::BTreeSet::new(),
        };
        // None, a few, or more than a page of them.
        if let step @ 1.. = [0, space / 3, 5][next(3) as usize] {
            state.denied = (0..space).step_by(step as usize).collect();
        }
        let denials_change = next(2) == 0;
        // A small table that grows is cut before the scan has read it all.
        let grows = next(3) == 0;
        for _ in 0..next(if grows { 20 } else { space }) {
            state.set(next(space), true);
        }
        state.loc.start_member_replay_scan(peer, None);
        let mut read: BTreeMap<u32, u32> = BTreeMap::new();
        let (mut pages, mut cursor) = (0, None);
        let mut once_denied = std::collections::BTreeSet::<u32>::new();
        let busy = 1 + next(6);
        while state.loc.member_replay_scan_status(peer) != RegistrationScanStatus::Ready {
            pages += 1;
            assert!(pages < 60_000, "seed {seed}: the scan never ends");
            once_denied.extend(&state.denied);
            let page = state.page(peer, limit, &mut ends);
            assert!(page.bucket_visits + page.repairs <= limit, "seed {seed}");
            assert!(page.keys.len() <= limit, "seed {seed}");
            for prefix in page.keys {
                let n = names[&prefix];
                if page.repairs == 0 {
                    // The list also names keys that were denied when it was
                    // made. If the denial of a key without a route ended since,
                    // the key has no row, no mark and nothing left to send.
                    let expected = state.live.contains_key(&n) || once_denied.contains(&n);
                    assert!(expected, "seed {seed}: {n} is gone");
                    let queued = state.loc.member_replay_change_recorded(peer, prefix);
                    assert!(!queued, "seed {seed}: {n} waits for its repair");
                }
                let now = state.live.get(&n).copied().unwrap_or(0);
                read.insert(n, now);
                cursor = Some(prefix);
            }
            if pages > 400 {
                continue;
            }
            if grows {
                for _ in 0..next(20) {
                    state.set(next(space), true);
                }
            }
            for _ in 0..next(busy) {
                // At the cursor, just ahead of it, or anywhere.
                let at = match (next(3), cursor) {
                    (0, Some(prefix)) => names[&prefix],
                    (1, Some(prefix)) => {
                        let mut ahead = names.range(prefix..).skip(1);
                        ahead
                            .find(|(_, n)| state.live.contains_key(*n))
                            .map_or(0, |(_, n)| *n)
                    }
                    _ => next(space),
                };
                let keep = next(5) > 1;
                state.set(at, keep);
                if denials_change && next(4) == 0 {
                    let lifted = state.denied.iter().nth(next(4) as usize).copied();
                    let n = lifted.filter(|_| next(2) == 0);
                    state.deny(peer, n.unwrap_or(at));
                }
            }
        }
        for (n, version) in &state.live {
            assert_eq!(
                read.get(n),
                Some(version),
                "seed {seed}: {n} {:?} denied {}",
                churned_key(*n),
                state.denied.contains(n)
            );
        }
    }
    TEST_PAGE_ROWS.set(page_rows);
    eprintln!("[buckets, list] behind the table: {ends:?}");
    assert!(ends.iter().all(|&n| n > 20), "{ends:?}");
}

struct PageLimits(usize, usize);

impl PageLimits {
    fn set(rows: usize, candidates: usize) -> Self {
        Self(
            crate::loc_rib::TEST_PAGE_ROWS.replace(rows),
            crate::loc_rib::TEST_PAGE_CANDIDATES.replace(candidates),
        )
    }
}

impl Drop for PageLimits {
    fn drop(&mut self) {
        crate::loc_rib::TEST_PAGE_ROWS.set(self.0);
        crate::loc_rib::TEST_PAGE_CANDIDATES.set(self.1);
    }
}

/// A job gives up after so many rewound pages. The same discarded progress
/// counts the same, however many pages the candidate limit made of it.
#[test]
fn candidate_limit_does_not_change_the_rewound_page_count() {
    const ROWS: usize = 32;
    let rewound = |candidates| {
        let _limits = PageLimits::set(ROWS, candidates);
        // One shard: it splits at 2,048 rows.
        let mut loc = LocRib::with_capacity(300);
        let add = |loc: &mut LocRib, i| {
            let route = registration_route(i);
            assert!(loc.recompute(route.prefix, [&route].into_iter()));
        };
        (0..300).for_each(|i| add(&mut loc, i));
        loc.start_registration_scan();
        let (mut buckets, mut pages) = (0, 0);
        while buckets <= ROWS {
            buckets += loc.take_registration_page_bounded(|_| 16).bucket_visits;
            pages += 1;
        }
        assert!(buckets <= 2 * ROWS);
        let grown = (300..2_048).find(|&i| {
            add(&mut loc, i);
            loc.registration_scan_rewinds() == 1
        });
        assert!(grown.is_some());
        (pages, loc.registration_rewound_pages())
    };
    assert_eq!(rewound(usize::MAX), (2, 2));
    let (pages, counted) = rewound(64);
    assert!(pages > 4, "{pages}");
    assert_eq!(counted, 2);
}

/// Every served key takes the live row. When the scan is ready, what was
/// served equals the live table, wherever the pages ended.
#[test]
fn candidate_limited_scan_serves_every_live_row() {
    const KEEPS_CHANGING: u32 = 60;
    // Pages that the limit ended, and rewinds.
    let (mut limited, mut rewinds) = (0_usize, 0_usize);
    for seed in 1..=400_u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut random = |n: u32| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u32::try_from(state % u64::from(n)).unwrap()
        };
        let limit = [1, 7, 64, 300, 4_096][random(5) as usize];
        let _limits = PageLimits::set(REGISTRATION_PAGE_SIZE, limit);
        let mut next = [50, 400, 1_700, 5_000][random(4) as usize];
        let mut live = HashMap::<Prefix, u32>::new();
        let mut loc = LocRib::with_capacity(0);
        for i in 0..next {
            let route = registration_route(i);
            loc.recompute(route.prefix, [&route].into_iter());
            live.insert(route.prefix, 0);
        }
        loc.start_registration_scan();
        loc.track_registration_candidates();
        let paths = |prefix: &Prefix| match prefix {
            Prefix::V4(prefix) => usize::from(prefix.addr.octets()[3] % 40) + 1,
            Prefix::V6(_) => 1,
        };
        let mut served = HashMap::<Prefix, u32>::new();
        let mut turns = 0;
        while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
            turns += 1;
            assert!(turns < 40_000, "seed {seed} never ends");
            let scan = loc
                .registration_scans
                .as_ref()
                .and_then(|s| s.build.as_ref());
            let outstanding = scan.unwrap().repairs.len();
            let page = loc.take_registration_page_bounded(paths);
            assert!(page.bucket_visits + page.repairs > 0, "seed {seed}");
            if page.repairs == 0 {
                let candidates: usize = page.keys.iter().map(paths).sum();
                assert!(
                    page.keys.len() == 1 || candidates <= limit,
                    "seed {seed}: {candidates} > {limit}"
                );
                limited += usize::from(page.bucket_visits < REGISTRATION_PAGE_SIZE);
            } else {
                // One chunk of input adds no more than one page serves.
                assert_eq!(page.repairs, outstanding.min(REGISTRATION_PAGE_SIZE));
            }
            for key in page.keys {
                match live.get(&key) {
                    Some(&version) => served.insert(key, version),
                    None => served.remove(&key),
                };
            }
            for _ in 0..if turns < KEEPS_CHANGING {
                random(60)
            } else {
                0
            } {
                let i = if random(2) == 0 {
                    next += 1;
                    next
                } else {
                    random(next)
                };
                let route = registration_route(i);
                let known = live.contains_key(&route.prefix);
                if known && random(3) == 0 {
                    loc.recompute(route.prefix, std::iter::empty());
                    live.remove(&route.prefix);
                } else if known {
                    // A losing path changed.
                    loc.record_registration_candidate_changes(&HashSet::from([route.prefix]));
                    *live.get_mut(&route.prefix).unwrap() += 1;
                } else {
                    loc.recompute(route.prefix, [&route].into_iter());
                    live.insert(route.prefix, 0);
                }
            }
        }
        rewinds += usize::from(loc.registration_scan_rewinds());
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Ready
        );
        assert_eq!(served, live, "seed {seed}, limit {limit}");
    }
    assert!(limited > 100 && rewinds > 20, "{limited} {rewinds}");
}
