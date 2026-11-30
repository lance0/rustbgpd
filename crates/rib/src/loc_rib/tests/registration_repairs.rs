use super::{
    FastSet, Ipv4Addr, LocRib, Prefix, REGISTRATION_PAGE_SIZE, REGISTRATION_VISITS,
    RegistrationScanStatus, Route, ScanBoundary, registration_route,
};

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
    loc.start_member_replay_scan(route.peer);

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
    loc.start_member_replay_scan(a);
    let first = loc.take_member_replay_page(a);
    assert_eq!(first.bucket_visits, REGISTRATION_PAGE_SIZE);
    let prefix = first.keys[0];
    let route = routes.iter_mut().find(|r| r.prefix == prefix).unwrap();
    route.next_hop = Ipv4Addr::new(198, 51, 100, 1).into();
    assert!(loc.recompute(prefix, [&*route].into_iter()));

    loc.start_member_replay_scan(b);
    assert!(loc.recompute(prefix, std::iter::empty()));
    let a_page = loc.take_member_replay_page(a);
    assert_eq!(a_page.keys, [prefix]);
    assert!(a_page.displaced.is_empty());
    loc.stop_member_replay_scan(a);
    // Finishing a different member does not consume this member's repair.
    let discovery = loc.take_member_replay_page(b);
    assert_eq!(discovery.bucket_visits, REGISTRATION_PAGE_SIZE);
    assert!(!discovery.keys.contains(&prefix));
    let repair = loc.take_member_replay_page(b);
    assert_eq!(repair.keys, [prefix]);
    assert!(repair.displaced.is_empty());
    loc.stop_member_replay_scan(b);
    // Both members coexisted with the private group scan.
    assert_eq!(loc.take_registration_page().keys, [prefix]);
    loc.stop_registration_scan();
    assert!(loc.registration_scans.is_none());

    // Replacing the session under the same peer begins a fresh discovery.
    loc.start_member_replay_scan(a);
    assert_eq!(
        loc.member_replay_scan_status(a),
        RegistrationScanStatus::Scanning
    );
    let page = loc.take_member_replay_page(a);
    assert_eq!(page.bucket_visits, REGISTRATION_PAGE_SIZE);
    assert_eq!(page.repairs, 0);
    assert!(!page.keys.contains(&prefix));
    let surviving = page.keys[0];
    loc.record_targeted_replay_changes(&[a].into(), &[], &[surviving].into());
    let repair = loc.take_member_replay_page(a);
    assert_eq!(repair.keys, [surviving]);
    assert_eq!(repair.repairs, 1);
}

/// Take discovery pages of cohort scan `id` until it reaches `end`,
/// returning every key they carried.
fn ride_until(loc: &mut LocRib, id: u32, end: ScanBoundary) -> FastSet<Prefix> {
    let mut seen = FastSet::default();
    for _ in 0..10_000 {
        if loc.cohort_replay_lap_reached(id, end) {
            return seen;
        }
        let page = loc.take_cohort_replay_page(id, true);
        assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
        seen.extend(page.keys);
    }
    panic!("the scan never came back around");
}

// A cohort's scan wraps. A rider that joins at its first bucket completes
// after one pass. A late joiner completes one pass after the next shard
// boundary, having seen every key, including those the scan had passed
// before it joined.
#[test]
fn a_cohort_scan_wraps_and_serves_a_late_joiner_one_whole_pass() {
    // Enough inventory for several discovery turns.
    let count = 3 * crate::fast_hash::SHARD_SPLIT_AT / 2;
    let mut loc = LocRib::new();
    let routes: Vec<_> = (0..u32::try_from(count).unwrap())
        .map(registration_route)
        .collect();
    for route in &routes {
        assert!(loc.recompute(route.prefix, [route].into_iter()));
    }
    assert!(loc.routes.buckets() > REGISTRATION_PAGE_SIZE);
    let all: FastSet<_> = routes.iter().map(|route| route.prefix).collect();
    let buckets = || REGISTRATION_VISITS.with(|visits| visits.get().0);
    let total = loc.routes.buckets();

    loc.start_cohort_replay_scan(7);
    let first = loc.cohort_replay_lap_end(7);
    let before = buckets();
    // The first rider is part of the way round when the late one joins,
    // with more pages ahead of it.
    let mut early = FastSet::default();
    for _ in 0..3 {
        early.extend(loc.take_cohort_replay_page(7, true).keys);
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
        "a late joiner rides one pass plus at most a partial page: {ridden} of {total}"
    );
    loc.stop_cohort_replay_scan(7);
    assert!(loc.registration_scans.is_none());
}

// A late rider needs all pre-existing pages, including pages appended after
// the current lap opened. Mutations after enrollment belong to its repair log.
#[test]
fn a_late_rider_covers_new_pages_beyond_the_original_lap() {
    const COUNT: u32 = 32_768;
    let mut loc = LocRib::new();
    for i in 0..COUNT {
        let row = registration_route(i);
        assert!(loc.recompute(row.prefix, [&row].into_iter()));
    }
    loc.start_cohort_replay_scan(1);
    let first = loc.cohort_replay_lap_end(1);
    let mut early: FastSet<_> = loc
        .take_cohort_replay_page(1, true)
        .keys
        .into_iter()
        .collect();
    let joined_shard = loc.cohort_scan(1).shard;
    let added = (COUNT..COUNT + 64 * 1024)
        .map(registration_route)
        .find(|r| {
            crate::fast_hash::shard_index(&crate::prefix_pages::page_key(r.prefix)) == joined_shard
        })
        .unwrap();
    assert!(loc.recompute(added.prefix, [&added].into_iter()));
    while loc.cohort_replay_repairs_pending(1) {
        early.extend(loc.take_cohort_replay_page(1, false).keys);
    }
    let joined = REGISTRATION_VISITS.get().0;
    let shard_rows = loc
        .prefixes()
        .filter(|p| {
            crate::fast_hash::shard_index(&crate::prefix_pages::page_key(*p)) == joined_shard
        })
        .count();
    let late = loc.cohort_replay_lap_end(1);
    let between = ride_until(&mut loc, 1, first);
    early.extend(between.iter().copied());
    let mut seen = between;
    seen.extend(ride_until(&mut loc, 1, late));
    let all: FastSet<_> = loc.prefixes().collect();
    assert_eq!(early, all);
    assert_eq!(seen, all);
    let taken = REGISTRATION_VISITS.get().0 - joined;
    assert!(
        (all.len()..=all.len() + shard_rows + REGISTRATION_PAGE_SIZE).contains(&taken),
        "rider revisited distant shards: {taken} visits, resident {}, current shard {shard_rows}",
        all.len()
    );
}

#[test]
fn removal_behind_cursor_keeps_the_swapped_row_discoverable() {
    let (mut loc, target) = super::partial_registration_leaf();
    loc.start_registration_scan();
    let first = loc.take_registration_page();
    assert_eq!(first.bucket_visits, REGISTRATION_PAGE_SIZE);
    let mut seen: FastSet<_> = first.keys.into_iter().collect();
    let removed = registration_route(target).prefix;
    let last = registration_route(target + 6).prefix;
    assert!(
        seen.contains(&removed),
        "the cursor reached the packed page"
    );
    assert!(!seen.contains(&last), "the cursor stopped inside the page");

    // Removing a delivered row moves the last row into its packed Vec index.
    assert!(loc.recompute(removed, std::iter::empty::<&Route>()));
    while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
        seen.extend(loc.take_registration_page().keys);
    }
    assert!(
        seen.contains(&last),
        "swapped survivor skipped by discovery"
    );
    for prefix in loc.prefixes() {
        assert!(seen.contains(&prefix), "{prefix:?} skipped by discovery");
    }
}

#[test]
fn packed_leaf_growth_preserves_both_riders_and_queues_the_new_key() {
    let (mut loc, target) = super::partial_registration_leaf();
    loc.start_cohort_replay_scan(1);
    let first = loc.cohort_replay_lap_end(1);
    let mut early: FastSet<_> = loc
        .take_cohort_replay_page(1, true)
        .keys
        .into_iter()
        .collect();
    let late = loc.cohort_replay_lap_end(1);
    let row = registration_route(target + 7);
    assert_eq!(loc.cohort_scan(1).bucket, 2);
    assert!(loc.recompute(row.prefix, [&row].into_iter()));
    assert_eq!(
        loc.cohort_scan(1).bucket,
        2,
        "packed growth preserves the logical slot"
    );
    let between = ride_until(&mut loc, 1, first);
    early.extend(between.iter().copied());
    let mut seen = between;
    seen.extend(ride_until(&mut loc, 1, late));
    let all: FastSet<_> = loc.prefixes().collect();
    assert_eq!(early, all);
    assert_eq!(seen, all);
}

#[test]
fn late_enrollment_before_a_shards_first_visit_includes_a_previously_repaired_tail() {
    let mut loc = LocRib::new();
    for shard in 0..3 {
        let ids = (0..)
            .map(|i| registration_route(i * 64))
            .filter(|r| crate::fast_hash::shard_index(&r.prefix) == shard);
        for row in ids.take(REGISTRATION_PAGE_SIZE) {
            assert!(loc.recompute(row.prefix, [&row].into_iter()));
        }
    }
    loc.start_cohort_replay_scan(3);
    let p = loc.take_cohort_replay_page(3, true);
    assert_eq!(p.bucket_visits, REGISTRATION_PAGE_SIZE);
    assert_eq!(loc.cohort_scan(3).shard, 1);
    assert_eq!(loc.cohort_scan(3).page, None);
    let tail = (100_000..200_000)
        .map(|i| registration_route(i * 64))
        .find(|r| crate::fast_hash::shard_index(&r.prefix) == 1)
        .unwrap();
    assert!(loc.recompute(tail.prefix, [&tail].into_iter()));
    assert_eq!(loc.take_cohort_replay_page(3, false).keys, [tail.prefix]);
    let end = loc.cohort_replay_lap_end(3);
    let seen = ride_until(&mut loc, 3, end);
    assert_eq!(seen, loc.prefixes().collect());
}

#[test]
fn recreated_partial_page_repairs_both_scans_and_preserves_sparse_ipv6() {
    let (mut loc, target) = super::partial_registration_leaf();
    let mut ipv6 = registration_route(0);
    ipv6.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:aaaa:bbbb::1".parse().unwrap(),
        128,
    ));
    assert!(loc.recompute(ipv6.prefix, [&ipv6].into_iter()));
    let member = crate::test_support::peer_v4(Ipv4Addr::LOCALHOST);
    loc.start_registration_scan();
    loc.start_member_replay_scan(member);
    let mut founder: FastSet<_> = loc.take_registration_page().keys.into_iter().collect();
    let mut rider: FastSet<_> = loc
        .take_member_replay_page(member)
        .keys
        .into_iter()
        .collect();
    assert_eq!(founder, rider);
    let partial = registration_route(target).prefix;
    assert!(founder.contains(&partial));
    for row in target..target + 7 {
        assert!(loc.recompute(registration_route(row).prefix, std::iter::empty()));
    }
    for n in [target, target + 63] {
        let row = registration_route(n);
        assert!(loc.recompute(row.prefix, [&row].into_iter()));
    }
    for _ in 0..16 {
        for (keys, page) in [
            (&mut founder, loc.take_registration_page()),
            (&mut rider, loc.take_member_replay_page(member)),
        ] {
            assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
            for key in page.keys {
                if loc.get(&key).is_some() {
                    keys.insert(key);
                } else {
                    keys.remove(&key);
                }
            }
        }
        if loc.registration_scan_status() == RegistrationScanStatus::Ready
            && loc.member_replay_scan_status(member) == RegistrationScanStatus::Ready
        {
            let expected: FastSet<_> = loc.prefixes().collect();
            assert!(expected.contains(&ipv6.prefix));
            assert_eq!(founder, expected);
            assert_eq!(rider, expected);
            return;
        }
    }
    panic!("scan failed to finish after recreating its partial page");
}
