use super::*;

const IPV6_ROWS: u16 = 10_240;
const IPV4_BACKGROUND: u16 = 16_384;

/// A settled IPv6-only group above the pacing threshold, with an optional
/// IPv4 table the group can never send.
fn ipv6_group(
    ipv6_rows: u16,
    ipv4_background: u16,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Inventory,
) {
    let (mut manager, tx, _) = fixture(0);
    manager.first_group_build_min_routes = usize::MAX;
    let routes = |family: usize, rows: u16| {
        (0..rows)
            .map(|i| route(prefixes(i)[family], SOURCE, 100))
            .collect::<Vec<_>>()
    };
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes(1, ipv6_rows)));
    drain_route_chunks(&mut manager);
    if ipv4_background != 0 {
        manager.handle_update(test_routes_received(
            peer_v4(SOURCE),
            routes(0, ipv4_background),
        ));
        drain_route_chunks(&mut manager);
    }
    let expected: Inventory = (0..ipv6_rows)
        .map(|i| (prefixes(i)[1], (peer_v4(SOURCE), 100)))
        .collect();
    let peer = receiver(1);
    let mut rx = join(&mut manager, peer, 1, &DUAL[1..]);
    let mut announced = 0;
    while let Ok(page) = rx.try_recv() {
        for row in page.announce.iter() {
            assert!(
                matches!(row.prefix, Prefix::V6(_)),
                "initial table leaked {} to an IPv6-only member",
                row.prefix
            );
            announced += 1;
        }
    }
    assert_eq!(announced, expected.len());
    assert!(manager.grouped_member_of(peer).is_some());
    manager.initial_member_replays.min_routes = None;
    (manager, tx, rx, expected)
}

fn drain_pages(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, seen: &mut Inventory) -> usize {
    let mut rows = 0;
    while let Ok(page) = rx.try_recv() {
        assert!(
            page.end_of_rib.is_empty(),
            "a forced resend emitted End-of-RIB"
        );
        assert!(
            page.unicast_withdrawals().next().is_none(),
            "a forced resend withdrew an unchanged IPv6 route"
        );
        for row in page.announce.iter() {
            assert!(
                matches!(row.prefix, Prefix::V6(_)),
                "an IPv6-only resync sent {}",
                row.prefix
            );
            seen.insert(row.prefix, (row.peer, row.local_pref()));
            rows += 1;
        }
    }
    rows
}

fn finish_force(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    peer: PeerId,
    done: &mut oneshot::Receiver<()>,
    seen: &mut Inventory,
) -> usize {
    let mut rows = 0;
    for _ in 0..128 {
        rows += drain_pages(rx, seen);
        if !manager.is_initial_member_replay(peer) {
            break;
        }
        manager.wake_initial_member_replay();
        let before = work("initial_member_replay_visits");
        manager.advance_pending_initial_registration();
        assert!(work("initial_member_replay_visits") - before <= REGISTRATION_PAGE_SIZE);
    }
    assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
    assert!(
        !manager.is_initial_member_replay(peer),
        "a completed resend kept its replay"
    );
    rows
}

#[test]
fn above_threshold_ipv6_force_ignores_ipv4_background_discovery_work() {
    let run = |ipv4_background: u16| -> (usize, usize) {
        let (mut manager, _tx, mut rx, expected) = ipv6_group(IPV6_ROWS, ipv4_background);
        let peer = receiver(1);
        let visits = work("initial_member_replay_visits");
        let buckets = crate::loc_rib::REGISTRATION_VISITS.with(|seen| seen.get().0);
        let mut done = request(&mut manager, peer);
        assert!(
            manager.is_initial_member_replay(peer),
            "above the threshold the refresh must page"
        );
        assert!(matches!(done.try_recv(), Err(TryRecvError::Empty)));
        let mut seen = BTreeMap::new();
        let rows = finish_force(&mut manager, &mut rx, peer, &mut done, &mut seen);
        assert_eq!(rows, expected.len(), "each IPv6 row is sent exactly once");
        assert_eq!(seen, expected);
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
        let work = work("initial_member_replay_visits") - visits;
        let buckets = crate::loc_rib::REGISTRATION_VISITS.with(|seen| seen.get().0) - buckets;
        assert!(work > 0, "the IPv6 resend did no discovery work");
        (work, buckets)
    };
    let without_background = run(0);
    let with_background = run(IPV4_BACKGROUND);
    eprintln!(
        "IPv6 replay (visits, Loc-RIB buckets): {without_background:?} -> {with_background:?}"
    );
    assert_eq!(with_background, without_background);
    // One group slot in discovery and one admitted key in the final sweep.
    assert_eq!(with_background, (2 * usize::from(IPV6_ROWS), 0));
}

#[test]
fn force_resends_every_key_after_reusing_group_slots() {
    let (mut manager, _tx, mut rx, mut expected) = ipv6_group(IPV6_ROWS, 0);
    let peer = receiver(1);
    // Leave 160 holes after refill, still above the 10,000-route threshold.
    let gone: Vec<_> = (0..IPV6_ROWS).step_by(32).map(|i| prefixes(i)[1]).collect();
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.extend(gone.iter().map(|&key| (key, 0)));
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let mut removed = 0;
    while let Ok(page) = rx.try_recv() {
        for &(key, id) in page.unicast_withdrawals() {
            assert_eq!(id, 0);
            assert!(expected.remove(&key).is_some());
            removed += 1;
        }
    }
    assert_eq!(removed, gone.len());
    // Fill holes across the scan, leaving some vacant. The new source
    // and preference distinguish the new occupants from the old ones.
    let refill = gone
        .iter()
        .step_by(2)
        .map(|&p| route(p, OTHER, 200))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(OTHER), refill));
    drain_route_chunks(&mut manager);
    assert_eq!(drain_pages(&mut rx, &mut expected), gone.len().div_ceil(2));
    let mut done = request(&mut manager, peer);
    assert!(manager.is_initial_member_replay(peer));
    let mut seen = Inventory::new();
    assert_eq!(
        finish_force(&mut manager, &mut rx, peer, &mut done, &mut seen),
        expected.len()
    );
    assert_eq!(seen, expected);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

#[test]
fn change_before_the_first_page_is_recorded_only_for_the_members_family() {
    let (mut manager, _tx, mut rx, mut expected) = ipv6_group(IPV6_ROWS, IPV4_BACKGROUND);
    let peer = receiver(1);
    let mut done = request(&mut manager, peer);
    let early_v6 = prefixes(1)[1];
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![
            route(early_v6, OTHER, 200),
            route(prefixes(5)[0], OTHER, 200),
        ],
    ));
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.loc_rib.member_replay_repairs(peer),
        Some(1),
        "the first IPv6 change before page one must be registered, and IPv4 ignored"
    );
    expected.insert(early_v6, (peer_v4(OTHER), 200));
    let mut seen = BTreeMap::new();
    finish_force(&mut manager, &mut rx, peer, &mut done, &mut seen);
    assert_eq!(seen, expected);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

#[test]
fn ipv4_changes_do_not_enter_an_ipv6_replay_log() {
    const REPAIR_LIMIT: usize = crate::loc_rib::REGISTRATION_REPAIR_LIMIT;
    let (mut manager, _tx, mut rx, mut expected) = ipv6_group(IPV6_ROWS, IPV4_BACKGROUND);
    let peer = receiver(1);
    let mut done = request(&mut manager, peer);
    assert!(manager.is_initial_member_replay(peer));
    let mut seen = BTreeMap::new();
    let first = first_page(&mut manager, &mut rx);
    for row in first.announce.iter() {
        assert!(matches!(row.prefix, Prefix::V6(_)));
        seen.insert(row.prefix, (row.peer, row.local_pref()));
    }
    drop(first);

    // A few IPv4 changes must not be queued as IPv6 replay repairs.
    let changed = (0..4).map(|i| route(prefixes(i)[0], OTHER, 200)).collect();
    manager.handle_update(test_routes_received(peer_v4(OTHER), changed));
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.loc_rib.member_replay_repairs(peer).unwrap_or(0),
        0,
        "an IPv4 change entered the IPv6 replay's repair log"
    );

    // Past the repair limit, unrelated IPv4 churn must not overflow the
    // replay scan or force a rewind/whole-table fallback.
    let changed: Vec<_> = (4..=u16::try_from(REPAIR_LIMIT + 4).unwrap())
        .map(|i| route(prefixes(i)[0], OTHER, 200))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(OTHER), changed));
    drain_route_chunks(&mut manager);
    let reconciles = work("initial_replay_reconciles");
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    manager.wake_initial_member_replay();
    manager.advance_pending_initial_registration();
    assert_eq!(
        manager.loc_rib.member_replay_repairs(peer).unwrap_or(0),
        0,
        "IPv4 churn accumulated in the IPv6 replay's repair log"
    );
    assert_eq!(
        work("initial_replay_reconciles"),
        reconciles,
        "IPv4 churn rewound the IPv6 replay"
    );
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds, builds,
        "IPv4 churn built a whole-table resync"
    );

    // An IPv6 change the member can receive still reaches it.
    let changed_v6 = prefixes(0)[1];
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(changed_v6, OTHER, 200)],
    ));
    drain_route_chunks(&mut manager);
    expected.insert(changed_v6, (peer_v4(OTHER), 200));

    finish_force(&mut manager, &mut rx, peer, &mut done, &mut seen);
    assert_eq!(seen, expected);
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}
