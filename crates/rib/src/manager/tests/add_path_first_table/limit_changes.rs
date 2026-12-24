//! Capacity changes during and just after the private Add-Path scan.

use super::super::local_route_export::install_prefix_limits;
use super::super::outbound_prefix_limits::{apply, limit_config, prepare, stage};
use super::*;

#[derive(Clone, Copy, Debug)]
enum Point {
    BetweenPages,
    LastPage,
    MarkerOwed,
    MarkerSent,
}

fn blocked_at(point: Point) -> Rig {
    let mut rig = Rig::paged();
    let used = rig.rows.len() / LIMIT as usize;
    install_prefix_limits(
        &mut rig.manager,
        1,
        rig.peer,
        u32::try_from(used + 1).unwrap(),
    );
    rig.tick();
    assert!(rig.manager.outbound_blocking(rig.peer, V4.0));
    advance_to(&mut rig, point);
    rig
}

/// Go on from a page of a blocked table to `point`.
fn advance_to(rig: &mut Rig, point: Point) {
    if !matches!(point, Point::BetweenPages) {
        while rig.manager.loc_rib.first_table_pages_left(rig.peer) {
            rig.tick();
        }
    }
    assert!(rig.open());
    match point {
        Point::BetweenPages | Point::LastPage => {}
        Point::MarkerOwed => {
            // The scan closes, but changes behind it still precede the marker.
            rig.change(2, 0..TABLE, 5);
            while rig.open() {
                rig.tick();
            }
            assert!(rig.manager.eor.owes(rig.peer, V4));
        }
        Point::MarkerSent => {
            rig.finish();
            rig.manager.flush_poll_budget = Duration::ZERO;
        }
    }
    assert_eq!(rig.markers, usize::from(matches!(point, Point::MarkerSent)));
}

fn check_edit(point: Point, next: usize) {
    let mut rig = blocked_at(point);
    let paged = rig.open();
    let spent = matches!(point, Point::MarkerOwed).then(|| {
        crate::OutboundCharge::new(
            &rig.manager.outbound_credit_handle(rig.peer),
            rig.manager.outbound_row_credit(),
        )
    });
    install_prefix_limits(&mut rig.manager, 2, rig.peer, u32::try_from(next).unwrap());
    if paged && next != 0 {
        assert!(rig.manager.outbound_prefix_limit_rows(rig.peer)[0].blocking);
    }
    for step in 0..100 {
        let before = candidate_paths_read();
        rig.tick();
        if paged {
            let work = candidate_paths_read() - before;
            assert!(
                work <= REGISTRATION_PAGE_SIZE * usize::from(SOURCES),
                "{point:?} step {step}: {work}"
            );
        }
        if !rig.open() {
            break;
        }
    }
    assert!(!rig.open());
    drop(spent);
    rig.finish();
    let expected = if next == 0 { TABLE } else { TABLE.min(next) };
    assert_eq!(
        (rig.rows.len(), rig.markers, rig.repeated),
        (expected * LIMIT as usize, 1, 0),
        "{point:?}, limit {next}"
    );
    assert!(!rig.manager.outbound_limit_recovery_pending());
    assert_eq!(
        rig.manager.outbound_blocking(rig.peer, V4.0),
        expected < TABLE
    );
    if expected == TABLE {
        rig.assert_as_one_turn(LIMIT);
    }
}

#[test]
fn removal_between_pages_or_after_the_last_page() {
    for point in [Point::BetweenPages, Point::LastPage] {
        check_edit(point, 0);
    }
}

#[test]
fn raise_above_the_table_between_pages() {
    check_edit(Point::BetweenPages, TABLE + 10);
}

#[test]
fn raise_above_the_table_after_the_last_page() {
    check_edit(Point::LastPage, TABLE + 10);
}

#[test]
fn raise_below_the_table_between_pages() {
    check_edit(Point::BetweenPages, TABLE - 700);
}

#[test]
fn capacity_opens_with_end_of_rib_owed() {
    for next in [0, TABLE + 10] {
        check_edit(Point::MarkerOwed, next);
    }
}

#[test]
fn capacity_opens_after_end_of_rib() {
    for next in [0, TABLE + 10] {
        check_edit(Point::MarkerSent, next);
    }
}

const V6_ROWS: usize = REGISTRATION_PAGE_SIZE + 500;

/// Both families, with Add-Path for those of `add_path`. IPv6 joins only when
/// it is released if it is `withheld`.
fn two_families(add_path: &[(Afi, Safi)], withheld: bool) -> Rig {
    let mut rig = Rig::join(usize::MAX, LIMIT);
    rig.manager.handle_update(RibUpdate::PeerDown {
        peer: rig.peer,
        session_id: 1,
    });
    for source in 1..=SOURCES {
        let from = peer_v4(Ipv4Addr::new(10, 0, 0, source));
        let announced = (0..V6_ROWS)
            .map(|index| {
                let mut route = ipv6_route(index);
                set_peer(&mut route, from);
                route
            })
            .collect();
        rig.manager
            .handle_update(test_routes_received(from, announced));
        drain_route_chunks(&mut rig.manager);
    }
    rig.manager.initial_member_replays.min_routes = Some(1);
    rig.families = vec![V4, V6];
    rig.add_path = add_path.to_vec();
    if withheld {
        withhold_ipv6(&mut rig, 1);
    }
    rig.connect(1, LIMIT);
    assert!(rig.open());
    rig
}

/// The next session has no IPv6 next hop.
fn withhold_ipv6(rig: &mut Rig, session_id: u64) {
    rig.families = vec![V4];
    rig.add_path = vec![V4];
    rig.manager
        .handle_update(RibUpdate::SetPeerWithheldFamilies {
            peer: rig.peer,
            session_id,
            families: vec![(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)],
        });
}

/// A reload gives the session an IPv6 next hop.
fn release_ipv6(rig: &mut Rig, session_id: u64) {
    rig.families = vec![V4, V6];
    rig.add_path = vec![V4, V6];
    rig.manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: rig.peer,
        session_id,
        family: V6,
        add_path_send_limit: Some(LIMIT),
    });
    rig.read();
}

/// `Rig::change` for IPv6, or a withdrawal without `med`.
fn change_ipv6(rig: &mut Rig, source: u8, indices: impl Iterator<Item = usize>, med: Option<u32>) {
    let from = peer_v4(Ipv4Addr::new(10, 0, 0, source));
    let mut update = test_routes_received(from, Vec::new());
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    for index in indices {
        let mut route = ipv6_route(index);
        set_peer(&mut route, from);
        if let Some(med) = med {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Med(med));
            });
            announced.push(route);
        } else {
            withdrawn.push((route.prefix, 0));
        }
    }
    rig.manager.handle_update(update);
    drain_route_chunks(&mut rig.manager);
}

/// Install a limit for each family; zero is none.
fn install_both(rig: &mut Rig, txn: u64, limits: [usize; 2]) {
    let [v4, v6] = limits.map(|cap| (cap != 0).then(|| u32::try_from(cap).unwrap()));
    let config = limit_config(&[(rig.peer, v4, v6)], &[]);
    prepare(&mut rig.manager, txn, config).unwrap();
    apply(&mut rig.manager, txn, true).unwrap();
}

/// Tick until the client owes nothing. No step reads more than one page.
fn finish_in_pages(rig: &mut Rig, case: &str) {
    for step in 0..2_000 {
        if rig.manager.owing(rig.peer).is_none() && !rig.manager.resync_tick_pending() {
            return;
        }
        let before = candidate_paths_read();
        rig.tick();
        let work = candidate_paths_read() - before;
        assert!(
            work <= REGISTRATION_PAGE_SIZE * usize::from(SOURCES),
            "{case}, step {step}: {work}"
        );
    }
    panic!("{case}: the table does not finish");
}

/// With Add-Path for both families, both limits block. `opened` get the limit
/// `next`, zero for none, at `point`. The other family stays at its limit until
/// its turn, and both end with every path.
fn check_two_families(point: Point, opened: &[usize], next: usize) {
    let case = format!("{point:?}, open {opened:?} to {next}");
    let mut rig = two_families(&[V4, V6], false);
    rig.tick();
    let mut limits = counts(&rig).map(|used| used + 1);
    install_both(&mut rig, 1, limits);
    // A step sends rows of one family.
    while [V4, V6].map(|f| rig.manager.outbound_blocking(rig.peer, f.0)) != [true; 2] {
        assert!(rig.open(), "{case}");
        rig.tick();
    }
    advance_to(&mut rig, point);
    let paged = rig.open();
    for &family in opened {
        limits[family] = next;
    }
    install_both(&mut rig, 2, limits);
    if opened.len() == 1 {
        // One page more, or the rest of the table, then the other family.
        rig.tick();
        if next != 0 {
            rig.finish();
            let full = [TABLE, V6_ROWS];
            let expected: [_; 2] = std::array::from_fn(|i| full[i].min(limits[i]));
            assert_eq!(counts(&rig), expected, "{case}");
            let paths = expected.iter().sum::<usize>() * LIMIT as usize;
            assert_eq!(rig.rows.len(), paths, "{case}");
        }
        install_both(&mut rig, 3, [next; 2]);
    }
    if paged && rig.open() {
        finish_in_pages(&mut rig, &case);
    }
    rig.finish();
    assert_eq!((rig.ipv6_markers, rig.repeated), (1, 0), "{case}");
    assert!(!rig.manager.outbound_limit_recovery_pending(), "{case}");
    rig.assert_as_one_turn(LIMIT);
}

#[test]
fn two_add_path_families_open_apart_or_together() {
    check_two_families(Point::BetweenPages, &[1], TABLE + 10);
    check_two_families(Point::LastPage, &[0, 1], TABLE + 10);
    check_two_families(Point::MarkerOwed, &[0], 0);
}

fn counts(rig: &Rig) -> [usize; 2] {
    let mut counts = [0, 0];
    let mut previous = None;
    for &(prefix, _) in rig.rows.keys() {
        if previous != Some(prefix) {
            counts[usize::from(matches!(prefix, Prefix::V6(_)))] += 1;
            previous = Some(prefix);
        }
    }
    counts
}

fn edit(
    rig: &mut Rig,
    txn: u64,
    limits: &mut [usize; 2],
    alive: [usize; 2],
    together: bool,
    roll: &mut impl FnMut(usize) -> usize,
) {
    let family = roll(2);
    let used = counts(rig)[family];
    let mut next = *limits;
    next[family] = match roll(5) {
        0 | 1 => 0,
        2 => used + 1,
        3 => used + 1 + roll(700),
        _ => alive[family] + 10,
    };
    if roll(5) == 0 {
        next[1 - family] = 0;
    }
    if together && roll(3) == 0 {
        // Tighten or open both in one transaction.
        next = match roll(3) {
            0 => counts(rig).map(|used| used + 1),
            1 => alive.map(|rows| rows + 10),
            _ => [0, 0],
        };
    }
    let [v4, v6] = next.map(|cap| (cap != 0).then(|| u32::try_from(cap).unwrap()));
    let config = limit_config(&[(rig.peer, v4, v6)], &[]);
    if prepare(&mut rig.manager, txn, config).is_err() {
        // Withdrawals that wait for credit still count.
        let held = counts(rig);
        assert!((0..2).any(|i| next[i] != 0 && held[i] > next[i]));
        return;
    }
    let commit = match roll(6) {
        0 => false,
        1 | 2 => {
            stage(&mut rig.manager, txn).unwrap();
            if roll(2) == 0 {
                rig.tick();
            }
            roll(3) == 0
        }
        _ => true,
    };
    apply(&mut rig.manager, txn, commit).unwrap();
    if commit {
        *limits = next;
        if roll(4) == 0 {
            install_prefix_limits(&mut rig.manager, txn + 1, rig.peer, 0);
            *limits = [0, 0];
        }
    }
}

/// Check both capped prefix counts and, once unlimited, every path against
/// a fresh one-turn session.
fn assert_history(
    rig: &mut Rig,
    limits: [usize; 2],
    alive: [usize; 2],
    ipv6_markers: usize,
    seed: u64,
) {
    let expected = std::array::from_fn(|i| {
        if limits[i] == 0 {
            alive[i]
        } else {
            alive[i].min(limits[i])
        }
    });
    assert_eq!(counts(rig), expected, "seed {seed}, limits {limits:?}");
    assert_eq!(
        (rig.markers, rig.ipv6_markers),
        (1, ipv6_markers),
        "seed {seed}"
    );
    let capped = paths(&rig.rows);
    assert!(
        !rig.manager.outbound_limit_recovery_pending(),
        "seed {seed}"
    );
    install_prefix_limits(&mut rig.manager, 250, rig.peer, 0);
    rig.finish();
    rig.assert_as_one_turn(LIMIT);
    // An admitted prefix had every path that it has without a limit.
    let admitted: HashSet<_> = capped.iter().map(|path| path.0).collect();
    let mut expected = paths(&rig.rows);
    expected.retain(|path| admitted.contains(&path.0));
    assert!(capped == expected, "seed {seed}, limits {limits:?}");
}

/// Random changes, then [`assert_history`]. `Rig::read` rejects withdrawals of
/// absent slots. With `both`, IPv6 has Add-Path too, changes as IPv4 does and
/// may be withheld at the start.
fn limit_histories(both: bool, seeds: std::ops::RangeInclusive<u64>) {
    for seed in seeds {
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut roll = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            usize::try_from(rng % u64::try_from(n).unwrap()).unwrap()
        };
        let mut withheld = both && roll(3) == 0;
        let mut ipv6_markers = 1 + usize::from(withheld);
        let add_path: &[_] = if both { &[V4, V6] } else { &[V4] };
        let mut rig = two_families(add_path, withheld);
        if roll(4) != 0 {
            rig.tick();
        }
        let mut limits = [0; 2];
        let mut alive = [TABLE, V6_ROWS];
        let mut session = 1;
        let mut spent = None;
        for step in 1..=24_u32 {
            if withheld && roll(6) == 0 {
                release_ipv6(&mut rig, session);
                withheld = false;
            }
            let ipv6 = both && !withheld && roll(2) == 0;
            match roll(16) {
                0..=4 => edit(
                    &mut rig,
                    u64::from(step) * 10,
                    &mut limits,
                    alive,
                    both,
                    &mut roll,
                ),
                5 if ipv6 => {
                    let source = u8::try_from(1 + roll(usize::from(SOURCES))).unwrap();
                    let indices = (roll(9)..alive[1]).step_by(5 + roll(90));
                    change_ipv6(&mut rig, source, indices, Some(step));
                }
                5 => {
                    let source = u8::try_from(1 + roll(usize::from(SOURCES))).unwrap();
                    rig.change(source, (roll(9)..alive[0]).step_by(5 + roll(90)), step);
                }
                6 if ipv6 => {
                    let gone = (1 + roll(300)).min(alive[1]);
                    for source in 1..=SOURCES {
                        change_ipv6(&mut rig, source, alive[1] - gone..alive[1], None);
                    }
                    alive[1] -= gone;
                }
                6 => {
                    let gone = (1 + roll(300)).min(alive[0]);
                    for source in 1..=SOURCES {
                        rig.withdraw(source, alive[0] - gone..alive[0]);
                    }
                    alive[0] -= gone;
                }
                7 => {
                    if spent.take().is_none() {
                        spent = Some(crate::OutboundCharge::new(
                            &rig.manager.outbound_credit_handle(rig.peer),
                            rig.manager.outbound_row_credit(),
                        ));
                    }
                }
                8 if roll(3) == 0 => {
                    spent = None;
                    session += 1;
                    ipv6_markers = 1 + usize::from(withheld);
                    if withheld {
                        withhold_ipv6(&mut rig, session);
                    }
                    rig.connect(session, LIMIT);
                }
                14 => rig.reload(&[TABLE + 5 + roll(9)]),
                15 => rig.refresh(),
                _ => rig.tick(),
            }
        }
        drop(spent);
        rig.read();
        if withheld {
            release_ipv6(&mut rig, session);
        }
        rig.finish();
        assert_history(&mut rig, limits, alive, ipv6_markers, seed);
    }
}

#[test]
fn random_limit_histories() {
    limit_histories(false, 1..=8);
}

#[test]
fn random_limit_histories_with_two_add_path_families() {
    limit_histories(true, 1..=3);
}
