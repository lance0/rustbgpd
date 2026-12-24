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
    rig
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

fn two_families() -> Rig {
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
    rig.connect(1, LIMIT);
    assert!(rig.open());
    rig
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
    let [v4, v6] = next.map(|cap| (cap != 0).then(|| u32::try_from(cap).unwrap()));
    let config = limit_config(&[(rig.peer, v4, v6)], &[]);
    prepare(&mut rig.manager, txn, config).unwrap();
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
/// a fresh one-turn session. `Rig::read` rejects withdrawals of absent slots.
#[test]
fn random_limit_histories() {
    for seed in 1..=8_u64 {
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut roll = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            usize::try_from(rng % u64::try_from(n).unwrap()).unwrap()
        };
        let mut rig = two_families();
        if roll(4) != 0 {
            rig.tick();
        }
        let mut limits = [0; 2];
        let mut alive = [TABLE, V6_ROWS];
        let mut session = 1;
        let mut spent = None;
        for step in 1..=24_u32 {
            match roll(16) {
                0..=4 => edit(
                    &mut rig,
                    u64::from(step) * 10,
                    &mut limits,
                    alive,
                    &mut roll,
                ),
                5 => {
                    let source = u8::try_from(1 + roll(usize::from(SOURCES))).unwrap();
                    rig.change(source, (roll(9)..alive[0]).step_by(5 + roll(90)), step);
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
                    rig.connect(session, LIMIT);
                }
                14 => rig.reload(&[TABLE + 5 + roll(9)]),
                15 => rig.refresh(),
                _ => rig.tick(),
            }
        }
        drop(spent);
        rig.read();
        rig.finish();
        let expected = std::array::from_fn(|i| {
            if limits[i] == 0 {
                alive[i]
            } else {
                alive[i].min(limits[i])
            }
        });
        assert_eq!(counts(&rig), expected, "seed {seed}, limits {limits:?}");
        assert_eq!(rig.markers, 1, "seed {seed}");
        assert!(
            !rig.manager.outbound_limit_recovery_pending(),
            "seed {seed}"
        );
        install_prefix_limits(&mut rig.manager, 250, rig.peer, 0);
        rig.finish();
        rig.assert_as_one_turn(LIMIT);
    }
}
