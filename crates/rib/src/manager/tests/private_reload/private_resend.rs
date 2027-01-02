//! Forced resends use the same receiver, marker and policy oracle as reloads.

use super::*;

fn assert_fresh(world: &mut World) {
    world.settle();
    let recovered = world.sent(0);
    assert_eq!(world.clients[0].wire.markers.get(&V4), Some(&1));
    world.disconnect(0);
    world.connect(0);
    world.settle();
    assert_eq!(recovered, world.sent(0));
}

#[test]
fn both_requests_repeat_every_row_without_extra_markers() {
    let _guard = PageSizeGuard::set(16, 64);
    for operator in [true, false] {
        let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
        let held = world.sent(0).rows;
        let mut completion = world.resend(0, operator);
        assert!(world.open(0));
        if !operator {
            assert_eq!(
                completion.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );
        }
        for _ in 0..512 {
            for update in queued(&mut world, 0) {
                assert_eq!(update.refresh_markers, []);
                assert_eq!(update.end_of_rib, []);
                assert!(update.unicast_withdrawals().next().is_none());
                assert!(update.announce.len() <= 16);
            }
            if !world.pending() {
                break;
            }
            world.manager.resync_dirty_peers(true);
        }
        assert!(!world.pending());
        assert!(
            completion
                .try_recv()
                .is_err_and(|e| e == oneshot::error::TryRecvError::Closed)
        );
        let repeats = &world.clients[0].wire.repeats;
        assert_eq!(repeats.len(), held.len());
        assert_eq!(
            repeats.iter().copied().collect::<BTreeSet<_>>(),
            held.into_keys().collect()
        );
    }
}

#[test]
fn eviction_recovers_missed_withdrawals_in_pages() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 512);
    world.reload(&[0], Rule::DenyEach(3));
    world.settle();
    let peer = world.peer(0);
    let held = world.sent(0).rows.len();
    let spent = crate::OutboundCharge::new(
        &world.manager.outbound_credit_handle(peer),
        world.manager.outbound_row_credit(),
    );
    drop(world.resend(0, false));
    world.withdraw(0, 0..480);
    world.withdraw(1, 0..480);
    for base in (512..20_000).step_by(512) {
        world.announce(0, base..base + 512, 100);
        world.withdraw(0, base..base + 512);
        if world.manager.owed_row_evicted.contains(&peer) {
            break;
        }
    }
    assert!(world.manager.owed_row_evicted.contains(&peer));
    drop(spent);
    world.manager.resync_dirty_peers(true);
    assert!(world.open(0));
    world.read();
    assert!(world.sent(0).rows.len() >= held - 16);
    world.settle();
    assert!(world.sent(0).rows.len() <= 32);
    assert_fresh(&mut world);
}

#[test]
fn seeded_histories_match_a_clean_session() {
    let _guard = PageSizeGuard::set(4, 16);
    for seed in 0..24 {
        let mut rng = Rng::new(seed);
        let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 64);
        let peer = world.peer(0);
        drop(world.resend(0, seed % 2 == 0));
        world.step();
        assert!(world.open(0));
        drop(world.resend(0, seed % 2 != 0));
        for _ in 0..16 {
            for _ in 0..rng.next(3) {
                world.step();
            }
            let index = rng.next(96);
            let source = rng.next(2);
            match rng.next(7) {
                0 => world.announce(source, [index], 110),
                1 => {
                    world.withdraw(0, [index]);
                    world.withdraw(1, [index]);
                }
                2 => {
                    world.disconnect(0);
                    world.connect(0);
                }
                3 => world.reload(&[0], Rule::DenyEach(2 + rng.next(4))),
                4 => drop(world.resend(0, source == 0)),
                5 => {
                    world.transaction += 1;
                    install_limits(
                        &mut world.manager,
                        world.transaction,
                        peer,
                        [0, 12, 40][rng.next(3)],
                        0,
                    );
                }
                _ => world.reload(&[0], Rule::Med(42)),
            }
            world.read();
            world.assert_status_is_true();
        }
        world.transaction += 1;
        install_limits(&mut world.manager, world.transaction, peer, 0, 0);
        assert_fresh(&mut world);
    }
}

/// A full writer can disappear from the runnable ring without a refused
/// send. Release the background slot, not the receiver's remaining pages.
#[test]
fn filling_the_writer_releases_the_background_slot() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    world.disconnect(0);
    world.channel = 2;
    world.connect(0);
    world.settle();
    let mut done = world.resend(0, false);
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    for _ in 0..32 {
        world.manager.resync_dirty_peers(true);
        if world.manager.outbound_channel_full(world.peer(0)) {
            break;
        }
    }
    assert!(world.manager.outbound_channel_full(world.peer(0)));
    assert!(world.open(0));
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    world.settle();
    assert_eq!(
        world.clients[0].wire.repeats.len(),
        world.sent(0).rows.len()
    );
}

/// Below the threshold a resend is one turn by design, not a fallback.
#[test]
fn a_small_table_counts_no_fallback() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    world.manager.initial_member_replays.min_routes = Some(241);
    let held = world.sent(0).rows.len();
    for operator in [true, false] {
        world.clients[0].wire = Reader::default();
        let mut done = world.resend(0, operator);
        assert!(!world.open(0));
        assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        world.read();
        assert_eq!(world.sent(0).rows.len(), held);
    }
    assert_paced_fallbacks(&world.manager.metrics, &[]);
}

/// The daemon stops before the walk over the old rows found what the client
/// was not told while it was behind.
#[test]
fn a_shutdown_amid_old_rows_sends_their_withdrawals() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let peer = world.peer(0);
    world.manager.mark_outbound_dirty(peer);
    let busy = world.manager.begin_outbound_operation(peer, 1).unwrap();
    world.withdraw(0, [201]);
    world.withdraw(1, [201]);
    drop(busy);
    drop(world.resend(0, false));
    assert!(world.open(0) && world.manager.reads_old_rows(peer));
    world.read();
    assert!(world.sent(0).rows.contains_key(&v4_prefix(201)));
    world.manager.owing_close_flush();
    world.read();
    assert!(!world.sent(0).rows.contains_key(&v4_prefix(201)));
}

/// A client that loses the change log again amid its recovery gets the table
/// in one turn. The next resend goes out in pages again.
#[test]
fn a_log_lost_twice_ends_in_one_turn() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let peer = world.peer(0);
    drop(world.resend(0, false));
    assert!(world.manager.lose_change_log(peer));
    world.step();
    assert!(world.open(0), "the recovery goes out in pages");
    // Accepted, but the recovery is the tick's to start.
    assert!(world.manager.lose_change_log(peer));
    drop(world.resend(0, false));
    assert!(!world.open(0));
    world.step();
    assert!(!world.open(0) && !world.pending());
    drop(world.resend(0, false));
    assert!(world.open(0));
    assert_fresh(&mut world);
}

/// The tick starts a recovery, not a resend that comes before it.
#[test]
fn a_resend_does_not_start_the_recovery_of_a_lost_log() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let peer = world.peer(0);
    drop(world.resend(0, false));
    assert!(world.manager.lose_change_log(peer));
    let mut done = world.resend(0, false);
    assert!(!world.open(0));
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    world.step();
    assert!(world.open(0));
    assert_fresh(&mut world);
}

/// Resends that come faster than the pages end in one turn.
#[test]
fn steady_resends_end_in_one_turn() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let mut asked = 0;
    while asked == 0 || world.open(0) {
        drop(world.resend(0, false));
        world.step();
        asked += 1;
        assert!(asked < 20, "each resend starts the pages over");
    }
    assert!(asked > 2);
    assert_fresh(&mut world);
}

/// New routes sort behind all others, as many in a step as two pages.
#[test]
fn new_routes_do_not_extend_the_walk_over_old_rows() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let peer = world.peer(0);
    drop(world.resend(0, false));
    assert!(world.manager.lose_change_log(peer));
    world.step();
    let mut steps = 0;
    while world.manager.reads_old_rows(peer) {
        world.announce(0, (0..32).map(|i| 240 + 32 * steps + i), 100);
        world.step();
        steps += 1;
        assert!(steps < 40, "the walk does not end");
    }
    assert_fresh(&mut world);
}

/// A client that lost the change log waits for the pages of another, and gets
/// the changes meanwhile.
#[test]
fn a_recovery_in_line_gets_changes() {
    let _guard = PageSizeGuard::set(100, 400);
    let mut world = World::new(Kind::OwnPolicy, 2, true, &[V4], 4000);
    let peer = world.peer(1);
    world.reload(&[0, 1], Rule::Med(5));
    assert!(world.manager.lose_change_log(peer));
    world.step();
    world.step();
    assert!(world.open(0) && world.open(1));
    world.withdraw(0, [3999]);
    world.withdraw(1, [3999]);
    for _ in 0..4 {
        world.step();
    }
    assert!(world.open(0) && world.manager.reads_old_rows(peer));
    assert!(!world.sent(1).rows.contains_key(&v4_prefix(3999)));
    world.settle();
}

/// The client still holds a large table although few routes are left.
#[test]
fn a_shrunken_table_is_recovered_in_pages() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    world.manager.initial_member_replays.min_routes = Some(100);
    drop(world.resend(0, false));
    assert!(world.manager.lose_change_log(world.peer(0)));
    for source in 0..2 {
        world.withdraw(source, 10..240);
    }
    world.manager.resync_dirty_peers(true);
    assert!(world.open(0));
    assert_fresh(&mut world);
}

/// The refresher does not wait for a resend that cannot start.
#[test]
fn a_resend_that_cannot_start_holds_no_slot() {
    let _guard = PageSizeGuard::set(16, 64);
    let ended = Err(oneshot::error::TryRecvError::Closed);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let peer = world.peer(0);
    let credit = world.manager.outbound_credit_handle(peer);
    let spent = crate::OutboundCharge::new(&credit, world.manager.outbound_row_credit());
    assert_eq!(world.resend(0, false).try_recv(), ended);
    drop(spent);
    world.settle();
    let busy = world.manager.begin_outbound_operation(peer, 1).unwrap();
    assert_eq!(world.resend(0, false).try_recv(), ended);
    drop(busy);
    assert_fresh(&mut world);
    world.manager.begin_outbound_close();
    assert_eq!(world.resend(0, false).try_recv(), ended);
    assert!(!world.open(0), "no pages once the daemon stops");
}

/// A restart hold of IPv6 keeps the resend in one turn for a client that was
/// sent IPv6 routes before. The IPv4 table of a later session goes out in pages.
#[test]
fn a_resend_beside_a_hold_goes_out_in_pages_for_a_later_session() {
    let _guard = PageSizeGuard::set(16, 64);
    for later in [false, true] {
        let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4, V6], 240);
        world.allow_hold();
        world.hold(0);
        if later {
            world.disconnect(0);
            world.connect(0);
            world.settle();
        }
        assert!(world.held());
        let mut done = world.resend(0, false);
        assert_eq!(world.open(0), later);
        if later {
            world.settle();
        }
        assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        let counted = [("reload_build", "ineligible_shape", 1.0)];
        assert_paced_fallbacks(&world.manager.metrics, if later { &[] } else { &counted });
        world.manager.expire_selection_deferral();
        world.settle();
        assert_fresh(&mut world);
    }
}

/// A hold of VPN routes keeps the whole resync open, so no pages could follow.
#[test]
fn a_resend_beside_a_vpn_hold_takes_one_turn() {
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4, VPN], 240);
    world.configure(|manager| {
        manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(5),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(RESTARTING[0]).into(),
                families: vec![VPN],
            }],
        })
    });
    waiter_up(&mut world.manager, RESTARTING[0], 1, VPN);
    assert!(world.manager.selection_deferred(VPN));
    world.manager.mark_outbound_dirty(world.peer(0));
    world.step();
    assert!(world.manager.selection_resync_held(world.peer(0)));
    drop(world.resend(0, false));
    assert!(!world.open(0));
    assert_paced_fallbacks(
        &world.manager.metrics,
        &[("reload_build", "ineligible_shape", 1.0)],
    );
}

/// The lost log is counted, not the one turn that a limit makes of it.
#[test]
fn a_recovery_in_one_turn_is_counted_once() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 240);
    let peer = world.peer(0);
    drop(world.resend(0, false));
    assert!(world.manager.lose_change_log(peer));
    install_limits(&mut world.manager, 1, peer, 400, 0);
    world.step();
    assert!(!world.open(0) && !world.pending());
    assert_paced_fallbacks(
        &world.manager.metrics,
        &[("owed_rows", "owed_row_cap", 1.0)],
    );
}
