//! A forced refresh of a member that is behind must still deliver the
//! withdrawals that member missed, not only resend its current routes.
use super::*;

// THIRD's routes, on the member's wire until the loss. SOURCE's routes for
// the same prefixes are suppressed toward the member.
const HELD: u16 = 64;
// SOURCE alone, also suppressed: never on the member's wire.
const NEVER_HELD: u16 = 72;
// SOURCE alone, visible to the member throughout.
const VISIBLE: u16 = 80;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    Departure,
    Withdrawal,
    // The winner itself becomes suppressed toward the member.
    Retag,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Refresh {
    Never,
    BeforeLoss,
    WhileFull,
    AfterDrain,
}

fn refresh(m: &mut RibManager) {
    let (reply, mut accepted) = oneshot::channel();
    m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: receiver(1),
        reply,
        done: None,
    });
    accepted.try_recv().unwrap().unwrap();
}

/// Deliver the pages to the member's view and return every withdrawal sent.
fn deliver(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    held: &mut BTreeMap<Prefix, PeerId>,
) -> Vec<Prefix> {
    let mut withdrawn = Vec::new();
    while let Ok(page) = rx.try_recv() {
        for &(prefix, _) in page.unicast_withdrawals() {
            withdrawn.push(prefix);
            held.remove(&prefix);
        }
        for (i, row) in page.announce.iter().enumerate() {
            if page.announces(i) {
                held.insert(row.prefix, row.peer);
            }
        }
    }
    withdrawn
}

fn feed(m: &mut RibManager, update: RibUpdate) {
    m.handle_update(update);
    drain_route_chunks(m);
}

/// Member 1, settled on THIRD's routes and SOURCE's visible ones.
fn member_with_hidden_routes(
    shape: Shape,
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    BTreeMap<Prefix, PeerId>,
    Option<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (mut m, _tx, _) = fixture(0);
    m.first_group_build_min_routes = usize::MAX;
    register_test_peer(&mut m, peer_v4(THIRD), 0);
    let founder = shape.founder.then(|| join_pcb(&mut m, 9, 1, shape, 4096));
    let mut rx = join_pcb(&mut m, 1, 1, shape, 4);
    let fallback = (0..VISIBLE)
        .map(|n| input(prefixes(n)[0], SOURCE, 100, n < NEVER_HELD))
        .collect();
    feed(&mut m, test_routes_received(peer_v4(SOURCE), fallback));
    let winners = (0..HELD)
        .map(|n| input(prefixes(n)[0], THIRD, 300, false))
        .collect();
    let mut held = BTreeMap::new();
    deliver(&mut rx, &mut held);
    feed(&mut m, test_routes_received(peer_v4(THIRD), winners));
    drain_resync_ticks(&mut m);
    deliver(&mut rx, &mut held);
    assert!(!m.dirty_peers.contains(&receiver(1)));
    let count = if shape.rs {
        HELD + VISIBLE - NEVER_HELD
    } else {
        VISIBLE
    };
    assert_eq!(held.len(), usize::from(count));
    (m, rx, held, founder)
}

#[test]
fn forced_refresh_of_a_behind_member_delivers_its_missed_withdrawals() {
    for shape in SHAPES {
        for loss in [Loss::Departure, Loss::Withdrawal, Loss::Retag] {
            for (order, proof) in [
                Refresh::Never,
                Refresh::BeforeLoss,
                Refresh::WhileFull,
                Refresh::AfterDrain,
            ]
            .into_iter()
            .flat_map(|order| [(order, true), (order, false)])
            {
                let (mut m, mut rx, mut held, _founder) = member_with_hidden_routes(shape);
                let peer = receiver(1);
                if !proof {
                    // No room to record what the member actually holds.
                    m.pending_group_admitted.set_test_daemon_limit(0);
                }
                let writer = m.outbound_peers[&peer].clone();
                let mut full: Vec<_> =
                    std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
                if order == Refresh::BeforeLoss {
                    refresh(&mut m);
                }
                match loss {
                    Loss::Departure => {
                        m.handle_update(RibUpdate::PeerDown {
                            peer: peer_v4(THIRD),
                            session_id: 0,
                        });
                        drain_source_departure(&mut m);
                    }
                    Loss::Withdrawal => {
                        let mut update = test_routes_received(peer_v4(THIRD), vec![]);
                        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                            unreachable!()
                        };
                        withdrawn.extend((0..HELD).map(|n| (prefixes(n)[0], 0)));
                        feed(&mut m, update);
                    }
                    Loss::Retag => {
                        let rows = (0..HELD)
                            .map(|n| input(prefixes(n)[0], THIRD, 300, true))
                            .collect();
                        feed(&mut m, test_routes_received(peer_v4(THIRD), rows));
                    }
                }
                assert!(m.dirty_peers.contains(&peer), "{shape:?} {loss:?}");
                let before = held.clone();
                let recorded = m.pending_group_admitted.get(&peer).is_some();
                if order == Refresh::WhileFull {
                    refresh(&mut m);
                }
                full.clear();
                if order == Refresh::AfterDrain {
                    refresh(&mut m);
                }
                drain_resync_ticks(&mut m);
                let mut withdrawn = deliver(&mut rx, &mut held);
                assert!(!m.dirty_peers.contains(&peer));
                assert!(!m.force_outbound_peers.contains(&peer));
                let gid = m.grouped_member_of(peer).unwrap();
                let rs = m.rs_control_context(peer);
                let want: BTreeMap<_, _> = m
                    .loc_rib
                    .iter()
                    .filter_map(|row| {
                        let slot = m.group_ribs[&gid].replay_slot(peer, &row.prefix, rs)?;
                        Some((row.prefix, slot.route.peer))
                    })
                    .collect();
                assert_eq!(held, want, "{shape:?} {loss:?} {order:?} proof {proof}");
                // Without a complete record of what the member holds, it may
                // also get withdrawals for routes it never had.
                if recorded {
                    withdrawn.sort_unstable();
                    let missed: Vec<_> = before
                        .into_keys()
                        .filter(|prefix| !want.contains_key(prefix))
                        .collect();
                    assert_eq!(withdrawn, missed, "{shape:?} {loss:?} {order:?}");
                }
            }
        }
    }
}

#[test]
fn forced_refresh_of_a_current_member_withdraws_nothing() {
    for shape in SHAPES {
        let (mut m, mut rx, mut held, _founder) = member_with_hidden_routes(shape);
        let before = held.clone();
        held.clear();
        refresh(&mut m);
        assert_eq!(deliver(&mut rx, &mut held), [], "{shape:?}");
        assert_eq!(held, before, "{shape:?}");
    }
}
