//! A member that is behind must still get the withdrawals it missed when a
//! forced refresh or a move to another group replaces its pending resync.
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

/// Each route the member lost was withdrawn once, and none it keeps. Only a
/// member without a complete record of what it holds (`recorded`) may also
/// get withdrawals for routes it never had.
fn assert_withdrawals(
    mut withdrawn: Vec<Prefix>,
    before: &BTreeMap<Prefix, PeerId>,
    held: &BTreeMap<Prefix, PeerId>,
    recorded: bool,
    case: &str,
) {
    withdrawn.sort_unstable();
    assert!(withdrawn.is_sorted_by(|a, b| a < b), "twice: {case}");
    assert!(withdrawn.iter().all(|p| !held.contains_key(p)), "{case}");
    if !recorded {
        withdrawn.retain(|prefix| before.contains_key(prefix));
    }
    let missed: Vec<_> = before
        .keys()
        .filter(|prefix| !held.contains_key(prefix))
        .copied()
        .collect();
    assert_eq!(withdrawn, missed, "{case}");
}

fn feed(m: &mut RibManager, update: RibUpdate) {
    m.handle_update(update);
    drain_route_chunks(m);
}

/// Take THIRD's routes away from member 1.
fn lose(m: &mut RibManager, loss: Loss) {
    match loss {
        Loss::Departure => {
            m.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(THIRD),
                session_id: 0,
            });
            drain_source_departure(m);
        }
        Loss::Withdrawal => {
            let mut update = test_routes_received(peer_v4(THIRD), vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.extend((0..HELD).map(|n| (prefixes(n)[0], 0)));
            feed(m, update);
        }
        Loss::Retag => {
            let rows = (0..HELD)
                .map(|n| input(prefixes(n)[0], THIRD, 300, true))
                .collect();
            feed(m, test_routes_received(peer_v4(THIRD), rows));
        }
    }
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
                lose(&mut m, loss);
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
                let withdrawn = deliver(&mut rx, &mut held);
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
                let case = format!("{shape:?} {loss:?} {order:?} proof {proof}");
                assert_withdrawals(withdrawn, &before, &held, recorded, &case);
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Move {
    // To a group whose policy denies, or permits, every route.
    Deny,
    Permit,
    // The same denial, through the batched transition of the whole group.
    DenyTogether,
    // Off the group, to the per-peer path.
    Slow,
}

fn regroup(m: &mut RibManager, to: Move) {
    let peer = receiver(1);
    let policy = |default_action| {
        Some(PolicyChain::new(vec![Policy {
            entries: vec![],
            default_action,
        }]))
    };
    match to {
        Move::Deny | Move::Permit => {
            let (reply, mut done) = oneshot::channel();
            m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy: policy(if to == Move::Deny {
                    PolicyAction::Deny
                } else {
                    PolicyAction::Permit
                }),
                reply,
            });
            done.try_recv().unwrap().unwrap();
        }
        Move::DenyTogether => {
            let (reply, mut done) = oneshot::channel();
            let gid = m.grouped_member_of(peer).unwrap();
            let replace = |peers: Vec<PeerId>| {
                peers
                    .into_iter()
                    .map(|peer| crate::update::PeerExportPolicyReplacement {
                        peer,
                        export_policy: policy(PolicyAction::Deny),
                        original_registration: None,
                    })
                    .collect()
            };
            let members = m.group_ribs[&gid].members.iter().copied().collect();
            m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replace(members),
                reply,
            });
            // The members the batch hands back follow one command at a time.
            let mut pending = done.try_recv().unwrap().unwrap();
            let mut cost = None;
            while !pending.is_empty() {
                let (reply, mut done) = oneshot::channel();
                m.handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements: replace(pending),
                    cost,
                    reply,
                });
                let outcome = done.try_recv().unwrap().unwrap();
                (pending, cost) = (outcome.pending, outcome.cost);
            }
        }
        Move::Slow => m.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 1,
            slow: true,
        }),
    }
}

#[test]
fn regroup_of_a_behind_member_delivers_its_missed_withdrawals() {
    for shape in SHAPES {
        for loss in [Loss::Departure, Loss::Withdrawal, Loss::Retag] {
            for (to, proof) in [Move::Deny, Move::Permit, Move::DenyTogether, Move::Slow]
                .into_iter()
                .flat_map(|to| [(to, true), (to, false)])
            {
                let (mut m, mut rx, mut held, _founder) = member_with_hidden_routes(shape);
                let peer = receiver(1);
                if !proof {
                    m.pending_group_admitted.set_test_daemon_limit(0);
                }
                let writer = m.outbound_peers[&peer].clone();
                let full: Vec<_> =
                    std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
                let group = m.grouped_member_of(peer);
                lose(&mut m, loss);
                assert!(m.dirty_peers.contains(&peer), "{shape:?} {loss:?}");
                let before = held.clone();
                let recorded = m.pending_group_admitted.get(&peer).is_some();
                regroup(&mut m, to);
                assert_ne!(m.grouped_member_of(peer), group, "{shape:?} {to:?}");
                drop(full);
                drain_resync_ticks(&mut m);
                let withdrawn = deliver(&mut rx, &mut held);
                assert!(!m.dirty_peers.contains(&peer));
                let visible = match (to, shape.rs) {
                    (Move::Deny | Move::DenyTogether, _) => VISIBLE..VISIBLE,
                    (_, true) => NEVER_HELD..VISIBLE,
                    // THIRD's changed routes still win where nothing hides them.
                    (_, false) => 0..VISIBLE,
                };
                assert_eq!(
                    held.keys().copied().collect::<BTreeSet<_>>(),
                    visible.map(|n| prefixes(n)[0]).collect(),
                    "{shape:?} {loss:?} {to:?} proof {proof}"
                );
                let case = format!("{shape:?} {loss:?} {to:?} proof {proof}");
                assert_withdrawals(withdrawn, &before, &held, recorded, &case);
            }
        }
    }
}
