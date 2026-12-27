//! Refused marks of a paged table that starts over: those of routes that are
//! gone end, and those of live routes stay.
use super::orr_and_held_first_table::*;
use super::own_policy_first_table::run_jobs;
use super::rearmed_hold_histories::{
    Client, FAMILIES, Kind, N, World, dataset, named, peer, refused,
};
use super::*;

/// Members of one group and clients with their own policy, no hold: turn by
/// turn between forced resends, reloads, route changes and full writers.
#[expect(clippy::too_many_lines, reason = "one match arm per operation")]
fn steady_history(seed: u64) {
    let mut rng = Rng::new(seed.wrapping_mul(0x5851_f42d_4c95_7f2d));
    for _ in 0..3 {
        rng.next(2);
    }
    let (handle, reads_dataset) = dataset(&[v4_prefix(5)]);
    let deny = deny_prefixes_chain(&[v4_prefix(3), v6_prefix(3), v4_prefix(9)]);
    let policies = [None, Some(deny), Some(reads_dataset)];
    let kinds = [Kind::Grouped, Kind::Grouped, Kind::Grouped, Kind::OwnTable];
    let clients = kinds.map(|kind| Client {
        kind,
        policy: [0, 0, 1, 2][rng.next(4)],
        limited: rng.next(5) == 0,
        filter: None,
        up: true,
        session: 1,
    });
    let mut w = World::new([1, 1, 2, 3][rng.next(4)], clients.to_vec(), false);
    w.m.initial_dump_defer_min_routes = 1;
    w.m.initial_member_replays.min_routes = Some(1);
    let mut routes: BTreeMap<(Ipv4Addr, Prefix), u32> = BTreeMap::new();
    let odd = 1 + rng.next(4);
    let preference = |rng: &mut Rng| {
        u32::try_from(100 + 2 * rng.next(9) + usize::from(rng.next(5) < odd)).unwrap()
    };
    for i in 0..N {
        for prefix in [v4_prefix(i), v6_prefix(i)] {
            if rng.next(5) != 0 {
                let lp = preference(&mut rng);
                routes.insert((SRC_X, prefix), lp);
                w.route(SRC_X, 1, prefix, Some(lp));
            }
        }
    }
    w.set_limits();
    for i in 0..w.clients.len() {
        w.connect(i, policies[w.clients[i].policy].clone());
        if rng.next(2) == 0 {
            w.settle();
        }
    }
    let mut log = Vec::new();
    for _ in 0..(20 + rng.next(80)) {
        let i = rng.next(w.clients.len());
        let n = rng.next(N);
        let prefix = [v4_prefix(n), v6_prefix(n)][rng.next(2)];
        let action = rng.next(24);
        log.push(match action {
            0..=6 => {
                w.m.wake_initial_member_replay();
                w.m.advance_pending_initial_registration();
                "turn".into()
            }
            7 => {
                run_jobs(&mut w.m, peer(i));
                "jobs".into()
            }
            8 | 9 => {
                w.paused[i] = !w.paused[i];
                format!("pause {i}")
            }
            10..=15 => {
                let source = [SRC_X, SRC_X, SRC_Y][rng.next(3)];
                for k in 0..=rng.next(6) {
                    let prefix = match prefix {
                        Prefix::V4(_) => v4_prefix((n + k) % N),
                        Prefix::V6(_) => v6_prefix((n + k) % N),
                    };
                    let lp = (action < 13).then(|| preference(&mut rng));
                    match lp {
                        Some(lp) => routes.insert((source, prefix), lp),
                        None => routes.remove(&(source, prefix)),
                    };
                    w.route(source, 1, prefix, lp);
                }
                format!("routes {source} {prefix:?} {}", action < 13)
            }
            16 => {
                w.clients[i].policy = rng.next(3);
                w.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: peer(i),
                    export_policy: policies[w.clients[i].policy].clone(),
                    reply: oneshot::channel().0,
                });
                format!("policy {i} {}", w.clients[i].policy)
            }
            17 => {
                let prior = handle.pin();
                let changed = handle.refresh(named(&[v4_prefix(n), v4_prefix(n + 1)]));
                let readers = w.clients.iter().enumerate();
                let peers: Vec<_> = readers
                    .filter(|(_, c)| c.policy == 2)
                    .map(|(i, _)| peer(i))
                    .collect();
                if changed.is_some() && !peers.is_empty() {
                    let handle = Arc::clone(&handle);
                    let swap = crate::update::DatasetSwap { handle, prior };
                    w.m.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                        peers,
                        swaps: (rng.next(2) == 0).then(|| vec![swap]),
                        reply: oneshot::channel().0,
                    });
                }
                format!("dataset {n}")
            }
            18 => {
                w.clients[i].limited = !w.clients[i].limited;
                w.set_limits();
                format!("limit {i} {}", w.clients[i].limited)
            }
            19 => {
                w.clients[i].session += 1;
                w.connect(i, policies[w.clients[i].policy].clone());
                format!("session {i}")
            }
            _ => {
                w.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: peer(i),
                    reply: oneshot::channel().0,
                    done: None,
                });
                format!("resend {i}")
            }
        });
        w.read();
    }
    let mut last = World::new(4096, w.clients.clone(), false);
    last.set_limits();
    for i in 0..w.clients.len() {
        last.connect(i, policies[w.clients[i].policy].clone());
    }
    for (&(source, prefix), &lp) in &routes {
        last.route(source, 1, prefix, Some(lp));
        last.read();
    }
    assert!(last.settle(), "seed {seed}: reference");
    assert!(w.settle(), "seed {seed}: at rest\n{log:#?}");
    for (i, client) in w.clients.iter().enumerate() {
        let context = format!("seed {seed}: client {i} {client:?}\n{log:#?}");
        assert_eq!(
            w.readers[i].paths(&FAMILIES),
            last.readers[i].paths(&FAMILIES),
            "routes, {context}"
        );
        assert_eq!(
            refused(&w, i, &FAMILIES),
            refused(&last, i, &FAMILIES),
            "refusals, {context}"
        );
        // Independent of the reference: every refusal is of a live route.
        for prefix in refused(&w, i, &FAMILIES) {
            assert!(
                routes.keys().any(|(_, live)| *live == prefix),
                "gone {prefix:?}, {context}"
            );
        }
    }
}

#[test]
fn refusals_between_restarts_match_the_last_state() {
    let _guard = PageSizeGuard::set(4, 16);
    let first = setting("HOLD_FIRST", 0);
    (first..first + setting("HOLD_SEEDS", 60)).for_each(steady_history);
}

/// One UPDATE announces refused routes, and the next withdraws all but `stay`.
fn come_and_go(w: &mut World, keys: std::ops::Range<usize>, stay: std::ops::Range<usize>) {
    let hop = next_hop_of(SRC_X);
    let route = |n| ibgp_route(v4_prefix(n), SRC_X, hop, 101, Vec::new());
    let come = keys.clone().map(route).collect();
    w.m.handle_update(received(SRC_X, 1, come, Vec::new()));
    drain_route_chunks(&mut w.m);
    let gone = keys
        .filter(|n| !stay.contains(n))
        .map(|n| (v4_prefix(n), 0));
    w.m.handle_update(received(SRC_X, 1, Vec::new(), gone.collect()));
    drain_route_chunks(&mut w.m);
}

/// Two members of one group whose table grows and shrinks, most of it
/// refused, while their pages start over again and again.
#[expect(clippy::too_many_lines, reason = "one match arm per operation")]
fn growing_history(seed: u64) -> [usize; 3] {
    let work = |name| {
        crate::manager::slice_timing::group_work()
            .get(name)
            .copied()
            .unwrap_or(0)
    };
    let before = ["cohort_scan_cuts", "initial_replay_reconciles"].map(work);
    let mut rng = Rng::new(seed.wrapping_mul(0x5851_f42d_4c95_7f2d));
    for _ in 0..3 {
        rng.next(2);
    }
    let clients = [Kind::Grouped; 2].map(|kind| Client {
        kind,
        policy: 0,
        limited: false,
        filter: None,
        up: true,
        session: 1,
    });
    let mut w = World::new(1, clients.to_vec(), false);
    w.m.initial_dump_defer_min_routes = 1;
    w.m.initial_member_replays.min_routes = Some(1);
    let mut live: BTreeMap<usize, u32> = BTreeMap::new();
    for n in 0..4 + rng.next(12) {
        live.insert(n * 7 % 90, 100);
        w.route(SRC_X, 1, v4_prefix(n * 7 % 90), Some(100));
    }
    for i in 0..2 {
        w.connect(i, None);
        w.paused[i] = true;
    }
    let mut most = 0;
    let odd = 1 + rng.next(8);
    for _ in 0..40 + rng.next(160) {
        let i = rng.next(2);
        match rng.next(16) {
            0..=6 => {
                w.m.wake_initial_member_replay();
                w.m.advance_pending_initial_registration();
            }
            7..=8 => {
                w.paused[i] = false;
                w.read();
                w.paused[i] = true;
            }
            9 if rng.next(2) == 0 => {
                // A new session. Before its table is out, routes that its
                // writer refuses come and go; the log then offers them, and
                // the pages start over before the repairs of those changes.
                w.clients[i].session += 1;
                w.connect(i, None);
                w.paused[i] = true;
                for _ in 0..rng.next(4) {
                    w.m.wake_initial_member_replay();
                    w.m.advance_pending_initial_registration();
                }
                let from = 100 + rng.next(8);
                let to = from + rng.next(24);
                let stay = to - rng.next(4).min(to - from);
                come_and_go(&mut w, from..to, stay..to);
                live.retain(|n, _| !(from..to).contains(n));
                live.extend((stay..to).map(|n| (n, 101)));
                w.paused[i] = false;
                for _ in 0..=rng.next(4) {
                    w.read();
                    w.m.wake_initial_member_replay();
                    w.m.advance_pending_initial_registration();
                }
                w.paused[i] = true;
                w.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: peer(i),
                    reply: oneshot::channel().0,
                    done: None,
                });
            }
            9 => w.m.handle_update(RibUpdate::RefreshPeerOutbound {
                peer: peer(i),
                reply: oneshot::channel().0,
                done: None,
            }),
            action => {
                let grow = action < 14;
                let from = rng.next(130);
                for n in from..from + 1 + rng.next(12) {
                    let lp = (rng.next(4) != 0) == grow;
                    let lp = lp.then(|| {
                        u32::try_from(100 + 2 * rng.next(9) + usize::from(rng.next(9) < odd))
                            .unwrap()
                    });
                    match lp {
                        Some(lp) => live.insert(n, lp),
                        None => live.remove(&n),
                    };
                    w.route(SRC_X, 1, v4_prefix(n), lp);
                }
            }
        }
        most = most.max(refused(&w, i, &FAMILIES).len());
    }
    assert!(w.settle(), "seed {seed}: at rest");
    let want: Vec<_> = {
        let odd = live.iter().filter(|(_, lp)| *lp % 2 == 1);
        let mut keys: Vec<_> = odd.map(|(&n, _)| v4_prefix(n)).collect();
        keys.sort_unstable();
        keys
    };
    for i in 0..2 {
        assert_eq!(refused(&w, i, &FAMILIES), want, "seed {seed}: client {i}");
        assert_eq!(
            w.readers[i].paths(&FAMILIES).len(),
            live.len() - want.len(),
            "seed {seed}: client {i} routes"
        );
    }
    [
        most,
        work("cohort_scan_cuts") - before[0],
        work("initial_replay_reconciles") - before[1],
    ]
}

#[test]
fn refusals_in_a_growing_table_match_the_live_routes() {
    let _guard = PageSizeGuard::set(4, 16);
    let first = setting("HOLD_FIRST", 0);
    let mut total = [0; 3];
    for seed in first..first + setting("HOLD_SEEDS", 100) {
        let seen = growing_history(seed);
        total[0] = total[0].max(seen[0]);
        total[1] += seen[1];
        total[2] += seen[2];
    }
    // More than two pages were refused, scans were cut short, pages restarted.
    assert!(total[0] > 8 && total[1] > 0 && total[2] > 0, "{total:?}");
}

/// Every refusal comes from the writer: `live` refused routes that stay, and
/// `gone` that are withdrawn while the log still has their refused form. More
/// than one page of `gone` leaves no refusal here. The pages start over while
/// all of `gone` are refused; `between` runs after each later turn. Returns the
/// refusals of gone routes at the end.
fn restart_with(live: usize, gone: usize, mut between: impl FnMut(&mut World, usize)) -> usize {
    let client = Client {
        kind: Kind::Grouped,
        policy: 0,
        limited: false,
        filter: None,
        up: true,
        session: 1,
    };
    let mut w = World::new(1, vec![client], false);
    w.m.initial_dump_defer_min_routes = 1;
    w.m.initial_member_replays.min_routes = Some(1);
    for n in 0..live {
        w.route(SRC_X, 1, v4_prefix(n), Some(101));
    }
    for n in 1_000..1_012 {
        w.route(SRC_X, 1, v4_prefix(n), Some(100));
    }
    w.connect(0, None);
    w.paused[0] = true;
    let turn = |w: &mut World| {
        w.m.wake_initial_member_replay();
        w.m.advance_pending_initial_registration();
    };
    for _ in 0..live / 4 + 10 {
        turn(&mut w);
    }
    assert!(w.m.is_initial_member_replay(peer(0)));
    come_and_go(&mut w, 2_000..2_000 + gone, 2_000 + gone..2_000 + gone);
    let stale = |w: &World| {
        let refused = refused(w, 0, &FAMILIES);
        refused.iter().filter(|p| **p >= v4_prefix(2_000)).count()
    };
    let mut before = 0;
    for _ in 0..200 {
        w.paused[0] = false;
        w.read();
        w.paused[0] = true;
        turn(&mut w);
        before = stale(&w);
        if before == gone {
            break;
        }
    }
    assert_eq!(before, gone, "refusals of gone routes at the restart");
    w.m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: peer(0),
        reply: oneshot::channel().0,
        done: None,
    });
    let total = refused(&w, 0, &FAMILIES).len();
    assert!(
        total > crate::loc_rib::registration_page_rows(),
        "refusals fit one page"
    );
    for n in 0..400 {
        w.paused[0] = false;
        w.read();
        w.paused[0] = true;
        turn(&mut w);
        between(&mut w, n);
    }
    assert!(w.settle());
    stale(&w)
}

#[test]
fn a_restart_ends_refusals_that_the_writer_made() {
    let _guard = PageSizeGuard::set(4, 16);
    let mut wrong = Vec::new();
    for (live, gone) in [(12, 1), (12, 4), (40, 3), (40, 4)] {
        let quiet = restart_with(live, gone, |_, _| {});
        // Live refusals end, last in the set or not, while pages read it.
        let shrinking = restart_with(live, gone, |w, n| {
            if n < live {
                w.route(SRC_X, 1, v4_prefix(live - 1 - n), Some(100));
            }
        });
        let withdrawing = restart_with(live, gone, |w, n| {
            for k in 5 * n..(5 * n + 5).min(live) {
                w.route(SRC_X, 1, v4_prefix(k), None);
            }
        });
        if [quiet, shrinking, withdrawing]
            .iter()
            .any(|left| *left != 0)
        {
            wrong.push((live, gone));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// More than two pages of live refusals. After the first page of them their
/// routes go, so the set has fewer entries than the next page would start at.
/// Four refusals of routes that never were are at its front.
#[test]
fn a_set_that_shrinks_between_pages_is_still_read_to_its_front() {
    let _guard = PageSizeGuard::set(4, 16);
    let mut wrong = Vec::new();
    for gone_after in 0..40 {
        let client = Client {
            kind: Kind::Grouped,
            policy: 0,
            limited: false,
            filter: None,
            up: true,
            session: 1,
        };
        let mut w = World::new(1, vec![client], false);
        w.m.initial_dump_defer_min_routes = 1;
        w.m.initial_member_replays.min_routes = Some(1);
        for n in 1_000..1_012 {
            w.route(SRC_X, 1, v4_prefix(n), Some(100));
        }
        w.connect(0, None);
        let turn = |w: &mut World| {
            w.paused[0] = false;
            w.read();
            w.paused[0] = true;
            w.m.wake_initial_member_replay();
            w.m.advance_pending_initial_registration();
        };
        turn(&mut w);
        for n in 3_000..3_004 {
            w.m.set_exact_export_rejection(peer(0), ExactExportKey::Unicast(v4_prefix(n), 0), true);
        }
        for n in 0..40 {
            w.route(SRC_X, 1, v4_prefix(n), Some(101));
        }
        for n in 0..40 {
            w.m.set_exact_export_rejection(peer(0), ExactExportKey::Unicast(v4_prefix(n), 0), true);
        }
        w.m.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: peer(0),
            reply: oneshot::channel().0,
            done: None,
        });
        for _ in 0..gone_after {
            turn(&mut w);
        }
        for n in 0..40 {
            w.m.set_exact_export_rejection(
                peer(0),
                ExactExportKey::Unicast(v4_prefix(n), 0),
                false,
            );
        }
        for _ in 0..200 {
            turn(&mut w);
        }
        assert!(w.settle());
        let left = refused(&w, 0, &FAMILIES)
            .iter()
            .filter(|p| **p >= v4_prefix(3_000))
            .count();
        if left != 0 {
            wrong.push((gone_after, left));
        }
    }
    assert!(
        wrong.is_empty(),
        "(turns before the set shrank, stale): {wrong:?}"
    );
}
