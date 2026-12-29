//! End-of-RIB after a restart: the routes that did not come back leave in
//! pages, and those that did cost nothing. A Long-Lived Stale Time that ends
//! while the source sends its table again uses the same pages.

use super::super::super::{conditional_advertisement, selection_deferral_dirty_rtbh};
use super::*;
use crate::manager::source_departure::RECEIVER_ROWS_PER_POLL;

const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

pub(super) fn end_of_rib(session_id: u64, family: (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE),
        session_id,
        afi: family.0,
        safi: family.1,
    }
}

/// How the first session of the source ended.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    Restart,
    LongLived,
}

pub(super) fn finish_pages(manager: &mut RibManager) {
    drain_source_departure(manager);
    drain_route_chunks(manager);
}

/// The source's session 1 ends and is retained, and session 2 sends `back`.
fn come_back(
    manager: &mut RibManager,
    phase: Phase,
    back: Vec<Route>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(match phase {
        Phase::Restart => restart(SOURCE, 1, 120, 360),
        Phase::LongLived => llgr_end(SOURCE),
    });
    finish_pages(manager);
    let (tx, rx) = mpsc::channel(4096);
    manager.handle_update(peer_up(SOURCE, 2, Receives::Winner, tx));
    manager.handle_update(received(SOURCE, 2, back));
    finish_pages(manager);
    rx
}

fn every_other(count: u32) -> Vec<Route> {
    rows(SOURCE, count, 200).into_iter().step_by(2).collect()
}

/// The prefixes announced and withdrawn on `rx`.
fn sent(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> [Vec<Prefix>; 2] {
    let mut sent = [Vec::new(), Vec::new()];
    while let Ok(update) = rx.try_recv().map(delivered) {
        // Rows shared by a group say whose they are not.
        let theirs = |route: &&Route| update.announce_source_exclusion != Some(route.peer);
        let announced = update.announce.iter().filter(theirs);
        sent[0].extend(announced.map(|route| route.prefix));
        sent[1].extend(update.unicast_withdrawals().map(|(key, _)| *key));
    }
    for rows in &mut sent {
        rows.sort_unstable();
    }
    sent
}

fn prefixes(rows: impl Iterator<Item = u32>) -> Vec<Prefix> {
    rows.map(|row| Prefix::V4(prefix(row))).collect()
}

/// The source sends every other row again. Half of the missing ones have a
/// backup. No poll selects, stages, delivers or deletes more for a larger
/// table or more clients.
#[tokio::test(start_paused = true)]
async fn missing_rows_leave_in_pages() {
    let mut measured = Vec::new();
    for receives in [Receives::Winner, Receives::ClientBest] {
        for (count, clients) in [
            (4096, 8),
            (4096, 32),
            (DEFERRED_ROWS, 8),
            (DEFERRED_ROWS, 32),
        ] {
            let mut manager = new_manager();
            let mut out: Vec<_> = (0..clients)
                .map(|index| join(&mut manager, index, receives))
                .collect();
            announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
            let backups = (1..count).step_by(4);
            let backups = backups.map(|row| make_route_with_lp(prefix(row), OTHER, 100));
            announce(&mut manager, OTHER, backups.collect());
            // Exercise a backup that is also under retention.
            manager.handle_update(restart(OTHER, 1, 600, 600));
            finish_pages(&mut manager);
            let source = come_back(&mut manager, Phase::Restart, every_other(count));
            let (tx, mut driven) = Driven::new(manager);
            while TURN.get().joining {
                driven.poll().await;
            }
            out.push(source);
            for rx in &mut out {
                sent(rx);
            }
            (driven.peak, driven.total) = ([0; 3], [0; 3]);
            tx.try_send(end_of_rib(2, FAMILY)).unwrap();
            drop(tx);
            let (mut deleted, mut delivered) = (0, 0);
            let mut got = vec![[Vec::new(), Vec::new()]; out.len()];
            while driven.end.is_none() {
                let before = TURN.get().rows[0];
                let turn = driven.poll().await;
                deleted = deleted.max(before - turn.rows[0]);
                let mut rows = 0;
                for (rx, got) in out.iter_mut().zip(&mut got) {
                    for (got, new) in got.iter_mut().zip(sent(rx)) {
                        rows += new.len();
                        got.extend(new);
                    }
                }
                delivered = delivered.max(rows);
            }
            let missing = count as usize / 2;
            let [selected, staged, _] = driven.peak;
            assert_eq!(driven.total[0], missing, "nothing else is selected");
            let end = driven.end.unwrap();
            assert_eq!(end.ribs[&peer_v4(SOURCE)].len(), missing);
            assert_eq!(end.retained_stale_count(peer_v4(SOURCE)), 0);
            let backed = prefixes((1..count).step_by(4));
            let gone = prefixes((3..count).step_by(4));
            for rows in got.iter_mut().flatten() {
                rows.sort_unstable();
            }
            // The source never held its own rows, so it only gets the backups.
            let to_source = got.pop().unwrap();
            assert!(to_source == [backed.clone(), Vec::new()], "{receives:?}");
            for got in got {
                assert!(got == [backed.clone(), gone.clone()], "{receives:?}");
            }
            assert_paced_fallbacks_where(&end.metrics, |job| job == SOURCE_JOB, &[]);
            let peak = [selected, staged, deleted, delivered];
            measured.push((receives, count, clients, peak));
        }
    }
    eprintln!("{measured:?}");
    assert!(
        measured
            .iter()
            .all(|&(.., [selected, staged, deleted, delivered])| {
                selected <= PAGE
                    && staged <= 3 * PAGE
                    && deleted <= PAGE
                    && delivered <= RECEIVER_ROWS_PER_POLL
            }),
        "(receives, rows, clients, most [selected, staged, deleted, delivered] in one poll): \
         {measured:#?}"
    );
}

/// A table that came back whole is neither read nor selected, whatever its
/// size, and the restart is over.
#[tokio::test(start_paused = true)]
async fn a_table_that_came_back_costs_no_page() {
    let mut measured = Vec::new();
    for phase in [Phase::Restart, Phase::LongLived] {
        for (count, clients) in [(4096, 8), (4096, 32), (16_384, 8)] {
            let mut manager = new_manager();
            let mut out: Vec<_> = (0..clients)
                .map(|index| join(&mut manager, index, Receives::Winner))
                .collect();
            announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
            let _source = come_back(&mut manager, phase, rows(SOURCE, count, 200));
            for rx in &mut out {
                sent(rx);
            }
            let read = Arc::new(AtomicUsize::new(0));
            manager.replacement_readiness_test_hook = Some(Arc::new({
                let read = Arc::clone(&read);
                move |stage| {
                    let row = matches!(stage, "eor_sweep" | "gr_page");
                    read.fetch_add(usize::from(row), Ordering::Relaxed);
                }
            }));
            let work = entry_work(|| {
                manager.handle_update(end_of_rib(2, FAMILY));
                drain_source_departure(&mut manager);
            });
            assert_eq!(work, [0, 0]);
            assert!(out.iter_mut().all(|rx| rx.try_recv().is_err()));
            assert!(!manager.in_graceful_restart(peer_v4(SOURCE)));
            assert!(!manager.llgr_peer_config.contains_key(&peer_v4(SOURCE)));
            assert!(!manager.gr_stale_timers.contains_key(&peer_v4(SOURCE)));
            measured.push((phase, count, clients, read.load(Ordering::Relaxed)));
        }
    }
    assert!(
        measured.iter().all(|&(.., read)| read == 0),
        "(phase, rows, clients, rows read): {measured:?}"
    );
}

pub(super) fn v6_row(row: u32, source: Ipv4Addr, preference: u32) -> Route {
    let address = std::net::Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(row) << 64));
    Route {
        prefix: Prefix::V6(Ipv6Prefix::new(address, 64)),
        ..make_route_with_lp(prefix(row), source, preference)
    }
}

fn long_lived_families() -> Vec<rustbgpd_wire::LlgrFamily> {
    [Afi::Ipv4, Afi::Ipv6]
        .map(|afi| rustbgpd_wire::LlgrFamily {
            afi,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 1000,
        })
        .into()
}

/// Every third prefix also has a second path.
fn two_family_rows(source: Ipv4Addr, preference: u32, step: usize) -> Vec<Route> {
    // Half of each family stays away: more than one page.
    const ROWS: u32 = 2200;
    const { assert!(ROWS as usize / 2 > PAGE) };
    let v4 = rows(source, ROWS, preference);
    let v6 = (0..ROWS).map(|row| v6_row(row, source, preference));
    let mut routes: Vec<_> = v4.into_iter().chain(v6).step_by(step).collect();
    let second: Vec<_> = (routes.iter().step_by(3))
        .map(|route| Route {
            path_id: 7,
            ..route.clone()
        })
        .collect();
    routes.extend(second);
    routes
}

pub(super) fn dual_stack(mut up: RibUpdate) -> RibUpdate {
    let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        negotiated_llgr_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![FAMILY, V6];
    *negotiated_llgr_families = vec![FAMILY, V6];
    if !add_path_send_families.is_empty() {
        *add_path_send_families = add_path_limits(vec![FAMILY, V6], 2);
    }
    up
}

/// The tables, what each receiver was sent, and what is left of the restart.
type Ended = (Vec<String>, Vec<[Vec<Prefix>; 2]>, String);

/// The next session of the source, with both families, sends `back`.
fn come_back_with_both(
    manager: &mut RibManager,
    session_id: u64,
    back: Vec<Route>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(SOURCE),
        session_id,
        peer_restart_state: true,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY, V6]),
        peer_enhanced_refresh: true,
        local_llgr_stale_time: 1000,
        peer_llgr_families: long_lived_families(),
    });
    let (tx, rx) = mpsc::channel(4096);
    manager.handle_update(dual_stack(peer_up(
        SOURCE,
        session_id,
        Receives::Winner,
        tx,
    )));
    manager.handle_update(received(SOURCE, session_id, back));
    finish_pages(manager);
    rx
}

/// A source with two families restarts and sends every other row again. With
/// `expired` its wait for End-of-RIB is over by then. `ends` arrive in order.
/// Without any, the source drops again and sends every third row, and then the
/// Long-Lived Stale Time of both families ends.
fn two_families(full: bool, phase: Phase, expired: bool, ends: &[(Afi, Safi)]) -> Ended {
    let source = peer_v4(SOURCE);
    let mut manager = new_manager();
    manager.full_restart_entry = full;
    let mut out = Vec::new();
    for (index, receives) in (0..).zip([Receives::Winner, Receives::AddPath, Receives::ClientBest])
    {
        let (tx, rx) = mpsc::channel(4096);
        manager.handle_update(dual_stack(peer_up(client(index), 1, receives, tx)));
        out.push(rx);
    }
    announce(&mut manager, SOURCE, two_family_rows(SOURCE, 200, 1));
    announce(&mut manager, OTHER, two_family_rows(OTHER, 100, 5));
    let mut end = restart(OTHER, 1, 600, 600);
    let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
        unreachable!()
    };
    *gr_families = vec![FAMILY, V6];
    manager.handle_update(end);
    finish_pages(&mut manager);
    let mut end = llgr_end(SOURCE);
    let RibUpdate::PeerGracefulRestart {
        gr_families,
        restart_time,
        peer_llgr_families,
        llgr_stale_time,
        ..
    } = &mut end
    else {
        unreachable!()
    };
    if phase == Phase::Restart {
        *gr_families = vec![FAMILY, V6];
        *restart_time = 120;
    }
    *peer_llgr_families = long_lived_families();
    *llgr_stale_time = 1000;
    manager.handle_update(end);
    finish_pages(&mut manager);
    let mut to_source = come_back_with_both(&mut manager, 2, two_family_rows(SOURCE, 200, 2));
    if ends.is_empty() {
        let mut end = restart(SOURCE, 2, 120, 360);
        let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
            unreachable!()
        };
        *gr_families = vec![FAMILY, V6];
        manager.handle_update(end);
        finish_pages(&mut manager);
        to_source = come_back_with_both(&mut manager, 3, two_family_rows(SOURCE, 200, 3));
    }
    out.push(to_source);
    if expired {
        manager.sweep_gr_stale(source);
        finish_pages(&mut manager);
        assert!(!manager.gr_peers.contains_key(&source));
    }
    for rx in &mut out {
        sent(rx);
    }
    for &family in ends {
        manager.handle_update(end_of_rib(2, family));
        assert_eq!(manager.paging_retention(), !full);
        finish_pages(&mut manager);
    }
    if ends.is_empty() {
        let due = manager.next_llgr_deadline().unwrap();
        while manager.next_llgr_deadline().is_some() {
            manager.sweep_expired_llgr_stale(due);
            assert_eq!(manager.paging_retention(), !full);
            finish_pages(&mut manager);
        }
        // The rest of the replay starts no other retention.
        assert_eq!(manager.llgr_expired_before_sync[&source].len(), 2);
        assert_eq!(manager.retained_stale_count(source), 0);
    }
    let waiting = |peers: &HashMap<PeerId, HashSet<(Afi, Safi)>>| {
        let named = |families: &HashSet<_>| {
            let names = families.iter().map(|family| format!("{family:?}"));
            names.collect::<BTreeSet<_>>()
        };
        peers.get(&source).map(named)
    };
    let left = format!(
        "{:?} {:?} {} {} {} {} {}",
        waiting(&manager.gr_peers),
        waiting(&manager.llgr_peers),
        manager.llgr_stale_deadlines.for_peer(source).len(),
        manager.gr_stale_timers.contains_key(&source),
        manager.gr_stale_deadlines.get(&source).is_some(),
        manager.llgr_peer_config.contains_key(&source),
        manager.stale_suppliers.contains_key(&source),
    );
    let sent = out.iter_mut().map(sent).collect();
    (tables(&manager), sent, left)
}

/// One family's End-of-RIB leaves the other family's stale routes, timers
/// and deadlines alone, in either order, and from each phase of a restart.
#[tokio::test(start_paused = true)]
async fn each_family_ends_on_its_own_like_the_full_sweep() {
    for phase in [Phase::Restart, Phase::LongLived] {
        for expired in [false, true] {
            for ends in [&[FAMILY][..], &[V6], &[FAMILY, V6], &[V6, FAMILY]] {
                let case = format!("{phase:?} expired={expired} {ends:?}");
                let full = two_families(true, phase, expired, ends);
                let paged = two_families(false, phase, expired, ends);
                let got = |index: usize| full.1[index].iter().any(|rows| !rows.is_empty());
                assert!((0..3).all(got), "{case}");
                // The source gets the backups if its stale rows still won.
                assert_eq!(got(3), phase == Phase::Restart && !expired, "{case}");
                assert_eq!(paged.2, full.2, "{case}");
                assert!(paged.0 == full.0, "tables: {case}");
                assert!(paged.1 == full.1, "sent: {case}");
            }
        }
    }
}

/// The Long-Lived Stale Time of both families ends while the source sends its
/// table for the second time. One family at a time leaves in pages, with the
/// result of the one-turn sweep, and the wait for End-of-RIB goes on.
#[tokio::test(start_paused = true)]
async fn a_stale_time_that_ends_in_a_replay_is_paged_like_the_full_sweep() {
    let full = two_families(true, Phase::LongLived, false, &[]);
    let paged = two_families(false, Phase::LongLived, false, &[]);
    let got = |index: usize| full.1[index].iter().any(|rows| !rows.is_empty());
    assert!((0..3).all(got));
    assert!(full.2.starts_with("Some("), "still waiting: {}", full.2);
    assert_eq!(paged.2, full.2);
    assert!(paged.0 == full.0, "tables");
    assert!(paged.1 == full.1, "sent");
}

/// A Long-Lived Stale Time that ends during a replay when only LLGR-stale
/// paths remain still sweeps them in pages, not in one turn.
#[tokio::test(start_paused = true)]
async fn an_llgr_only_replay_expiry_is_paged() {
    let count = 4096;
    let mut manager = new_manager();
    let _client = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
    let _source = come_back(&mut manager, Phase::LongLived, Vec::new());
    let source = peer_v4(SOURCE);
    assert_eq!(manager.retained_stale_count(source), u64::from(count));
    assert_eq!(manager.llgr_stale_deadlines.for_peer(source).len(), 1);
    let due = manager.next_llgr_deadline().expect("the LLST is armed");
    manager.sweep_expired_llgr_stale(due);
    assert!(
        manager.paging_retention(),
        "the LLGR-only expiry leaves pages behind it"
    );
    assert_eq!(manager.retained_stale_count(source), u64::from(count));
    finish_pages(&mut manager);
    assert_eq!(manager.ribs[&source].len(), 0);
    assert_eq!(manager.retained_stale_count(source), 0);
}

/// Session 1 left the source's rows long-lived stale, and session 2 sent every
/// other one again and dropped. Session 3 sends every fourth. With the time of
/// session 1 over, three of four rows leave.
fn replaying(count: u32, clients: u32) -> (RibManager, Vec<Output>) {
    let mut manager = new_manager();
    let mut out: Vec<_> = (0..clients)
        .map(|index| join(&mut manager, index, Receives::Winner))
        .collect();
    announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
    drop(come_back(
        &mut manager,
        Phase::LongLived,
        every_other(count),
    ));
    manager.handle_update(restart(SOURCE, 2, 120, 360));
    finish_pages(&mut manager);
    let (tx, rx) = mpsc::channel(4096);
    manager.handle_update(peer_up(SOURCE, 3, Receives::Winner, tx));
    let back = rows(SOURCE, count, 200).into_iter().step_by(4).collect();
    manager.handle_update(received(SOURCE, 3, back));
    finish_pages(&mut manager);
    out.push(rx);
    (manager, out)
}

/// No poll selects, stages or deletes more for a larger table or more clients.
/// Mutation-red: without the pages one poll deletes every stale row.
#[tokio::test(start_paused = true)]
async fn a_stale_time_that_ends_in_a_replay_has_bounded_turns() {
    for (count, clients) in [(4096, 8), (4096, 32), (16_384, 8), (16_384, 32)] {
        let (manager, _out) = replaying(count, clients);
        let (tx, mut driven) = Driven::new(manager);
        while TURN.get().joining {
            driven.poll().await;
        }
        (driven.peak, driven.total) = ([0; 3], [0; 3]);
        let left = count as usize / 4;
        assert_eq!(TURN.get().rows, [4 * left, left, 3 * left]);
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut deleted = 0;
        while TURN.get().rows[2] != 0 || TURN.get().paging {
            let before = TURN.get().rows[0];
            deleted = deleted.max(before - driven.poll().await.rows[0]);
        }
        drop(tx);
        let (end, [selected, staged, _], total) = driven.finish().await;
        let case = format!("{count} rows, {clients} clients");
        assert_eq!(total[0], 3 * left, "{case}: nothing else is selected");
        assert!(selected <= PAGE && staged <= 3 * PAGE, "{case}");
        assert!(deleted <= PAGE, "{case}: {deleted} deleted in one poll");
        assert_eq!(end.ribs[&peer_v4(SOURCE)].len(), left, "{case}");
        assert!(end.gr_peers.contains_key(&peer_v4(SOURCE)), "{case}");
        assert_paced_fallbacks_where(&end.metrics, |job| job == SOURCE_JOB, &[]);
    }
}

/// What the source does between two pages applies after the last one.
#[tokio::test(start_paused = true)]
async fn the_replay_goes_on_after_the_pages_of_its_stale_time() {
    const COUNT: u32 = 8192;
    let source = peer_v4(SOURCE);
    let late = received(SOURCE, 3, vec![make_route(prefix(COUNT - 1), SOURCE)]);
    let deleted = RibUpdate::PeerDeleted {
        peer: source,
        label: None,
        keep_series: false,
    };
    for (event, left) in [
        // The last row comes back after all.
        (late, COUNT as usize / 4 + 1),
        (end_of_rib(3, FAMILY), COUNT as usize / 4),
        // RFC 9494 §4.2: nothing outlives a reset after the time has ended.
        (restart(SOURCE, 3, 120, 360), 0),
        (deleted, 0),
    ] {
        let (manager, _out) = replaying(COUNT, 1);
        let (tx, mut driven) = Driven::new(manager);
        while TURN.get().joining {
            driven.poll().await;
        }
        tokio::time::advance(Duration::from_secs(10)).await;
        driven.reach_pages(1).await;
        let waits = matches!(event, RibUpdate::RoutesReceived { .. });
        tx.try_send(event).unwrap();
        drop(tx);
        let (end, ..) = driven.finish().await;
        assert_eq!(end.ribs.get(&source).map_or(0, AdjRibIn::len), left);
        assert_eq!(end.loc_rib.len(), left);
        assert_eq!(end.retained_stale_count(source), 0);
        assert_eq!(end.gr_peers.contains_key(&source), waits, "{left} left");
        assert_eq!(end.llgr_stale_deadlines.for_peer(source), []);
        // Only an unfinished replay still remembers that its time has ended.
        assert_eq!(end.llgr_expired_before_sync.contains_key(&source), waits);
    }
}

/// Long-lived routes of one family, which its own End-of-RIB resolves, cost
/// the End-of-RIB of a family that came back whole nothing.
#[tokio::test(start_paused = true)]
async fn a_family_that_came_back_costs_no_page_beside_a_long_lived_one() {
    const ROWS: u32 = 4096;
    let source = peer_v4(SOURCE);
    for (back, missing) in [(FAMILY, V6), (V6, FAMILY)] {
        let table = |family| -> Vec<Route> {
            if family == FAMILY {
                rows(SOURCE, ROWS, 200)
            } else {
                (0..ROWS).map(|row| v6_row(row, SOURCE, 200)).collect()
            }
        };
        let mut manager = new_manager();
        let mut both = table(back);
        both.extend(table(missing));
        announce(&mut manager, SOURCE, both);
        let mut end = llgr_end(SOURCE);
        let RibUpdate::PeerGracefulRestart {
            peer_llgr_families, ..
        } = &mut end
        else {
            unreachable!()
        };
        *peer_llgr_families = long_lived_families();
        manager.handle_update(end);
        finish_pages(&mut manager);
        let stale = u64::from(ROWS);
        assert_eq!(manager.retained_stale_count(source), 2 * stale);
        let (tx, _rx) = mpsc::channel(4096);
        manager.handle_update(dual_stack(peer_up(SOURCE, 2, Receives::Winner, tx)));
        manager.handle_update(received(SOURCE, 2, table(back)));
        finish_pages(&mut manager);
        assert_eq!(manager.retained_stale_count(source), stale);
        let read = Arc::new(AtomicUsize::new(0));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let read = Arc::clone(&read);
            move |stage| {
                read.fetch_add(usize::from(stage == "gr_page"), Ordering::Relaxed);
            }
        }));
        manager.handle_update(end_of_rib(2, back));
        finish_pages(&mut manager);
        assert_eq!(read.load(Ordering::Relaxed), 0, "rows read for {back:?}");
        assert_eq!(manager.retained_stale_count(source), stale);
        manager.handle_update(end_of_rib(2, missing));
        finish_pages(&mut manager);
        assert!(read.load(Ordering::Relaxed) >= ROWS as usize, "{missing:?}");
        assert_eq!(manager.retained_stale_count(source), 0);
        assert_eq!(manager.ribs[&source].len(), ROWS as usize);
        assert!(!manager.in_graceful_restart(source));
    }
}

type Output = mpsc::Receiver<OutboundRouteUpdate>;

/// A large table with every other row missing, and what one client and the
/// source are sent.
fn half_back(count: u32) -> (RibManager, [Output; 2]) {
    let mut manager = new_manager();
    let mut out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
    let source = come_back(&mut manager, Phase::Restart, every_other(count));
    sent(&mut out);
    (manager, [out, source])
}

/// Another source's UPDATE runs between two pages, unless it has a prefix of
/// the source, whether that came back or not.
#[tokio::test(start_paused = true)]
async fn an_update_runs_between_end_of_rib_pages_unless_it_shares_a_prefix() {
    for shared in [None, Some(0), Some(1), Some(8190), Some(8191)] {
        FOLLOWED.set(shared.unwrap_or(0));
        let (mut manager, _out) = half_back(8192);
        for other in [OTHER, THIRD] {
            register_test_peer(&mut manager, peer_v4(other), 1);
        }
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(end_of_rib(2, FAMILY)).unwrap();
        driven.reach_pages(2).await;
        for row in shared.into_iter().chain([60_000]) {
            let route = make_route(prefix(row), OTHER);
            tx.try_send(received(OTHER, 1, vec![route])).unwrap();
        }
        let route = make_route(prefix(60_001), THIRD);
        tx.try_send(received(THIRD, 1, vec![route])).unwrap();
        drop(tx);
        let (mut ran, mut third_ran) = (false, false);
        while driven.end.is_none() {
            let turn = driven.poll().await;
            ran |= turn.paging && turn.unrelated;
            third_ran |= turn.paging && turn.third > 0;
            assert!(!(turn.paging && turn.followed), "{shared:?}");
        }
        assert_eq!(ran, shared.is_none(), "{shared:?}");
        assert!(third_ran, "{shared:?}");
        let end = driven.end.unwrap();
        assert_eq!(end.ribs[&peer_v4(SOURCE)].len(), 4096);
        let winner = |row| end.loc_rib.get(&Prefix::V4(prefix(row)));
        assert!(shared.is_none_or(|row| winner(row).is_some()));
    }
}

/// The source is still being sent its first table when its End-of-RIB comes.
/// It ends with every other peer's winner, and one marker after them.
#[tokio::test(start_paused = true)]
async fn a_source_in_its_first_table_ends_with_every_backup() {
    const COUNT: u32 = 16_384;
    for receives in [Receives::Winner, Receives::ClientBest] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, receives);
        announce(&mut manager, SOURCE, rows(SOURCE, COUNT, 200));
        let backups = rows(OTHER, COUNT, 100).into_iter().skip(1).step_by(4);
        announce(&mut manager, OTHER, backups.collect());
        manager.handle_update(restart(OTHER, 1, 600, 600));
        finish_pages(&mut manager);
        let mut source = come_back(&mut manager, Phase::Restart, every_other(COUNT));
        let (tx, mut driven) = Driven::new(manager);
        assert!(TURN.get().joining, "the first table is still on its way");
        tx.try_send(end_of_rib(2, FAMILY)).unwrap();
        driven.reach_pages(1).await;
        assert!(TURN.get().joining, "the pages began before it was done");
        let (mut held, mut markers) = (BTreeSet::new(), 0);
        while TURN.get().paging || TURN.get().joining {
            driven.poll().await;
            while let Ok(update) = source.try_recv().map(delivered) {
                let own = Some(peer_v4(SOURCE)) == update.announce_source_exclusion;
                for route in update.announce.iter() {
                    assert!(own || route.peer != peer_v4(SOURCE), "sent its own route");
                    if route.peer != peer_v4(SOURCE) {
                        held.insert(route.prefix);
                    }
                }
                for (gone, _) in update.unicast_withdrawals() {
                    held.remove(gone);
                }
                markers += update.end_of_rib.len();
            }
        }
        let backed: BTreeSet<_> = prefixes((1..COUNT).step_by(4)).into_iter().collect();
        assert!(held == backed, "{receives:?}: {} held", held.len());
        assert_eq!(markers, 1, "{receives:?}");
        drop(tx);
        driven.finish().await;
    }
}

/// A queue that never runs empty does not hold the pages back.
#[tokio::test(start_paused = true)]
async fn sustained_updates_do_not_hold_end_of_rib_back() {
    let mut taken = Vec::new();
    for busy in [false, true] {
        let (mut manager, _out) = half_back(16_384);
        register_test_peer(&mut manager, peer_v4(OTHER), 1);
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(end_of_rib(2, FAMILY)).unwrap();
        driven.reach_pages(0).await;
        let first = driven.polls;
        let mut accepted = 0;
        while TURN.get().paging {
            let update = |accepted: u32| {
                let route = make_route(prefix(20_000 + accepted % 1000), OTHER);
                received(OTHER, 1, vec![route])
            };
            while busy && tx.try_send(update(accepted)).is_ok() {
                accepted += 1;
            }
            driven.poll().await;
        }
        taken.push(driven.polls - first);
        assert_eq!(accepted > 64, busy, "updates run between the pages");
        drop(tx);
        driven.finish().await;
    }
    assert!(taken[1] <= 8 * taken[0], "polls [idle, busy]: {taken:?}");
}

/// Reads of the family wait for the last page, and then no route is stale.
/// The source's other family is not held.
#[tokio::test(start_paused = true)]
async fn a_read_never_sees_part_of_an_end_of_rib() {
    let (mut manager, _out) = half_back(8192);
    let (queries, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let v6 = v6_row(0, SOURCE, 100);
    let prefix = v6.prefix;
    manager.handle_update(received(SOURCE, 2, vec![v6]));
    drain_route_chunks(&mut manager);
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(end_of_rib(2, FAMILY)).unwrap();
    driven.reach_pages(1).await;
    let (reply, mut other) = oneshot::channel();
    queries
        .try_send(RibUpdate::LookupBestPath { prefix, reply })
        .unwrap();
    let (reply, mut list) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_mins(1),
            reply,
        })
        .unwrap();
    let mut early = false;
    while driven.poll().await.paging {
        // Reads are offered by the clock.
        tokio::time::advance(Duration::from_millis(5)).await;
        early |= other.try_recv().is_ok();
        assert!(list.try_recv().is_err());
    }
    assert!(early, "an IPv6 lookup waited for an IPv4 End-of-RIB");
    let listed = loop {
        driven.poll().await;
        if let Ok(listed) = list.try_recv() {
            break listed;
        }
    };
    assert_eq!(listed.len(), 4097);
    assert!(listed.iter().all(|route| !route.is_stale));
    drop((tx, queries));
    driven.finish().await;
}

/// Timers that fall due between two pages wait for the last one. The
/// source's own then has nothing left to end, and another peer's runs.
#[tokio::test(start_paused = true)]
async fn timers_due_between_end_of_rib_pages_run_after_the_last() {
    for phase in [Phase::Restart, Phase::LongLived] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        announce(&mut manager, SOURCE, rows(SOURCE, 8192, 200));
        announce(&mut manager, THIRD, vec![make_route(prefix(60_000), THIRD)]);
        manager.handle_update(restart(THIRD, 1, 30, 360));
        let _source = come_back(&mut manager, phase, every_other(8192));
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(end_of_rib(2, FAMILY)).unwrap();
        driven.reach_pages(1).await;
        tokio::time::advance(Duration::from_secs(400)).await;
        while driven.poll().await.paging {
            assert!(TURN.get().unrelated, "another peer expired between pages");
        }
        while TURN.get().unrelated {
            driven.poll().await;
        }
        drop(tx);
        let (end, ..) = driven.finish().await;
        assert_eq!(end.ribs[&peer_v4(SOURCE)].len(), 4096, "{phase:?}");
        assert!((0..8192).all(|row| {
            let winner = end.loc_rib.get(&Prefix::V4(prefix(row)));
            winner.is_some() == (row % 2 == 0)
        }));
        assert!(!end.in_graceful_restart(peer_v4(SOURCE)));
    }
}

fn restart_helper(session_id: u64, address: Ipv4Addr) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(address),
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(ipv4_sendable()),
        peer_enhanced_refresh: true,
        local_llgr_stale_time: 0,
        peer_llgr_families: Vec::new(),
    }
}

/// A client whose End-of-RIB waited for the source's gets it once, after the
/// last withdrawal.
#[tokio::test(start_paused = true)]
async fn a_client_marker_waits_for_the_last_page() {
    let start = tokio::time::Instant::now();
    let awaited = crate::manager::SelectionDeferralWaiterConfig {
        peer: peer_v4(SOURCE).into(),
        families: vec![FAMILY],
    };
    let mut manager =
        new_manager().with_eor_source_wait([awaited], start, start + Duration::from_mins(10));
    manager.handle_update(restart_helper(1, client(0)));
    let mut out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, 8192, 200));
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    finish_pages(&mut manager);
    manager.handle_update(restart_helper(2, SOURCE));
    let (tx, _source) = mpsc::channel(4096);
    manager.handle_update(peer_up(SOURCE, 2, Receives::Winner, tx));
    manager.handle_update(received(SOURCE, 2, every_other(8192)));
    drain_route_chunks(&mut manager);
    let mut gone = 0;
    let mut markers = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut markers = 0;
        while let Ok(update) = rx.try_recv().map(delivered) {
            gone += update.unicast_withdrawals().count();
            markers += update.end_of_rib.len();
        }
        (markers, gone)
    };
    assert_eq!(markers(&mut out), (0, 0), "held for the source");
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(end_of_rib(2, FAMILY)).unwrap();
    driven.reach_pages(0).await;
    while driven.poll().await.paging {
        assert_eq!(markers(&mut out).0, 0, "sent between two pages");
    }
    drop(tx);
    driven.finish().await;
    assert_eq!(markers(&mut out), (1, 4096));
}

/// End-of-RIB after a restart of `manager`'s source is paged, or `cause`
/// keeps both in one turn and each is counted.
fn check_end(name: &str, mut manager: RibManager, cause: Option<&str>) {
    let count = manager.ribs[&peer_v4(SOURCE)].unicast_lens()[0];
    let back = every_other(u32::try_from(count).unwrap());
    let left = back.len();
    let _source = come_back(&mut manager, Phase::Restart, back);
    manager.handle_update(end_of_rib(2, FAMILY));
    let paged = cause.is_none() && count > PAGE;
    assert_eq!(manager.paging_retention(), paged, "{name}");
    finish_pages(&mut manager);
    assert_eq!(manager.retained_stale_count(peer_v4(SOURCE)), 0, "{name}");
    let held = manager.ribs[&peer_v4(SOURCE)].unicast_lens()[0];
    assert_eq!(held, left, "{name}");
    // A selection hold keeps only the End-of-RIB in one turn.
    let turns = if cause == Some("selection_release") {
        1.0
    } else {
        2.0
    };
    let counted: Vec<_> = (cause.map(|cause| (SOURCE_JOB, cause, turns)))
        .into_iter()
        .collect();
    assert_paced_fallbacks(&manager.metrics, &counted);
}

#[tokio::test(start_paused = true)]
async fn a_large_end_of_rib_in_one_turn_is_counted_once() {
    check_end("one page", holding(new_manager(), LARGE - 1), None);
    check_end("pages", holding(new_manager(), LARGE), None);
    let shape = Some("ineligible_shape");
    let validation = new_manager().with_flowspec_validation(65_000);
    check_end("validation", holding(validation, LARGE), shape);
    let definitions = crate::ConditionalAdvertisementSet {
        definitions: vec![conditional_advertisement::absent_if(Duration::from_secs(1))],
        attachments: BTreeMap::new(),
    };
    let conditional = new_manager().with_conditional_advertisements(definitions);
    check_end("conditional", holding(conditional, LARGE), shape);
    let held = selection_deferral_dirty_rtbh::manager_with_dormant_waiter();
    let cause = Some("selection_release");
    check_end("selection hold", holding(held, LARGE), cause);
}

/// The queue keeps an End-of-RIB behind a live job, so this calls the handler
/// while another peer's is at work.
#[tokio::test(start_paused = true)]
async fn an_end_of_rib_that_finds_a_job_ends_in_one_turn() {
    let (mut manager, _out) = half_back(LARGE);
    announce(&mut manager, OTHER, rows(OTHER, LARGE, 50));
    manager.handle_update(restart(OTHER, 1, 120, 360));
    assert!(manager.paging_retention());
    manager.handle_update(end_of_rib(2, FAMILY));
    assert_paced_fallbacks(&manager.metrics, &[(SOURCE_JOB, "slot_busy", 1.0)]);
    assert_eq!(manager.retained_stale_count(peer_v4(SOURCE)), 0);
    finish_pages(&mut manager);
    let stale = manager.retained_stale_count(peer_v4(OTHER));
    assert_eq!(stale, u64::from(LARGE));
}

const FAMILIES: [(Afi, Safi); 4] = [
    FAMILY,
    V6,
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::L2Vpn, Safi::Evpn),
];

fn four_tables(manager: &mut RibManager, address: Ipv4Addr, session: u64, count: u8) {
    let preference = if address == SOURCE { 200 } else { 100 };
    register_test_peer(manager, peer_v4(address), session);
    let unicast = (0..u32::from(count))
        .flat_map(|row| {
            [
                make_route_with_lp(prefix(row), address, preference),
                v6_row(row, address, preference),
            ]
        })
        .collect();
    let mut update = received(address, session, unicast);
    let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
        unreachable!()
    };
    for row in 0..count {
        // Same IMET key, two candidate paths.
        let mut route = make_evpn_imet(SOURCE, u32::from(row));
        route.peer = peer_v4(address);
        route.peer_router_id = address;
        route.next_hop = address.into();
        route.attributes = AttrSet::new(vec![PathAttribute::LocalPref(preference)]);
        evpn_announced.push(route);
    }
    manager.handle_update(update);
    finish_pages(manager);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(address),
        session_id: session,
        announced: (0..count)
            .map(|row| make_vpn_rib_route(address, row, 100, preference))
            .collect(),
        withdrawn: vec![],
    });
    finish_pages(manager);
}

fn client_rows(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, expected: PeerId) -> [usize; 3] {
    let mut counts = [0; 3];
    while let Ok(batch) = rx.try_recv().map(delivered) {
        assert!(batch.unicast_withdrawals().next().is_none());
        assert!(batch.vpn_withdraw.is_empty() && batch.evpn_withdraw.is_empty());
        assert!(batch.announce.iter().all(|r| r.peer == expected));
        assert!(batch.vpn_announce.iter().all(|r| r.peer == expected));
        assert!(batch.evpn_announce.iter().all(|r| r.peer == expected));
        counts[0] += batch.announce.len();
        counts[1] += batch.vpn_announce.len();
        counts[2] += batch.evpn_announce.len();
    }
    counts
}

/// Clients 0 and 1 share a table. The export policy of client 2 needs its own.
fn four_family_client(manager: &mut RibManager, index: u32) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(client(index));
    let (tx, rx) = mpsc::channel(64);
    let mut up = peer_up(client(index), 1, Receives::Winner, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        route_reflector_client,
        is_ebgp,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = FAMILIES.to_vec();
    *route_reflector_client = true;
    *is_ebgp = false;
    let private = index == 2;
    *export_policy = private.then(super::super::super::update_groups::peer_context_chain);
    manager.handle_update(up);
    assert_eq!(manager.grouped_member_of(peer).is_none(), private);
    rx
}

/// Count actual output to established clients, not only the final table: two
/// clients that share a table and one with its own get the same rows.
#[tokio::test(start_paused = true)]
async fn only_missing_paths_switch_at_end_of_rib_or_restart_expiry() {
    for long in [false, true] {
        for back in [2, 1, 0] {
            let mut manager = new_manager();
            manager.cluster_id = Some(Ipv4Addr::new(192, 0, 2, 254));
            let mut out: Vec<_> = (0..3)
                .map(|index| four_family_client(&mut manager, index))
                .collect();
            four_tables(&mut manager, SOURCE, 1, 2);
            four_tables(&mut manager, OTHER, 1, 2);
            let source = peer_v4(SOURCE);
            for rx in &mut out {
                assert_eq!(client_rows(rx, source), [4, 2, 2]);
            }
            let mut end = restart(SOURCE, 1, 60, 360);
            let RibUpdate::PeerGracefulRestart {
                gr_families,
                peer_llgr_capable,
                peer_llgr_families,
                llgr_stale_time,
                ..
            } = &mut end
            else {
                unreachable!()
            };
            *gr_families = FAMILIES.to_vec();
            if long {
                *peer_llgr_capable = true;
                *llgr_stale_time = 300;
                *peer_llgr_families = FAMILIES
                    .map(|(afi, safi)| rustbgpd_wire::LlgrFamily {
                        afi,
                        safi,
                        forwarding_preserved: true,
                        stale_time: 300,
                    })
                    .into();
            }
            manager.handle_update(end);
            finish_pages(&mut manager);
            assert_eq!(manager.retained_stale_count(source), 8);
            assert!(out.iter().all(mpsc::Receiver::is_empty));
            if back == 0 {
                manager.sweep_gr_stale(source);
            } else {
                four_tables(&mut manager, SOURCE, 2, back);
                assert!(out.iter().all(mpsc::Receiver::is_empty));
                for family in FAMILIES {
                    manager.handle_update(end_of_rib(2, family));
                    finish_pages(&mut manager);
                }
            }
            finish_pages(&mut manager);
            let missing = usize::from(2 - back);
            for (index, rx) in out.iter_mut().enumerate() {
                assert_eq!(
                    client_rows(rx, peer_v4(OTHER)),
                    [2 * missing, missing, missing],
                    "LLGR={long} back={back} client={index}"
                );
            }
            assert_eq!(
                manager.retained_stale_count(source),
                if long && back == 0 { 8 } else { 0 }
            );
            for row in 0..2 {
                let expected = peer_v4(if row < back { SOURCE } else { OTHER });
                let v4 = best(&manager, u32::from(row));
                let v6 = manager
                    .loc_rib
                    .get(&v6_row(u32::from(row), SOURCE, 200).prefix)
                    .unwrap();
                let vpn = manager
                    .loc_rib
                    .get_vpn(&make_vpn_rib_route(SOURCE, row, 100, 200).nlri.key())
                    .unwrap();
                let evpn = manager
                    .loc_rib
                    .get_evpn(&make_evpn_imet(SOURCE, u32::from(row)).key())
                    .unwrap();
                assert_eq!([v4.peer, v6.peer, vpn.peer, evpn.peer], [expected; 4]);
                assert!(!v4.is_stale && !v6.is_stale && !vpn.is_stale && !evpn.is_stale);
            }
        }
    }
}

/// The end of a long-lived time in a replay takes one turn where the pages
/// cannot run. The result is the same and the cause is counted once.
#[tokio::test(start_paused = true)]
async fn a_stale_time_that_ends_in_a_replay_in_one_turn_is_counted_once() {
    const COUNT: u32 = LARGE + 3;
    const CAUSES: [&str; 3] = ["ineligible_shape", "selection_release", "slot_busy"];
    let source = peer_v4(SOURCE);
    let counted = |m: &RibManager| {
        CAUSES.map(|cause| {
            let labels = [("job", SOURCE_JOB), ("cause", cause)];
            counter_metric_value(&m.metrics, "bgp_rib_paced_fallback_total", &labels)
        })
    };
    for name in ["pages", "validation", "conditional", "hold", "busy"] {
        let (manager, added) = match name {
            "validation" => {
                let manager = new_manager().with_flowspec_validation(65_000);
                (manager, [1.0, 0.0, 0.0])
            }
            "conditional" => {
                let absent = conditional_advertisement::absent_if(Duration::from_secs(1));
                let definitions = crate::ConditionalAdvertisementSet {
                    definitions: vec![absent],
                    attachments: BTreeMap::new(),
                };
                let manager = new_manager().with_conditional_advertisements(definitions);
                (manager, [1.0, 0.0, 0.0])
            }
            "hold" => {
                let manager = selection_deferral_dirty_rtbh::manager_with_dormant_waiter();
                (manager, [0.0, 1.0, 0.0])
            }
            "busy" => (new_manager(), [0.0, 0.0, 1.0]),
            _ => (new_manager(), [0.0; 3]),
        };
        let mut manager = holding(manager, COUNT);
        let back = every_other(COUNT);
        drop(come_back(&mut manager, Phase::LongLived, back));
        manager.handle_update(restart(SOURCE, 2, 120, 360));
        finish_pages(&mut manager);
        let (tx, _rx) = mpsc::channel(4096);
        manager.handle_update(peer_up(SOURCE, 3, Receives::Winner, tx));
        let back = rows(SOURCE, COUNT, 200).into_iter().step_by(4).collect();
        manager.handle_update(received(SOURCE, 3, back));
        finish_pages(&mut manager);
        if name == "busy" {
            announce(&mut manager, OTHER, rows(OTHER, LARGE, 50));
            manager.handle_update(restart(OTHER, 1, 120, 360));
            assert!(manager.paging_retention());
        }
        let before = counted(&manager);
        let due = manager.next_llgr_deadline().unwrap();
        manager.sweep_expired_llgr_stale(due);
        let paging = matches!(name, "pages" | "busy");
        assert_eq!(manager.paging_retention(), paging, "{name}");
        let after = counted(&manager);
        assert_eq!([0, 1, 2].map(|i| after[i] - before[i]), added, "{name}");
        finish_pages(&mut manager);
        assert_eq!(manager.ribs[&source].len(), COUNT as usize / 4, "{name}");
        assert_eq!(manager.retained_stale_count(source), 0, "{name}");
        assert!(manager.gr_peers.contains_key(&source), "{name}");
    }
}
