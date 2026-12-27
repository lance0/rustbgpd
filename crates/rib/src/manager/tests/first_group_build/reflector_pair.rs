//! The second route reflector of a pair: an iBGP neighbor that is not a
//! client gets the routes of clients and none of other non-clients.
use std::collections::BTreeSet;

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::route::{FlowSpecKey, RouteOrigin};

const V4: [(Afi, Safi); 1] = [DUAL[0]];

pub(super) fn registration(
    peer: PeerId,
    session: u64,
    client: bool,
    families: &[(Afi, Safi)],
    out: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    let mut up = test_peer_up(peer, session, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = client;
    families.clone_into(sendable_families);
    up
}

/// Bring a source up. A second session follows a graceful restart, which
/// keeps the routes of the first.
fn source_up(manager: &mut RibManager, source: Ipv4Addr, session: u64, client: bool) {
    let peer = peer_v4(source);
    let kept = manager.ribs.get(&peer).map_or(0, AdjRibIn::len);
    if session > 1 {
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer,
            session_id: session - 1,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: V4.to_vec(),
            // Stale routes outlast a second restart too.
            peer_notification_gr: true,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        drain_source_departure(manager);
    }
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: session,
        peer_restart_state: session > 1,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(V4.to_vec()),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    manager.handle_update(registration(peer, session, client, &[], mpsc::channel(8).0));
    assert_eq!(manager.ribs.get(&peer).map_or(0, AdjRibIn::len), kept);
}

/// Each source's routes, by session.
pub(super) type Routes = [(Ipv4Addr, u64, bool, Vec<Prefix>); 2];

fn learned(source: Ipv4Addr, prefixes: &[Prefix]) -> Vec<Route> {
    let own = |&prefix| {
        let mut row = route(prefix, source, 100);
        row.origin_type = RouteOrigin::Ibgp;
        row
    };
    prefixes.iter().map(own).collect()
}

/// A reflector that pages every table, or none.
pub(super) fn reflector(routes: &Routes, paged: bool) -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(32);
    let cluster = Some(Ipv4Addr::new(198, 51, 100, 254));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new());
    super::super::distribution_window::untimed_window(&mut manager);
    let from = if paged { 1 } else { usize::MAX };
    manager.first_group_build_min_routes = from;
    manager.initial_member_replays.min_routes = Some(from);
    for (source, session, client, prefixes) in routes {
        source_up(&mut manager, *source, *session, *client);
        let rows = learned(*source, prefixes);
        manager.handle_update(test_session_routes_received(
            peer_v4(*source),
            *session,
            rows,
        ));
        drain_route_chunks(&mut manager);
    }
    (manager, tx)
}

/// A client's odd rows and a non-client's even rows.
pub(super) fn halves(rows: u16) -> Routes {
    let of = |rest| {
        (0..rows)
            .filter(|n| n % 2 == rest)
            .map(|n| prefixes(n)[0])
            .collect()
    };
    [(SOURCE, 1, true, of(1)), (OTHER, 1, false, of(0))]
}

#[derive(Default)]
pub(super) struct Pair {
    pub(super) table: BTreeSet<Prefix>,
    pub(super) rules: HashMap<FlowSpecKey, Option<u32>>,
    pub(super) ends: Vec<(Afi, Safi)>,
    /// Its routes and rules when the last family ended.
    pub(super) at_end: (usize, usize),
}

impl Pair {
    /// Returns the rows read.
    pub(super) fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> usize {
        let mut rows = 0;
        while let Ok(update) = rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                self.table.remove(prefix);
                rows += 1;
            }
            for row in update.announce.iter() {
                self.table.insert(row.prefix);
                rows += 1;
            }
            for key in &update.flowspec_withdraw {
                self.rules.remove(key);
                rows += 1;
            }
            for rule in &update.flowspec_announce {
                self.rules
                    .insert(rule.selection_key(), rule.local_pref_attr());
                rows += 1;
            }
            if !update.end_of_rib.is_empty() {
                self.ends.extend(update.end_of_rib);
                self.at_end = (self.table.len(), self.rules.len());
            }
        }
        rows
    }
}

fn pair_up(
    manager: &mut RibManager,
    n: u8,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, rx) = mpsc::channel(capacity);
    manager.handle_update(registration(receiver(n), 1, false, &V4, out));
    rx
}

/// Table rows and buckets that builds, replays and resyncs read so far.
fn rows_read() -> usize {
    let work = super::policy_work::snapshot();
    let of = |stage: &str| work.get(stage).copied().unwrap_or(0);
    of(crate::manager::GROUP_TABLE_BUILD_ROW)
        + of("first_group_discovery")
        + of("first_group_repairs")
        + of("initial_member_replay_visits")
}

/// Tables that one turn read or sent whole.
pub(super) fn whole_tables(manager: &RibManager) -> usize {
    let work = super::policy_work::snapshot();
    let of = |stage: &str| work.get(stage).copied().unwrap_or(0);
    manager.adj_rib_out_commit_stats.resync_builds
        + of("initial_table_turns")
        + of("synchronous_group_builds")
}

/// Run turns until every pair holds a table and nothing is owed. Returns the
/// most rows that one turn read, and that it sent.
pub(super) fn drive(
    manager: &mut RibManager,
    pairs: &mut [(Pair, mpsc::Receiver<OutboundRouteUpdate>)],
) -> (usize, usize) {
    let mut peak = (0, 0);
    for _ in 0..200_000 {
        let before = rows_read();
        manager.wake_initial_member_replay();
        let working = !manager.pending_initial_registrations.is_empty()
            || manager.first_group_build.is_some()
            || manager.initial_member_replays.runnable()
            || manager.initial_member_replays.parked();
        if working {
            manager.advance_pending_initial_registration();
        } else {
            manager.resync_dirty_peers_bounded();
        }
        let sent = pairs.iter_mut().map(|(pair, rx)| pair.read(rx)).sum();
        if !working && !manager.resync_timer_pending() && !manager.marker_retry_pending() {
            return peak;
        }
        peak = (peak.0.max(rows_read() - before), peak.1.max(sent));
    }
    panic!("the pairs never settled");
}

#[test]
fn a_reflector_pair_gets_its_table_and_its_resync_one_page_per_turn() {
    for pages in [8, 32] {
        for members in [8, 32] {
            let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
            let (mut manager, _tx) = reflector(&halves(rows), true);
            let mut pairs: Vec<_> = (1..=members)
                .map(|n| (Pair::default(), pair_up(&mut manager, n, 64)))
                .collect();
            let whole = whole_tables(&manager);
            let join = drive(&mut manager, &mut pairs);
            for n in 1..=members {
                manager.mark_outbound_dirty(receiver(n));
            }
            let resync = drive(&mut manager, &mut pairs);
            eprintln!("pages={pages} members={members}: join {join:?}, resync {resync:?}");
            for (read, sent) in [join, resync] {
                assert!(read <= REGISTRATION_PAGE_SIZE, "read {read} rows");
                assert!(sent <= REGISTRATION_PAGE_SIZE, "sent {sent} rows");
            }
            for (pair, _) in &pairs {
                assert_eq!(pair.table.len(), usize::from(rows) / 2);
                assert_eq!(pair.ends, V4);
            }
            assert_eq!(whole_tables(&manager), whole);
            assert_paced_fallbacks(&manager.metrics, &[]);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum During {
    Build,
    Join,
    Resync,
}

/// Take turns until one of them has read a page of an unfinished table. A
/// build that has to start again reads its first page once more.
pub(super) fn behind_a_page(manager: &mut RibManager, during: During) {
    for _ in 0..64 {
        let before = rows_read();
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        if during != During::Build {
            assert!(manager.is_initial_member_replay(receiver(2)));
            return;
        }
        assert!(!manager.pending_initial_registrations.is_empty());
        if rows_read() > before {
            return;
        }
    }
    panic!("no page was read");
}

/// The table of a pair that joins once everything has its final state, in one
/// step.
fn one_step(routes: &Routes) -> BTreeSet<Prefix> {
    let (mut manager, _tx) = reflector(routes, false);
    let mut pair = [(Pair::default(), pair_up(&mut manager, 1, 4096))];
    drive(&mut manager, &mut pair);
    assert_eq!(pair[0].0.ends, V4);
    std::mem::take(&mut pair[0].0.table)
}

// A source becomes a client, or stops being one, behind the first page. Its
// routes do not change, so only the new role tells the pages about them.
#[test]
fn a_source_that_changes_its_role_between_pages_leaves_a_new_sessions_table() {
    let rows = 4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    for during in [During::Build, During::Join, During::Resync] {
        for changing in [0, 1] {
            for changes in [1, 4] {
                let context = format!("{during:?}, source {changing}, {changes} changes");
                let mut routes = halves(rows);
                let (mut manager, _tx) = reflector(&routes, true);
                let mut pairs = vec![(Pair::default(), pair_up(&mut manager, 1, 64))];
                if during != During::Build {
                    drive(&mut manager, &mut pairs);
                    // One envelope of room keeps the table open.
                    pairs.push((Pair::default(), pair_up(&mut manager, 2, 1)));
                }
                if during == During::Resync {
                    drive(&mut manager, &mut pairs);
                    manager.mark_outbound_dirty(receiver(2));
                    manager.resync_dirty_peers_bounded();
                }
                for _ in 0..changes {
                    behind_a_page(&mut manager, during);
                    let (source, session, client, _) = &mut routes[changing];
                    *session += 1;
                    *client = !*client;
                    source_up(&mut manager, *source, *session, *client);
                    for (pair, rx) in &mut pairs {
                        pair.read(rx);
                    }
                }
                let whole = whole_tables(&manager);
                drive(&mut manager, &mut pairs);
                // The fourth restart of a build is the last.
                let one_turn = during == During::Build && changes == 4;
                assert_eq!(whole_tables(&manager) > whole, one_turn, "{context}");
                let want = one_step(&routes);
                for (index, (pair, _)) in pairs.iter().enumerate() {
                    assert_eq!(pair.table, want, "{context}: pair {index}");
                    assert_eq!(pair.ends, V4, "{context}: pair {index}");
                }
                // A replay or a resync reads its table again.
                let expected = match during {
                    During::Build => ("first_group_build", "source_changed"),
                    During::Join => ("initial_replay", "already_dirty"),
                    During::Resync => ("grouped_resync", "already_dirty"),
                };
                assert_paced_fallbacks(
                    &manager.metrics,
                    &[(expected.0, expected.1, changes.into())],
                );
            }
        }
    }
}

// The neighbor's own flag comes with its session, so a change of it ends the
// build or the join that the old session had.
#[test]
fn a_neighbor_that_returns_with_the_other_role_gets_the_table_of_that_role() {
    let rows = 4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    for during in [During::Build, During::Join] {
        for client in [true, false] {
            let context = format!("{during:?}, returns as a client: {client}");
            let (mut manager, _tx) = reflector(&halves(rows), true);
            let up = |manager: &mut RibManager, n: u8, session, client, capacity| {
                let (out, rx) = mpsc::channel(capacity);
                manager.handle_update(registration(receiver(n), session, client, &V4, out));
                (Pair::default(), rx)
            };
            let mut others = Vec::new();
            if during == During::Join {
                others.push(up(&mut manager, 1, 1, !client, 64));
                drive(&mut manager, &mut others);
            }
            let old = up(&mut manager, 2, 1, !client, 1);
            behind_a_page(&mut manager, during);
            let mut returned = [up(&mut manager, 2, 2, client, 64)];
            drop(old);
            drive(&mut manager, &mut returned);
            // A client gets every route, a non-client those of clients.
            let want = usize::from(if client { rows } else { rows / 2 });
            assert_eq!(returned[0].0.table.len(), want, "{context}");
            assert_eq!(returned[0].0.ends, V4, "{context}");
        }
    }
}

// A source that changes its role every few turns, for as long as it takes.
#[test]
fn steady_role_changes_do_not_keep_a_neighbor_waiting() {
    // The last tick of `drive` can enroll a resync, so drive again.
    let settle = |manager: &mut RibManager, pairs: &mut Vec<_>| {
        for _ in 0..3 {
            drive(manager, pairs);
        }
    };
    let rows = 16 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    for during in [During::Build, During::Join, During::Resync] {
        for period in [1, 2, 3, 5] {
            let context = format!("{during:?}, every {period} turns");
            let mut routes = halves(rows);
            let (mut manager, _tx) = reflector(&routes, true);
            let mut pairs = vec![(Pair::default(), pair_up(&mut manager, 1, 4096))];
            if during != During::Build {
                settle(&mut manager, &mut pairs);
                pairs.push((Pair::default(), pair_up(&mut manager, 2, 4096)));
            }
            if during == During::Resync {
                settle(&mut manager, &mut pairs);
                manager.mark_outbound_dirty(receiver(2));
                manager.resync_dirty_peers_bounded();
                assert!(manager.is_member_reconcile(receiver(2)), "{context}");
            }
            let mut changes = 0;
            while match during {
                During::Resync => manager.is_member_reconcile(receiver(2)),
                _ => pairs.last().unwrap().0.ends.is_empty(),
            } {
                assert!(changes < 40, "{context}");
                for _ in 0..period {
                    manager.wake_initial_member_replay();
                    manager.advance_pending_initial_registration();
                }
                let (source, session, client, _) = &mut routes[0];
                *session += 1;
                *client = !*client;
                source_up(&mut manager, *source, *session, *client);
                changes += 1;
                for (pair, rx) in &mut pairs {
                    pair.read(rx);
                }
            }
            settle(&mut manager, &mut pairs);
            let want = one_step(&routes);
            for (pair, _) in &pairs {
                assert_eq!(pair.table, want, "{context}");
            }
        }
    }
}
