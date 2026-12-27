//! Resends that wait for the end of a collision release: each of its last
//! turns records what one group member was sent, and anything can arrive
//! between two of them.

use super::orr_and_held_first_table::{
    CLUSTER_ID, LATE_WAITER, PageSizeGuard, Reader, SRC_X, V4, V6, V6_WAITER, ibgp_route,
    install_limits_of, orr_nh_x, received, register_rr_source, rr_client_peer_up, v4_prefix,
    v6_prefix, waiter_up,
};
use super::own_policy_first_table::run_jobs;
use super::*;
use rustbgpd_policy::PolicyChain;

const ROUTES: usize = 24;

struct Fleet {
    m: RibManager,
    clients: Vec<PeerId>,
    outputs: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    readers: Vec<Reader>,
}

impl Fleet {
    /// Members of one group during a hold of IPv4, with the IPv6 table.
    fn new(clients: u8, limited: bool) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let waiter = |addr| SelectionDeferralWaiterConfig {
            peer: peer_v4(addr).into(),
            families: vec![V4],
        };
        let metrics = BgpMetrics::new();
        let mut m = RibManager::new(rx, dummy_query_rx(), None, Some(CLUSTER_ID), metrics)
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: vec![waiter(V6_WAITER), waiter(LATE_WAITER)],
            });
        m.flush_poll_budget = Duration::ZERO;
        register_rr_source(&mut m, SRC_X, 1);
        waiter_up(&mut m, V6_WAITER, 1, V4);
        let mut fleet = Self {
            m,
            clients: Vec::new(),
            outputs: Vec::new(),
            readers: Vec::new(),
        };
        let all = (0..ROUTES).flat_map(|i| [v4_prefix(i), v6_prefix(i)]);
        fleet.receive(all.collect(), Vec::new());
        for i in 1..=clients {
            let addr = Ipv4Addr::new(10, 212, 0, i);
            let (tx, rx) = mpsc::channel(64);
            let up = rr_client_peer_up(addr, 1, tx, vec![V4, V6], None, Vec::new(), None);
            fleet.m.handle_update(up);
            assert!(fleet.m.pending_initial_registrations.is_empty());
            assert!(fleet.m.grouped_member_of(peer_v4(addr)).is_some());
            fleet.clients.push(peer_v4(addr));
            fleet.outputs.push(rx);
            fleet.readers.push(Reader::default());
            fleet.read();
        }
        if limited {
            install_limits_of(&mut fleet.m, 1, &fleet.clients, 1_000, 1_000);
            let limits = &fleet.m.outbound_prefix_limits;
            assert!(fleet.clients.iter().all(|peer| limits.contains_key(peer)));
        }
        fleet.settle();
        fleet
    }

    fn receive(&mut self, come: Vec<Prefix>, go: Vec<Prefix>) {
        let route = |prefix| ibgp_route(prefix, SRC_X, orr_nh_x(), 100, Vec::new());
        let come = come.into_iter().map(route).collect();
        let go = go.into_iter().map(|prefix| (prefix, 0)).collect();
        self.m.handle_update(received(SRC_X, 1, come, go));
        drain_route_chunks(&mut self.m);
    }

    /// Returns the number of routes read.
    fn read(&mut self) -> usize {
        let mut rows = 0;
        for (output, reader) in self.outputs.iter_mut().zip(&mut self.readers) {
            while let Ok(update) = output.try_recv() {
                rows += update.announce.len();
                reader.take(&update, &|_, _| ());
            }
        }
        rows
    }

    /// The first neighbor comes back on the session that a collision left, so
    /// IPv4 is released while its refresh is still due.
    fn collide(&mut self) {
        waiter_up(&mut self.m, V6_WAITER, 2, V4);
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(V6_WAITER),
            session_id: 2,
        });
    }

    fn turn(&mut self) {
        self.m.advance_unicast_release();
        self.read();
    }

    /// A fleet before the last turn of the release, in which every client is
    /// to be sent its routes again.
    fn at_the_end(clients: u8, limited: bool) -> Self {
        let mut trial = Self::new(clients, limited);
        trial.collide();
        let mut turns = 0;
        while trial.m.unicast_release_in_progress(Afi::Ipv4) {
            trial.turn();
            turns += 1;
        }
        let mut fleet = Self::new(clients, limited);
        fleet.collide();
        for _ in 1..turns {
            fleet.turn();
        }
        for peer in fleet.clients.clone() {
            let (reply, _rx) = oneshot::channel();
            fleet.m.handle_update(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            });
        }
        assert_eq!(fleet.read(), 0, "sent during the release");
        assert_eq!(fleet.waiting().len(), usize::from(clients));
        fleet
    }

    /// Clients whose resend waits and that have no record yet.
    fn waiting(&self) -> Vec<PeerId> {
        let mut waiting: Vec<_> = self
            .clients
            .iter()
            .copied()
            .filter(|peer| {
                self.m.force_outbound_peers.contains(peer) && !self.m.dirty_peers.contains(peer)
            })
            .collect();
        waiting.sort_unstable();
        waiting
    }

    fn settle(&mut self) {
        for _ in 0..2_000 {
            run_jobs(&mut self.m, self.clients[0]);
            drain_route_chunks(&mut self.m);
            self.read();
            if !self.m.resync_tick_pending()
                && !self.m.unicast_release_runnable()
                && !self.m.initial_member_replays.runnable()
                && self.m.first_group_build.is_none()
            {
                return;
            }
        }
        panic!("does not settle");
    }
}

/// The most rows of the group that one of the last turns of the release reads
/// for the records, and the turns and ticks it takes.
fn records_after_a_release(clients: u8, limited: bool) -> [usize; 3] {
    let mut fleet = Fleet::at_the_end(clients, limited);
    let (mut most, mut turns, mut ticks) = (0, 0, 0);
    while fleet.m.unicast_release_in_progress(Afi::Ipv4) {
        let before = fleet.m.adj_rib_out_commit_stats.group_capture_projections;
        fleet.m.advance_unicast_release();
        let after = fleet.m.adj_rib_out_commit_stats.group_capture_projections;
        most = most.max(after - before);
        turns += 1;
    }
    assert_eq!(fleet.read(), 0, "sent by the release itself");
    while fleet.m.resync_tick_pending() {
        let _ = fleet.m.resync_dirty_peers(true);
        assert_eq!(fleet.read(), 2 * ROUTES, "one client a tick, and once");
        ticks += 1;
    }
    assert!(fleet.m.force_outbound_peers.is_empty() && fleet.m.dirty_peers.is_empty());
    [most, turns, ticks]
}

/// Each turn makes one record, and one more turn finds none left. The ticks
/// then send one table each.
#[test]
fn a_turn_makes_one_record_for_clients_that_wait_for_a_resend() {
    let _guard = PageSizeGuard::set(4, 64);
    for limited in [false, true] {
        let [few, many] = [8, 32].map(|clients| records_after_a_release(clients, limited));
        assert!(few[0] > 0, "no record was made: {few:?}");
        assert_eq!([few, many], [[few[0], 9, 8], [few[0], 33, 32]]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Between {
    /// A client without a record leaves.
    Leaves,
    /// It gets a policy, and so a group, of its own.
    Regroups,
    /// Another restarting neighbor starts the hold again.
    HeldAgain,
    /// A reload gives every client the same new policy.
    Reload,
    /// Routes of both families leave.
    Withdrawn,
}

fn replacements(peers: &[PeerId]) -> Vec<crate::update::PeerExportPolicyReplacement> {
    let replacement = |&peer| crate::update::PeerExportPolicyReplacement {
        original_registration: None,
        peer,
        export_policy: Some(denied()),
    };
    peers.iter().map(replacement).collect()
}

fn denied() -> PolicyChain {
    deny_prefixes_chain(&GONE.map(v4_prefix))
}

/// The routes that an event takes away.
const GONE: [usize; 2] = [3, 17];

/// `records` turns made one record each when `event` arrives.
#[expect(
    clippy::too_many_lines,
    reason = "every event gets the same setup and the same check"
)]
fn between_two_records(event: Between, records: usize, limited: bool) {
    const CLIENTS: u8 = 4;
    let case = format!("{event:?} after {records} records, limited {limited}");
    let mut fleet = Fleet::at_the_end(CLIENTS, limited);
    for _ in 0..records {
        fleet.turn();
    }
    let waiting = fleet.waiting();
    assert_eq!(waiting.len(), usize::from(CLIENTS) - records, "{case}");
    assert!(fleet.m.unicast_release_in_progress(Afi::Ipv4), "{case}");
    let one = waiting[0];
    let mut fewer = Vec::new();
    match event {
        Between::Leaves => fleet.m.handle_update(RibUpdate::PeerDown {
            peer: one,
            session_id: 1,
        }),
        Between::Regroups => {
            let (reply, _rx) = oneshot::channel();
            fleet.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: one,
                export_policy: Some(denied()),
                reply,
            });
            fewer.push(one);
        }
        Between::HeldAgain => {
            waiter_up(&mut fleet.m, LATE_WAITER, 1, V4);
            assert!(fleet.m.selection_deferred(V4), "{case}");
            assert_eq!(fleet.waiting(), [], "{case}");
        }
        Between::Reload => {
            let all = replacements(&fleet.clients);
            let (reply, mut left) = oneshot::channel();
            fleet
                .m
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: all,
                    reply,
                });
            let (mut pending, mut cost) = (left.try_recv().unwrap().unwrap(), None);
            // Members that the batch hands back come one command at a time,
            // and the release goes on between them.
            while !pending.is_empty() {
                let (reply, mut outcome) = oneshot::channel();
                fleet.m.handle_update(RibUpdate::ApplyPacedExportPolicies {
                    replacements: replacements(&pending),
                    cost,
                    reply,
                });
                let outcome = outcome.try_recv().unwrap().unwrap();
                assert!(outcome.applied > 0, "{case}");
                (pending, cost) = (outcome.pending, outcome.cost);
                run_jobs(&mut fleet.m, fleet.clients[0]);
                fleet.read();
            }
            fewer.clone_from(&fleet.clients);
        }
        Between::Withdrawn => {
            let gone = GONE.map(|i| [v4_prefix(i), v6_prefix(i)]).concat();
            fleet.receive(Vec::new(), gone);
        }
    }
    fleet.settle();
    let check = |fleet: &Fleet, markers: usize, when: &str| {
        for (&peer, reader) in fleet.clients.iter().zip(&fleet.readers) {
            if event == Between::Leaves && peer == one {
                continue;
            }
            let v4_gone = event == Between::Withdrawn || fewer.contains(&peer);
            let expected = |family: (Afi, Safi), gone: bool| -> BTreeSet<Prefix> {
                (0..ROUTES)
                    .filter(|i| !gone || !GONE.contains(i))
                    .map(if family == V4 { v4_prefix } else { v6_prefix })
                    .collect()
            };
            let got = |family| reader.paths(&[family]).into_keys().collect::<BTreeSet<_>>();
            assert_eq!(
                got(V4),
                expected(V4, v4_gone),
                "{case}, {when}: IPv4 of {peer}"
            );
            assert_eq!(
                got(V6),
                expected(V6, event == Between::Withdrawn),
                "{case}, {when}: IPv6 of {peer}"
            );
            let resent = [V6, V4].map(|family| reader.resent(family));
            assert!(
                resent[0] >= ROUTES - GONE.len()
                    && (resent[1] >= ROUTES - GONE.len() || event == Between::HeldAgain),
                "{case}, {when}: {resent:?} rows sent again to {peer}"
            );
            let sent = |family| reader.markers.get(&family).copied().unwrap_or(0);
            assert_eq!([sent(V6), sent(V4)], [1, markers], "{case}, {when}");
            assert!(!fleet.m.resync_pending(peer), "{case}, {when}: {peer}");
        }
    };
    check(&fleet, 0, "in the hold");
    fleet.m.expire_selection_deferral();
    fleet.settle();
    check(&fleet, 1, "after it");
    let m = &fleet.m;
    assert!(
        m.force_outbound_peers.is_empty() && m.dirty_peers.is_empty(),
        "{case}"
    );
}

fn at_every_record(event: Between) {
    let _guard = PageSizeGuard::set(4, 64);
    for limited in [false, true] {
        for records in 0..4 {
            between_two_records(event, records, limited);
        }
    }
}

/// The resend of a client that leaves ends with its session, and the others
/// get theirs.
#[test]
fn a_waiting_client_leaves_between_two_records() {
    at_every_record(Between::Leaves);
}

/// A client that moves to another group gets its resend with the new policy,
/// and a withdrawal of what that denies.
#[test]
fn a_waiting_client_changes_its_group_between_two_records() {
    at_every_record(Between::Regroups);
}

/// A hold that starts again hands all waiting resends to the ticks at once.
/// Clients keep the routes they have.
#[test]
fn the_hold_starts_again_between_two_records() {
    at_every_record(Between::HeldAgain);
}

/// A reload moves clients with and without a record alike.
#[test]
fn a_reload_commits_between_two_records() {
    at_every_record(Between::Reload);
}

/// A route that leaves before its client's record is made is withdrawn.
#[test]
fn a_route_leaves_between_two_records() {
    at_every_record(Between::Withdrawn);
}
