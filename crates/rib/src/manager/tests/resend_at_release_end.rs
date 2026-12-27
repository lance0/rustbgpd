//! Resends that wait for the end of a collision release: each of its last
//! turns records what one group member was sent, and anything can arrive
//! between two of them. A hold that begins again records all members at once.

use super::exportability::refuse_odd_preferences;
use super::orr_and_held_first_table::{
    CLUSTER_ID, LATE_WAITER, PageSizeGuard, Reader, SRC_X, V4, V6, V6_WAITER, ibgp_route,
    install_limits_of, orr_nh_x, received, register_rr_source, rr_client_peer_up, v4_prefix,
    v6_prefix, waiter_up,
};
use super::own_policy_first_table::run_jobs;
use super::*;
use rustbgpd_policy::PolicyChain;

const ROUTES: usize = 24;
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    Plain,
    /// It has an outbound prefix limit.
    Limited,
    /// Its writer refuses routes with an odd preference.
    Refuses,
    /// It takes VPN routes too.
    Vpn,
    /// A route-server client that gets its own best path.
    OwnBest,
    /// The same, of a daemon whose role withholds routes with an OTC.
    OwnBestWithRole,
}

struct Fleet {
    m: RibManager,
    clients: Vec<PeerId>,
    outputs: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    readers: Vec<Reader>,
    vpn: Vec<BTreeMap<String, String>>,
}

impl Fleet {
    /// Members of one group during a hold of IPv4, with the IPv6 table.
    fn new(clients: u8, limited: bool) -> Self {
        let shape = if limited {
            Shape::Limited
        } else {
            Shape::Plain
        };
        Self::of(&vec![shape; usize::from(clients)], true)
    }

    fn of(shapes: &[Shape], held: bool) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let waiter = |addr| SelectionDeferralWaiterConfig {
            peer: peer_v4(addr).into(),
            families: vec![V4],
        };
        let metrics = BgpMetrics::new();
        let mut m = RibManager::new(rx, dummy_query_rx(), None, Some(CLUSTER_ID), metrics);
        if held {
            m = m.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: vec![waiter(V6_WAITER), waiter(LATE_WAITER)],
            });
        }
        m.flush_poll_budget = Duration::ZERO;
        register_rr_source(&mut m, SRC_X, 1);
        if held {
            waiter_up(&mut m, V6_WAITER, 1, V4);
        }
        let mut fleet = Self {
            m,
            clients: Vec::new(),
            outputs: Vec::new(),
            readers: Vec::new(),
            vpn: Vec::new(),
        };
        let all = (0..ROUTES).flat_map(|i| [v4_prefix(i), v6_prefix(i)]);
        fleet.receive(all.collect(), Vec::new());
        for (i, &shape) in (1..).zip(shapes) {
            let addr = Ipv4Addr::new(10, 212, 0, i);
            fleet.connect(addr, shape);
            assert!(fleet.m.pending_initial_registrations.is_empty());
            assert!(fleet.m.grouped_member_of(peer_v4(addr)).is_some());
            fleet.read();
        }
        let limited = fleet.clients.iter().zip(shapes);
        let limited = limited.filter(|(_, shape)| **shape == Shape::Limited);
        let limited: Vec<_> = limited.map(|(peer, _)| *peer).collect();
        if !limited.is_empty() {
            install_limits_of(&mut fleet.m, 1, &limited, 1_000, 1_000);
            let limits = &fleet.m.outbound_prefix_limits;
            assert!(limited.iter().all(|peer| limits.contains_key(peer)));
        }
        fleet.settle();
        fleet
    }

    fn connect(&mut self, addr: Ipv4Addr, shape: Shape) {
        let (tx, rx) = mpsc::channel(64);
        let mut up = rr_client_peer_up(addr, 1, tx, vec![V4, V6], None, Vec::new(), None);
        let RibUpdate::PeerUp {
            peer,
            peer_asn,
            sendable_families,
            is_ebgp,
            route_reflector_client,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        let peer = *peer;
        match shape {
            Shape::Plain | Shape::Limited => {}
            Shape::Refuses => self.m.handle_update(refuse_odd_preferences(peer, 1)),
            Shape::Vpn => sendable_families.push(VPN),
            Shape::OwnBest | Shape::OwnBestWithRole => {
                *peer_asn = 64_600 + u32::from(addr.octets()[3]);
                (*is_ebgp, *route_reflector_client) = (true, false);
                *per_client_best = true;
                self.m.handle_update(RibUpdate::SetPeerExportContext {
                    peer,
                    session_id: 1,
                    local_role: (shape == Shape::OwnBestWithRole)
                        .then_some(rustbgpd_wire::BgpRole::Peer),
                });
            }
        }
        self.m.handle_update(up);
        self.clients.push(peer);
        self.outputs.push(rx);
        self.readers.push(Reader::default());
        self.vpn.push(BTreeMap::new());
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
        for (i, output) in self.outputs.iter_mut().enumerate() {
            while let Ok(mut update) = output.try_recv() {
                // The writer leaves out what the client itself announced.
                if let Some(own) = update.announce_source_exclusion {
                    let rows = update.announce.iter().filter(|r| r.peer != own).cloned();
                    update.announce = Arc::new(rows.collect());
                }
                rows += update.announce.len();
                self.readers[i].take(&update, &|_, _| ());
                for key in &update.vpn_withdraw {
                    self.vpn[i].remove(&format!("{key:?}"));
                }
                for route in update.vpn_announce.iter() {
                    let row = format!("{:?} {:?}", route.peer, route.attributes);
                    self.vpn[i].insert(format!("{:?}", route.key()), row);
                }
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
        let fleet = Self::near_the_end(|| Self::new(clients, limited));
        assert_eq!(fleet.waiting().len(), usize::from(clients));
        fleet
    }

    fn near_the_end(new: impl Fn() -> Self) -> Self {
        let mut trial = new();
        trial.collide();
        let mut turns = 0;
        while trial.m.unicast_release_in_progress(Afi::Ipv4) {
            trial.turn();
            turns += 1;
        }
        let mut fleet = new();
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
        for n in 0..2_000 {
            run_jobs(&mut self.m, self.clients[n % self.clients.len()]);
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

/// Another restarting neighbor starts the hold again. Returns the rows of
/// group tables that were read for the records, the number of records, and all
/// items that the step looked at.
fn hold_again(fleet: &mut Fleet) -> [usize; 3] {
    let work = |fleet: &Fleet| {
        let stats = &fleet.m.adj_rib_out_commit_stats;
        [
            stats.group_capture_projections,
            stats.group_table_captures,
            super::super::slice_timing::checkpoint_count(),
        ]
    };
    let before = work(fleet);
    waiter_up(&mut fleet.m, LATE_WAITER, 1, V4);
    assert!(fleet.m.selection_deferred(V4));
    let after = work(fleet);
    std::array::from_fn(|i| after[i] - before[i])
}

/// A fleet after a release that ended with nothing left to do.
fn at_rest(mut fleet: Fleet) -> Fleet {
    fleet.collide();
    fleet.settle();
    assert!(!fleet.m.selection_deferred(V4));
    fleet
}

/// The step that starts the hold again reads the table of a group once for
/// all its members, and walks no record of a single member.
#[test]
fn a_hold_that_begins_again_reads_the_group_table_once() {
    const MORE: usize = 240;
    const ROWS: usize = 2 * ROUTES + MORE;
    let _guard = PageSizeGuard::set(4, 64);
    let work = [8, 32].map(|clients| {
        let new = || {
            let mut fleet = Fleet::new(clients, false);
            fleet.receive((100..100 + MORE).map(v4_prefix).collect(), Vec::new());
            fleet.settle();
            fleet
        };
        let mut near_the_end = Fleet::near_the_end(new);
        assert_eq!(near_the_end.waiting().len(), usize::from(clients));
        [
            hold_again(&mut near_the_end),
            hold_again(&mut at_rest(new())),
        ]
    });
    for (i, when) in (0..).zip(["near the end of a release", "at rest"]) {
        let [few, many] = work.map(|work| work[i]);
        // One walk counts the rows, and one records them.
        assert_eq!([few[0], many[0]], [2 * ROWS; 2], "rows read {when}");
        assert_eq!([few[1], many[1]], [8, 32], "records {when}");
        // A client has a bit for each row, set 64 at a time.
        let each = (many[2] - few[2]) / 24;
        assert!(each < ROWS / 4, "{each} items for each client {when}");
    }
}

/// What the clients of [`MIXED`] are sent beside the common routes.
fn mixed_routes(fleet: &mut Fleet, changed: bool) {
    // Host routes are counted apart, so some of each kind are.
    let prefix = |i: usize| match i {
        10 | 12 | 32..=34 => Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(192, 0, 2, u8::try_from(i).unwrap()),
            32,
        )),
        _ => v4_prefix(i),
    };
    let route = |i, lp, communities| ibgp_route(prefix(i), SRC_X, orr_nh_x(), lp, communities);
    // One writer refuses these; one of them changes to a form it takes.
    let mut come: Vec<_> = (30..34).map(|i| route(i, 101, Vec::new())).collect();
    let mut otc = route(34, 100, Vec::new());
    AttrSet::edit(&mut otc.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64_512));
    });
    come.push(otc);
    come.extend([10, 12].map(|i| route(i, 100, Vec::new())));
    if changed {
        come[1] = route(31, 110, Vec::new());
        come[2] = route(32, 111, vec![7]);
    }
    fleet.m.handle_update(received(SRC_X, 1, come, Vec::new()));
    drain_route_chunks(&mut fleet.m);
    // The clients with their own best path announce a route that has another.
    for (i, peer) in (0..).zip(fleet.clients.clone()) {
        if !matches!(MIXED[i], Shape::OwnBest | Shape::OwnBestWithRole) {
            continue;
        }
        let IpAddr::V4(addr) = peer.addr() else {
            unreachable!()
        };
        let mut own = ibgp_route(prefix(i), addr, IpAddr::V4(addr), 120, Vec::new());
        own.origin_type = crate::route::RouteOrigin::Ebgp;
        let (come, go) = if changed && i % 2 == 0 {
            (Vec::new(), vec![(own.prefix, 0)])
        } else {
            (vec![own], Vec::new())
        };
        fleet.m.handle_update(received(addr, 1, come, go));
        drain_route_chunks(&mut fleet.m);
    }
    let labels = if changed { [2, 3] } else { [1, 2] };
    let vpn = labels.map(|n| make_vpn_rib_route(SRC_X, n, 100 + u32::from(n), 100));
    let gone = make_vpn_rib_route(SRC_X, 1, 101, 100).key();
    fleet.m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SRC_X),
        session_id: 1,
        announced: vpn.to_vec(),
        withdrawn: changed.then_some(gone).into_iter().collect(),
    });
    drain_route_chunks(&mut fleet.m);
    fleet.settle();
}

const MIXED: [Shape; 13] = [
    Shape::Plain,
    Shape::Plain,
    Shape::Plain,
    Shape::Limited,
    Shape::Limited,
    Shape::Refuses,
    Shape::Refuses,
    Shape::Vpn,
    Shape::Vpn,
    Shape::OwnBest,
    Shape::OwnBest,
    Shape::OwnBestWithRole,
    Shape::OwnBestWithRole,
];

/// Clients whose record needs its own walk stand beside clients that share
/// one. Routes of all kinds change in the renewed hold, and one client changes
/// its group. In it and after it, each client has the routes of a client of a
/// daemon that never held any.
#[test]
fn mixed_clients_keep_their_routes_when_the_hold_begins_again() {
    let _guard = PageSizeGuard::set(4, 64);
    let new = |held| {
        let mut fleet = Fleet::of(&MIXED, held);
        mixed_routes(&mut fleet, false);
        fleet
    };
    let change = |fleet: &mut Fleet| {
        fleet.receive(
            Vec::new(),
            GONE.map(|i| [v4_prefix(i), v6_prefix(i)]).concat(),
        );
        fleet.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: fleet.clients[0],
            export_policy: Some(deny_prefixes_chain(&[v4_prefix(5), v6_prefix(5)])),
            reply: oneshot::channel().0,
        });
        mixed_routes(fleet, true);
    };
    let mut never_held = new(false);
    change(&mut never_held);
    for near_the_end in [true, false] {
        let mut fleet = if near_the_end {
            Fleet::near_the_end(|| new(true))
        } else {
            at_rest(new(true))
        };
        let refused = |fleet: &Fleet| {
            let refused = |peer| fleet.m.peer_unexportable.get(peer).map_or(0, HashSet::len);
            fleet.clients.iter().map(refused).collect::<Vec<_>>()
        };
        assert_eq!(refused(&fleet)[5..7], [4, 4]);
        for (peer, shape) in fleet.clients.iter().zip(MIXED) {
            assert_eq!(
                fleet.m.shared_capture_group(*peer).is_some(),
                matches!(shape, Shape::Plain | Shape::OwnBest),
                "{shape:?}"
            );
        }
        assert_eq!(hold_again(&mut fleet)[1], MIXED.len());
        change(&mut fleet);
        for (families, when) in [(&[V6][..], "in the hold"), (&[V4, V6], "after it")] {
            if when == "after it" {
                fleet.m.expire_selection_deferral();
                fleet.settle();
                assert_eq!(refused(&fleet), refused(&never_held));
            }
            for (i, shape) in MIXED.iter().enumerate() {
                let case = format!("near the end {near_the_end}, {when}: client {i} {shape:?}");
                assert_eq!(
                    fleet.readers[i].paths(families),
                    never_held.readers[i].paths(families),
                    "{case}"
                );
                assert_eq!(fleet.vpn[i], never_held.vpn[i], "{case}");
                assert_eq!(fleet.vpn[i].is_empty(), *shape != Shape::Vpn, "{case}");
                assert!(!fleet.m.resync_pending(fleet.clients[i]), "{case}");
            }
        }
        for reader in &fleet.readers {
            let sent = [V4, V6].map(|family| reader.markers.get(&family).copied());
            assert_eq!(sent, [Some(1); 2], "End-of-RIB");
        }
    }
}
