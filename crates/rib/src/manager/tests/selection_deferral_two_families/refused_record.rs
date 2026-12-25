//! Clients whose record of sent routes has no room, while one family is
//! released and the other one still waits for its source.

use super::*;

const ROWS: u32 = 4_096;
const CLIENTS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 40), Ipv4Addr::new(192, 0, 2, 41)];
const TICKS: usize = 20;
const LEFT: usize = 1_000;

fn refusals(metrics: &BgpMetrics) -> f64 {
    let count = |client: Ipv4Addr| {
        let peer = client.to_string();
        let labels = [("peer", peer.as_str()), ("reason", "selection_gate")];
        counter_metric_value(metrics, "bgp_outbound_commit_refusals_total", &labels)
    };
    CLIENTS.into_iter().map(count).sum()
}

/// The hold opens with the clients up. IPv4 is released, IPv6 is not, and then
/// 1,000 IPv4 routes leave and one is new. Each client must follow the IPv4
/// table, and a resync that sends nothing must not run on every tick.
fn released_family_reaches_the_clients(room: usize, timer: bool) {
    let (_tx, rx) = mpsc::channel(64);
    let waiter = |address, family| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![waiter(SOURCE, V4), waiter(V6_WAITER, V6)],
        });
    let mut clients = CLIENTS.map(|client| {
        let (up, rx) = client_up(client, &[V4, V6]);
        manager.handle_update(up);
        assert!(manager.grouped_member_of(peer_v4(client)).is_some());
        (rx, BTreeSet::new())
    });
    let mut read = || {
        clients.each_mut().map(|(rx, rows)| {
            while let Ok(update) = rx.try_recv() {
                for (prefix, _) in update.unicast_withdrawals() {
                    rows.remove(prefix);
                }
                rows.extend(update.announce.iter().map(|route| route.prefix));
            }
            rows.clone()
        })
    };
    for (source, family) in [(SOURCE, V4), (V6_WAITER, V6)] {
        for update in receive_only_waiter(peer_v4(source), 1, &[family]) {
            manager.handle_update(update);
        }
    }
    manager.pending_group_admitted.set_test_daemon_limit(room);
    manager.handle_update(update(SOURCE, v4_rows(ROWS)));
    manager.handle_update(update(V6_WAITER, v6_rows(300)));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut manager);
    let at_release = read().map(|rows| rows.len());

    let mut want: BTreeSet<_> = v4_rows(ROWS + 1).iter().map(|route| route.prefix).collect();
    let left: Vec<_> = want.iter().copied().take(LEFT).collect();
    want.retain(|prefix| !left.contains(prefix));
    let mut changes = update(SOURCE, v4_rows(ROWS + 1).split_off(ROWS as usize));
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut changes else {
        unreachable!()
    };
    withdrawn.extend(left.iter().map(|&prefix| (prefix, 0)));
    manager.handle_update(changes);
    drain_route_chunks(&mut manager);
    let before = refusals(&manager.metrics);
    for _ in 0..TICKS {
        manager.resync_dirty_peers_bounded();
        manager.service_initial_member_replay();
    }
    let held = read();
    let refused = refusals(&manager.metrics) - before;
    assert!(!manager.selection_deferred(V4) && manager.selection_deferred(V6));

    // The end is right on every path.
    manager
        .pending_group_admitted
        .set_test_daemon_limit(usize::MAX);
    if timer {
        manager.expire_selection_deferral();
        assert!(!manager.selection_deferred(V6));
    } else {
        manager.handle_update(end_of_rib(V6_WAITER, V6));
    }
    drain_unicast_release(&mut manager);
    for _ in 0..64 {
        manager.service_initial_member_replay();
        drain_resync_ticks(&mut manager);
    }
    let all: BTreeSet<_> = want
        .iter()
        .copied()
        .chain(v6_rows(300).iter().map(|route| route.prefix))
        .collect();
    let end = read();
    assert!(end.iter().all(|rows| *rows == all), "the end is wrong");

    let missing = held.each_ref().map(|rows| want.difference(rows).count());
    let stale = held.each_ref().map(|rows| rows.difference(&want).count());
    let facts = format!(
        "room {room}: at release {at_release:?} of {ROWS}, after {TICKS} ticks \
         missing {missing:?}, withdrawn routes kept {stale:?}, refused passes {refused}"
    );
    assert!(
        missing == [0, 0] && stale == [0, 0] && refused <= 2.0,
        "{facts}"
    );
}

#[test]
fn a_released_family_reaches_clients_with_records_while_the_other_waits() {
    released_family_reaches_the_clients(usize::MAX, false);
}

#[test]
fn a_released_family_reaches_clients_with_no_record_while_the_other_waits() {
    released_family_reaches_the_clients(0, false);
}

#[test]
fn a_released_family_reaches_clients_with_a_cut_record_while_the_other_waits() {
    released_family_reaches_the_clients(100 << 10, false);
}

#[test]
fn a_released_family_reaches_clients_with_no_record_until_the_timer() {
    released_family_reaches_the_clients(0, true);
}

const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 5);
const EARLY: u32 = 60;
const LATE: u32 = 240;
/// `10.0.0.0/25` and one route that came before the hold.
const DENIED: [(u32, u8); 2] = [(0, 25), (100_000, 32)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Leave,
    Add,
    Change,
    Deny,
    Permit,
    Limit(Option<u32>),
    Refresh,
    Resend,
    Reconnect,
    /// The first client's writer has room for this many messages while routes
    /// leave and come.
    Full(usize),
    /// A blackhole host route of the held family comes, or goes.
    Host,
    HostGone,
    /// One whose absence no count can prove. It may wait for the release.
    Wide,
}

const STEPS: [Step; 16] = [
    Step::Leave,
    Step::Add,
    Step::Change,
    Step::Deny,
    Step::Permit,
    Step::Limit(Some(50)),
    Step::Limit(Some(320)),
    Step::Limit(None),
    Step::Refresh,
    Step::Resend,
    Step::Reconnect,
    Step::Full(0),
    Step::Full(1),
    Step::Host,
    Step::HostGone,
    Step::Wide,
];

struct Receiver {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    session: u64,
    denied: bool,
    limited: bool,
    /// Was connected when the hold began, so it has IPv6 routes.
    early: bool,
    rows: BTreeMap<Prefix, Vec<u32>>,
    received: usize,
}

struct Lab {
    m: RibManager,
    clients: Vec<Receiver>,
    /// IPv4 routes with their communities, by the address of their source.
    input: BTreeMap<(Ipv4Addr, u32), Vec<u32>>,
    next: u32,
    txn: u64,
    context: String,
}

fn early_v6() -> Vec<Route> {
    let mut rows = v6_rows(20);
    for (at, row) in (0x1000..).zip(&mut rows) {
        let prefix = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, at, 0, 0, 0, 0, 0), 48);
        *row = make_v6_route(prefix, Ipv6Addr::LOCALHOST);
        set_peer(row, peer_v4(OTHER));
    }
    rows
}

fn blackhole(wide: bool) -> Route {
    let mut route = v6_blackhole();
    if wide {
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0xfffe, 0, 0, 0, 0, 0);
        route.prefix = Prefix::V6(Ipv6Prefix::new(address, 64));
    }
    route
}

fn deny_some() -> rustbgpd_policy::PolicyChain {
    use super::super::update_groups::{community_chain, deny_statement};
    let mut chain = community_chain(7);
    let entries = &mut chain.policies[0].policy.entries;
    for (first, len) in DENIED {
        let Prefix::V4(first) = make_indexed_route(first, SOURCE).prefix else {
            unreachable!()
        };
        let mut deny = deny_statement(Ipv4Prefix::new(first.addr, len));
        deny.le = Some(32);
        entries.insert(0, deny);
    }
    chain
}

fn denied(index: u32) -> bool {
    index < 128 || index == 100_000
}

impl Lab {
    /// Clients with both families get IPv4 and IPv6 routes. Then both families
    /// are held, IPv4 routes come, and only IPv4 is released.
    fn new(room: usize, context: String) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let waiter = |address, family| SelectionDeferralWaiterConfig {
            peer: peer_v4(address).into(),
            families: vec![family],
        };
        let m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(2),
                waiters: vec![waiter(SOURCE, V4), waiter(V6_WAITER, V6)],
            });
        let mut lab = Self {
            m,
            clients: vec![],
            input: BTreeMap::new(),
            next: LATE,
            txn: 0,
            context,
        };
        lab.m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
        for at in 0..CLIENTS.len() {
            lab.connect(at, true);
        }
        lab.routes(OTHER, 100_000..100_000 + EARLY, 0..0, 1);
        lab.m.handle_update(update(OTHER, early_v6()));
        drain_route_chunks(&mut lab.m);
        lab.m.pending_group_admitted.set_test_daemon_limit(room);
        for (source, family) in [(SOURCE, V4), (V6_WAITER, V6)] {
            for update in receive_only_waiter(peer_v4(source), 1, &[family]) {
                lab.m.handle_update(update);
            }
        }
        lab.routes(SOURCE, 0..LATE, 0..0, 1);
        lab.m.handle_update(update(V6_WAITER, v6_rows(30)));
        drain_route_chunks(&mut lab.m);
        lab.m.handle_update(end_of_rib(SOURCE, V4));
        drain_unicast_release(&mut lab.m);
        lab.settle();
        lab
    }

    fn connect(&mut self, at: usize, early: bool) {
        let old = self.clients.get(at);
        let session = old.map_or(1, |old| old.session + 1);
        let (denied, limited) = old.map_or((false, false), |old| (old.denied, old.limited));
        let (tx, rx) = mpsc::channel(4096);
        let mut up = registration_with_sender(peer_v4(CLIENTS[at]), session, tx);
        let RibUpdate::PeerUp {
            sendable_families,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![V4, V6];
        *export_policy = denied.then(deny_some);
        self.m.handle_update(up);
        let new = Receiver {
            rx,
            session,
            denied,
            limited,
            early,
            rows: BTreeMap::new(),
            received: 0,
        };
        if at < self.clients.len() {
            self.clients[at] = new;
        } else {
            self.clients.push(new);
        }
    }

    fn routes(
        &mut self,
        source: Ipv4Addr,
        add: std::ops::Range<u32>,
        leave: std::ops::Range<u32>,
        tag: u32,
    ) {
        let rows = add.map(|n| {
            let mut route = make_indexed_route(n, source);
            set_peer(&mut route, peer_v4(source));
            let mut attributes = route.attributes.to_vec();
            attributes.push(PathAttribute::Communities(vec![tag]));
            route.attributes = AttrSet::new(attributes);
            self.input.insert((source, n), vec![tag]);
            route
        });
        let mut message = update(source, rows.collect());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut message else {
            unreachable!()
        };
        for n in leave {
            if self.input.remove(&(source, n)).is_some() {
                withdrawn.push((make_indexed_route(n, source).prefix, 0));
            }
        }
        self.m.handle_update(message);
        drain_route_chunks(&mut self.m);
    }

    fn inject(&mut self, route: Route) {
        let (reply, mut answer) = oneshot::channel();
        self.m
            .handle_update(RibUpdate::InjectRoute { route, reply });
        answer.try_recv().unwrap().unwrap();
    }

    fn limit(&mut self, limit: Option<u32>) {
        use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
        self.txn += 1;
        let rows: Vec<_> = (limit.iter())
            .map(|limit| (peer_v4(CLIENTS[0]), Some(*limit), None))
            .collect();
        // A maximum below what the client has may be refused.
        let ready = prepare(&mut self.m, self.txn, limit_config(&rows, &[])).is_ok();
        apply(&mut self.m, self.txn, ready).unwrap();
        if ready {
            self.clients[0].limited = limit.is_some();
        }
    }

    fn policy(&mut self, deny: bool) {
        self.clients[0].denied = deny;
        let (reply, mut answer) = oneshot::channel();
        self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: peer_v4(CLIENTS[0]),
            expected_registration: None,
            export_policy: deny.then(deny_some),
            reply,
        });
        answer.try_recv().unwrap().unwrap();
    }

    fn step(&mut self, step: Step) {
        let peer = peer_v4(CLIENTS[0]);
        let session_id = self.clients[0].session;
        match step {
            Step::Leave => {
                let first = self.input.keys().find(|key| key.0 == SOURCE);
                let first = first.map_or(0, |key| key.1);
                self.routes(SOURCE, 0..0, first..first + 20, 1);
                self.routes(OTHER, 0..0, 100_000..100_005, 1);
            }
            Step::Add => {
                self.next += 10;
                self.routes(SOURCE, self.next - 10..self.next, 0..0, 1);
            }
            Step::Change => self.routes(SOURCE, 100..150, 0..0, 2 + self.next),
            Step::Deny => self.policy(true),
            Step::Permit => self.policy(false),
            Step::Limit(limit) => self.limit(limit),
            Step::Refresh => self.m.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id,
                afi: V4.0,
                safi: V4.1,
            }),
            Step::Resend => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply,
                    done: None,
                });
            }
            Step::Reconnect => {
                self.m
                    .handle_update(RibUpdate::PeerDown { peer, session_id });
                self.connect(0, false);
            }
            Step::Full(room) => {
                let mut full = super::super::outbound_prefix_limits::fill_writer(&self.m, peer);
                full.truncate(full.len().saturating_sub(room));
                self.step(Step::Leave);
                self.step(Step::Add);
                self.step(Step::Change);
                self.m.resync_dirty_peers_bounded();
                drop(full);
            }
            Step::Host => self.inject(blackhole(false)),
            Step::Wide => self.inject(blackhole(true)),
            Step::HostGone => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::WithdrawInjected {
                    prefix: blackhole(false).prefix,
                    path_id: 0,
                    allow_missing: true,
                    owner: String::new(),
                    override_owner: false,
                    reply,
                });
            }
        }
    }

    fn settle(&mut self) {
        for _ in 0..TICKS {
            self.m.resync_dirty_peers_bounded();
            self.m.service_initial_member_replay();
            for client in &mut self.clients {
                while let Ok(update) = client.rx.try_recv() {
                    for (prefix, _) in update.unicast_withdrawals() {
                        client.rows.remove(prefix);
                    }
                    for row in update.announce.iter() {
                        client.received += 1;
                        client.rows.insert(row.prefix, row.communities().to_vec());
                    }
                }
            }
        }
    }

    /// The IPv4 routes `client` should have.
    fn want(&self, client: &Receiver) -> BTreeMap<Prefix, Vec<u32>> {
        let rows = self.input.iter();
        rows.filter(|((_, n), _)| !(client.denied && denied(*n)))
            .map(|((source, n), tags)| {
                let mut tags = tags.clone();
                tags.extend(client.denied.then_some(7));
                (make_indexed_route(*n, *source).prefix, tags)
            })
            .collect()
    }

    /// IPv4 is right although IPv6 is held. IPv6 stands still, but for the
    /// blackhole host route. The reads agree with what each client got.
    fn check(&self, steps: &[Step]) {
        assert!(!self.m.selection_deferred(V4) && self.m.selection_deferred(V6));
        let host = blackhole(false).prefix;
        let local = self.m.ribs.get(&crate::PeerId::LOCAL);
        let injected = local.is_some_and(|rib| rib.get(&host, 0).is_some());
        for (at, client) in self.clients.iter().enumerate() {
            let context = format!("{} {steps:?}, client {at}", self.context);
            let peer = peer_v4(CLIENTS[at]);
            let (v4, v6): (BTreeMap<_, _>, BTreeMap<_, _>) = (client.rows.clone())
                .into_iter()
                .partition(|(prefix, _)| matches!(prefix, Prefix::V4(_)));
            let limits = self.m.outbound_prefix_limit_rows(peer);
            let want = self.want(client);
            if client.limited {
                let wrong = v4.iter().filter(|(key, row)| want.get(key) != Some(row));
                assert_eq!(wrong.count(), 0, "{context}: wrong routes");
                let most = want.len().min(limits[0].limit.unwrap() as usize);
                assert_eq!(v4.len(), most, "{context}: not at its maximum");
            } else {
                let missing = want.keys().filter(|key| !v4.contains_key(key)).count();
                let stale = v4.keys().filter(|key| !want.contains_key(key)).count();
                assert_eq!((missing, stale), (0, 0), "{context}: missing and stale");
                assert_eq!(v4, want, "{context}: old attributes");
            }
            for row in early_v6() {
                assert_eq!(v6.contains_key(&row.prefix), client.early, "{context}");
            }
            assert_eq!(v6.contains_key(&host), injected, "{context}: blackhole");
            // Without a record, nothing counts the changes of a client that
            // joined in the hold. Reads then show the table of its group, with
            // the held rows that the client has not got.
            if !client.early && self.m.initial_group_admitted_counts(peer).is_none() {
                continue;
            }
            let count = self.m.neighbor_rib_snapshot(peer).advertised_count;
            assert_eq!(count, client.rows.len(), "{context}: advertised count");
            let usage = [limits[0].usage, limits[1].usage];
            let got = [v4.len() as u64, v6.len() as u64];
            assert_eq!(usage, got, "{context}: prefixes in use");
        }
    }

    /// IPv6 is released too, and every table is whole.
    fn finish(&mut self, steps: &[Step]) {
        self.m.handle_update(end_of_rib(V6_WAITER, V6));
        drain_unicast_release(&mut self.m);
        self.settle();
        let local = self.m.ribs.get(&crate::PeerId::LOCAL);
        for (at, client) in self.clients.iter().enumerate() {
            let context = format!("{} {steps:?}, client {at} at the end", self.context);
            let mut want = self.want(client);
            let mut got = client.rows.clone();
            if client.limited {
                want.clear();
                got.retain(|prefix, _| matches!(prefix, Prefix::V6(_)));
            }
            let injected = [blackhole(false), blackhole(true)];
            let injected = injected
                .into_iter()
                .filter(|row| local.is_some_and(|rib| rib.get(&row.prefix, 0).is_some()));
            for row in early_v6().into_iter().chain(v6_rows(30)).chain(injected) {
                let mut tags = row.communities().to_vec();
                tags.extend(client.denied.then_some(7));
                want.insert(row.prefix, tags);
            }
            for tags in got.values_mut().chain(want.values_mut()) {
                tags.sort_unstable();
            }
            assert_eq!(got.len(), want.len(), "{context}");
            assert_eq!(got, want, "{context}");
            assert!(!self.m.dirty_peers.contains(&peer_v4(CLIENTS[at])));
        }
    }
}

/// Every two things that can happen beside the hold, in both orders, with
/// ticks between them and without: a client without a record of sent routes
/// has the right IPv4 table and the right counts, as one with a record has.
fn pairs(room: usize) {
    for first in STEPS {
        for second in STEPS {
            for apart in [false, true] {
                let steps = [first, second];
                let mut lab = Lab::new(room, format!("room {room}, apart {apart}"));
                lab.check(&[]);
                lab.step(first);
                if apart {
                    lab.settle();
                    lab.check(&steps[..1]);
                }
                lab.step(second);
                lab.settle();
                lab.check(&steps);
                lab.finish(&steps);
            }
        }
    }
}

#[test]
fn events_beside_a_hold_reach_clients_with_records() {
    pairs(usize::MAX);
}

#[test]
fn events_beside_a_hold_reach_clients_without_records() {
    pairs(0);
}

#[test]
fn events_beside_a_hold_reach_clients_whose_records_are_cut() {
    for room in [2_000, 8_000, 20_000] {
        pairs(room);
    }
}

/// The table goes out once, however many ticks follow and however large it
/// is, though a blackhole route of the held family stays owed.
#[test]
fn a_client_without_a_record_gets_the_released_family_once() {
    use super::super::grouped_move_work::measured;
    for more in [0, 1_000, 4_000] {
        for owed in [false, true] {
            let mut lab = Lab::new(0, format!("{more} more routes, owed {owed}"));
            if owed {
                lab.step(Step::Wide);
            }
            lab.settle();
            lab.routes(SOURCE, 10_000..10_000 + more, 0..0, 1);
            lab.settle();
            lab.check(&[]);
            let before: Vec<_> = lab.clients.iter().map(|client| client.received).collect();
            let refused = refusals(&lab.m.metrics);
            let ((), later) = measured(|| lab.settle());
            let context = &lab.context;
            assert_eq!(later.total("resync table rows"), 0, "{context}: passes");
            assert!(refusals(&lab.m.metrics) - refused < 0.5, "{context}");
            for (client, before) in lab.clients.iter().zip(before) {
                assert_eq!(client.received, before, "{context}: sent again");
                // What came before the hold, the table at the release, a second
                // pass for the blackhole route, and what came later.
                let table = (EARLY + LATE) as usize;
                let passes = 1 + usize::from(owed);
                let most = EARLY as usize + early_v6().len() + passes * table + more as usize;
                assert!(client.received <= most, "{context}: {}", client.received);
            }
            assert!(
                !(lab.clients[0].rows).contains_key(&blackhole(true).prefix),
                "{context}: the route is not owed"
            );
            lab.finish(&[]);
        }
    }
}

/// Another neighbor of the released family connects again, so that family is
/// held again: before the client's pass, while its writer has no room, and
/// after it. Its routes stand still until the second release.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one restart in order: a release, a second hold and two more releases"
)]
fn a_released_family_held_again_waits_for_clients_without_records() {
    use super::super::outbound_prefix_limits::fill_writer;
    const RECONNECTS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
    for room in [0, 8_000, usize::MAX] {
        for when in ["before", "full", "after"] {
            let context = format!("room {room}, {when}");
            let (_tx, rx) = mpsc::channel(64);
            let mut m = manager_waiting_for(rx, &[(SOURCE, V4), (RECONNECTS, V4), (V6_WAITER, V6)]);
            let (up, mut client) = client_up(CLIENTS[0], &[V4, V6]);
            let peer = peer_v4(CLIENTS[0]);
            m.handle_update(up);
            m.pending_group_admitted.set_test_daemon_limit(room);
            for (waiter, family) in [(RECONNECTS, V4), (V6_WAITER, V6)] {
                for update in receive_only_waiter(peer_v4(waiter), 1, &[family]) {
                    m.handle_update(update);
                }
            }
            let mut rows = BTreeSet::new();
            let mut settle = |m: &mut RibManager| {
                for _ in 0..TICKS {
                    m.resync_dirty_peers_bounded();
                    m.service_initial_member_replay();
                    while let Ok(update) = client.try_recv() {
                        for (prefix, _) in update.unicast_withdrawals() {
                            rows.remove(prefix);
                        }
                        rows.extend(update.announce.iter().map(|route| route.prefix));
                    }
                }
                rows.clone()
            };
            let refresh = |begin: bool| {
                let (peer, session_id, (afi, safi)) = (peer_v4(SOURCE), 1, V4);
                if begin {
                    RibUpdate::BeginRouteRefresh {
                        peer,
                        session_id,
                        afi,
                        safi,
                    }
                } else {
                    RibUpdate::EndRouteRefresh {
                        peer,
                        session_id,
                        afi,
                        safi,
                    }
                }
            };

            // After a collision only a refresh finishes the source. The rows
            // are selected before that ends.
            for update in receive_only_waiter(peer_v4(SOURCE), 2, &[V4]) {
                m.handle_update(update);
            }
            m.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(SOURCE),
                session_id: 2,
            });
            m.handle_update(end_of_rib(RECONNECTS, V4));
            m.handle_update(refresh(true));
            m.handle_update(update(SOURCE, v4_rows(300)));
            m.handle_update(update(V6_WAITER, v6_rows(300)));
            drain_route_chunks(&mut m);
            let mut full = vec![];
            if when == "full" {
                full = fill_writer(&m, peer);
            }
            drain_unicast_release(&mut m);
            assert!(!m.selection_deferred(V4) && m.selection_deferred(V6));
            match when {
                "after" => assert_eq!(settle(&mut m).len(), 300, "{context}"),
                "full" => {
                    m.resync_dirty_peers_bounded();
                }
                _ => {}
            }
            for update in receive_only_waiter(peer_v4(RECONNECTS), 2, &[V4]) {
                m.handle_update(update);
            }
            assert!(m.selection_deferred(V4), "{context}: held again");
            drop(full);
            let before = settle(&mut m);

            let mut changes = update(SOURCE, v4_rows(320).split_off(300));
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut changes else {
                unreachable!()
            };
            withdrawn.extend(v4_rows(50).iter().map(|route| (route.prefix, 0)));
            m.handle_update(changes);
            drain_route_chunks(&mut m);
            assert_eq!(settle(&mut m), before, "{context}: sent in the hold");

            m.handle_update(refresh(false));
            let (peer_id, (afi, safi)) = (peer_v4(RECONNECTS), V4);
            m.handle_update(RibUpdate::EndOfRib {
                peer: peer_id,
                session_id: 2,
                afi,
                safi,
            });
            drain_unicast_release(&mut m);
            assert!(!m.selection_deferred(V4) && m.selection_deferred(V6));
            let v4 = v4_rows(320).split_off(50);
            let want: BTreeSet<_> = v4.iter().map(|route| route.prefix).collect();
            assert_eq!(settle(&mut m), want, "{context}: second release");
            m.handle_update(end_of_rib(V6_WAITER, V6));
            drain_unicast_release(&mut m);
            let v6 = v6_rows(300);
            let want: BTreeSet<_> = want
                .into_iter()
                .chain(v6.iter().map(|route| route.prefix))
                .collect();
            assert_eq!(settle(&mut m), want, "{context}: at the end");
            assert!(!m.dirty_peers.contains(&peer), "{context}");
        }
    }
}

/// The batch may also carry VPN rows and the End-of-RIB that the client still
/// waits for, if it joined in the hold. A client with Add-Path has a table of
/// its own, outside a group.
#[test]
fn vpn_routes_and_end_of_rib_go_out_beside_the_hold() {
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    let cases = [0, usize::MAX].into_iter().flat_map(|room| {
        [(false, false), (false, true), (true, false), (true, true)]
            .map(|(add_path, early)| (room, add_path, early))
    });
    for (room, add_path, early) in cases {
        let context = format!("room {room}, Add-Path {add_path}, before the hold {early}");
        let (_tx, rx) = mpsc::channel(64);
        let mut m = manager(rx);
        m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
        m.handle_update(update(OTHER, early_v6()));
        drain_route_chunks(&mut m);
        m.pending_group_admitted.set_test_daemon_limit(room);
        let hold = |m: &mut RibManager| {
            for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
                m.handle_update(update);
            }
            m.handle_update(update(V6_WAITER, v6_rows(30)));
        };
        if !early {
            hold(&mut m);
        }
        let (mut up, mut client) = client_up(CLIENTS[0], &[V4, V6, VPN]);
        let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        if add_path {
            *add_path_send_families = add_path_limits([V4], 2);
        }
        m.handle_update(up);
        if early {
            hold(&mut m);
        }
        let peer = peer_v4(CLIENTS[0]);
        assert_eq!(m.grouped_member_of(peer).is_none(), add_path, "{context}");
        let (mut rows, mut vpn, mut markers) = (BTreeSet::new(), 0, vec![]);
        let mut settle = |m: &mut RibManager| {
            for _ in 0..TICKS {
                m.resync_dirty_peers_bounded();
                m.service_initial_member_replay();
                while let Ok(update) = client.try_recv() {
                    for (prefix, _) in update.unicast_withdrawals() {
                        rows.remove(prefix);
                    }
                    rows.extend(update.announce.iter().map(|route| route.prefix));
                    vpn += update.vpn_announce.len();
                    markers.extend(update.end_of_rib);
                }
            }
            markers.sort_unstable_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
            (rows.clone(), vpn, markers.clone())
        };
        settle(&mut m);
        // The client misses the release, and a VPN route.
        let full = super::super::outbound_prefix_limits::fill_writer(&m, peer);
        m.handle_update(update(SOURCE, v4_rows(300)));
        drain_route_chunks(&mut m);
        m.handle_update(end_of_rib(SOURCE, V4));
        drain_unicast_release(&mut m);
        m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(OTHER),
            session_id: 1,
            announced: vec![make_vpn_rib_route(OTHER, 1, 100, 100)],
            withdrawn: vec![],
        });
        m.resync_dirty_peers_bounded();
        drop(full);
        let v4: BTreeSet<_> = v4_rows(300).iter().map(|route| route.prefix).collect();
        let (got, vpn, markers) = settle(&mut m);
        assert!(m.selection_deferred(V6), "{context}");
        let sent = early_v6();
        let sent = sent.iter().filter(|_| early).map(|route| route.prefix);
        let in_hold: BTreeSet<_> = v4.iter().copied().chain(sent).collect();
        assert_eq!(got, in_hold, "{context}: in the hold");
        assert_eq!(vpn, 1, "{context}: the VPN route in the hold");
        let ends = if early {
            &[V4, VPN, V6][..]
        } else {
            &[V4, VPN]
        };
        assert_eq!(markers, ends, "{context}: End-of-RIB in the hold");

        m.handle_update(end_of_rib(V6_WAITER, V6));
        drain_unicast_release(&mut m);
        let v6 = early_v6().into_iter().chain(v6_rows(30));
        let want: BTreeSet<_> = v4.into_iter().chain(v6.map(|route| route.prefix)).collect();
        let (got, _, markers) = settle(&mut m);
        assert_eq!(got, want, "{context}: at the end");
        assert_eq!(markers, [V4, VPN, V6], "{context}: at the end");
        assert!(!m.dirty_peers.contains(&peer), "{context}");
    }
}
