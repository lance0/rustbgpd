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
    /// It is isolated as slow and leaves its group, or it is not any more.
    Slow(bool),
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
    /// Its session if it is back in a group after it was slow.
    rejoined: Option<u64>,
    rows: BTreeMap<Prefix, Vec<u32>>,
    /// Those of `rows` that are from its last session.
    kept: BTreeSet<Prefix>,
    received: usize,
}

impl Receiver {
    fn v4(&self) -> usize {
        let rows = self.rows.keys();
        rows.filter(|key| matches!(key, Prefix::V4(_))).count()
    }
}

struct Lab {
    m: RibManager,
    clients: Vec<Receiver>,
    /// IPv4 routes with their communities, by the address of their source.
    input: BTreeMap<(Ipv4Addr, u32), Vec<u32>>,
    next: u32,
    /// The IPv6 routes from before the hold.
    early_v6: Vec<Route>,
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
        Self::with_early_v6(room, early_v6(), context)
    }

    fn with_early_v6(room: usize, early_v6: Vec<Route>, context: String) -> Self {
        Self::after(room, early_v6, context, |_| LATE)
    }

    /// `before` happens when the clients have their routes and no hold began.
    /// It says how many IPv4 routes come in the hold.
    fn after(
        room: usize,
        early_v6: Vec<Route>,
        context: String,
        before: impl FnOnce(&mut Self) -> u32,
    ) -> Self {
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
            early_v6,
            txn: 0,
            context,
        };
        lab.m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
        for at in 0..CLIENTS.len() {
            lab.connect(at, true);
        }
        lab.routes(OTHER, 100_000..100_000 + EARLY, 0..0, 1);
        lab.m.handle_update(update(OTHER, lab.early_v6.clone()));
        drain_route_chunks(&mut lab.m);
        let late = before(&mut lab);
        lab.m.pending_group_admitted.set_test_daemon_limit(room);
        for (source, family) in [(SOURCE, V4), (V6_WAITER, V6)] {
            for update in receive_only_waiter(peer_v4(source), 1, &[family]) {
                lab.m.handle_update(update);
            }
        }
        lab.routes(SOURCE, 0..late, 0..0, 1);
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
        // It keeps its routes when its session ends.
        self.m
            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer: peer_v4(CLIENTS[at]),
                session_id: session,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved([V4, V6]),
                peer_enhanced_refresh: true,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        self.m.handle_update(up);
        let new = Receiver {
            rx,
            session,
            denied,
            limited,
            early,
            rejoined: None,
            rows: BTreeMap::new(),
            kept: BTreeSet::new(),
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
        // It holds for what is sent from now on.
        self.read();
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
        // A client that waits for its group's table gets the policy when it
        // registers, and the command says that it has not yet.
        let registered = self.m.outbound_peers.contains_key(&peer_v4(CLIENTS[0]));
        assert_eq!(answer.try_recv().unwrap().is_ok(), registered);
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
                let mut full = vec![];
                // A client that waits for its group's table has no writer yet.
                if self.m.outbound_peers.contains_key(&peer) {
                    full = super::super::outbound_prefix_limits::fill_writer(&self.m, peer);
                }
                full.truncate(full.len().saturating_sub(room));
                self.step(Step::Leave);
                self.step(Step::Add);
                self.step(Step::Change);
                self.m.resync_dirty_peers_bounded();
                drop(full);
            }
            Step::Slow(slow) => {
                self.m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id,
                    slow,
                });
                while self.m.slow_handoff_runnable() {
                    self.m.advance_slow_handoff();
                }
                assert_eq!(self.m.grouped_member_of(peer).is_none(), slow);
                self.clients[0].rejoined = (!slow).then_some(session_id);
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

    /// From now on, tables are built and go out in pages of 32 routes.
    fn page_tables(&mut self) {
        crate::loc_rib::TEST_PAGE_ROWS.set(32);
        self.m.initial_member_replays.min_routes = Some(1);
        self.m.first_group_build_min_routes = 1;
    }

    /// The next page, and the clients read.
    fn page(&mut self) {
        self.m.wake_initial_member_replay();
        self.m.advance_pending_initial_registration();
        // What the client left, and what waited for that or for a new table.
        drain_source_departure(&mut self.m);
        drain_route_chunks(&mut self.m);
        drain_unicast_release(&mut self.m);
        self.read();
    }

    fn read(&mut self) {
        for (at, client) in self.clients.iter_mut().enumerate() {
            let limits = self.m.outbound_prefix_limit_rows(peer_v4(CLIENTS[at]));
            let most = limits.first().and_then(|row| row.limit);
            let most = most.unwrap_or(u32::MAX) as usize;
            while let Ok(update) = client.rx.try_recv() {
                for (prefix, _) in update.unicast_withdrawals() {
                    client.rows.remove(prefix);
                }
                for row in update.announce.iter() {
                    client.received += 1;
                    client.kept.remove(&row.prefix);
                    client.rows.insert(row.prefix, row.communities().to_vec());
                }
                for end in &update.end_of_rib {
                    let gone = client.kept.extract_if(.., |key| prefix_family(key) == *end);
                    for prefix in gone {
                        client.rows.remove(&prefix);
                    }
                }
                let v4 = client.v4();
                assert!(v4 <= most, "{}: {v4} of {most}", self.context);
            }
        }
    }

    fn settle(&mut self) {
        for _ in 0..TICKS {
            self.m.resync_dirty_peers_bounded();
            self.page();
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
            for row in &self.early_v6 {
                assert_eq!(v6.contains_key(&row.prefix), client.early, "{context}");
            }
            assert_eq!(v6.contains_key(&host), injected, "{context}: blackhole");
            let early = v6_rows(30).iter().any(|row| v6.contains_key(&row.prefix));
            assert!(!early, "{context}: a route of the held family");
            // Without a record, nothing counts the changes of a client that
            // joined in the hold. Reads then show the table of its group, with
            // the held rows that the client has not got.
            if !client.early && self.m.initial_group_admitted_counts(peer).is_none() {
                continue;
            }
            // A join of a group before the client's resync is done leaves the
            // count unknown. Reads then show the table of the group.
            if client.rejoined.is_some() {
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
            let early = self.early_v6.iter().cloned();
            for row in early.chain(v6_rows(30)).chain(injected) {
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

/// The same while tables go out in pages. A page skips the routes of the held
/// family, and a new policy builds the table of its group in pages too.
#[test]
fn events_beside_a_hold_reach_clients_in_pages() {
    for (room, turns) in [(0, 0), (0, 2), (8_000, 2)] {
        for first in STEPS {
            for second in STEPS {
                let steps = [first, second];
                let mut lab = Lab::new(room, format!("room {room}, {turns} turns"));
                lab.page_tables();
                lab.step(first);
                for _ in 0..turns {
                    lab.page();
                }
                lab.step(second);
                lab.settle();
                lab.settle();
                assert!(lab.m.first_group_build.is_none(), "{steps:?}");
                lab.check(&steps);
                lab.finish(&steps);
            }
        }
    }
}

/// A client joins in the hold, and its record of sent routes runs out of room
/// while its pages go out or while the table of its group is still built. It
/// then gets the released family whole, in one pass, and after that its changes.
#[test]
fn a_record_refused_during_the_pages_costs_one_whole_pass() {
    use super::super::grouped_move_work::measured;
    let mut reached = [0; 2];
    for (denied, pages, room) in [false, true].into_iter().flat_map(|denied| {
        [0, 3, 10, 15, 20, 25]
            .into_iter()
            .flat_map(move |pages| [0, 6_000].map(|room| (denied, pages, room)))
    }) {
        for event in STEPS {
            let context = format!("denied {denied}, {pages} pages, room {room}");
            let mut lab = Lab::new(usize::MAX, context);
            lab.page_tables();
            if denied {
                // Its group has no other client, so its table is built first.
                lab.step(Step::Deny);
                lab.settle();
            }
            lab.step(Step::Reconnect);
            for _ in 0..pages {
                lab.page();
            }
            let peer = peer_v4(CLIENTS[0]);
            let building = lab.m.first_group_build.is_some();
            let in_pages = lab.m.is_initial_member_replay(peer);
            lab.m.pending_group_admitted.set_test_daemon_limit(room);
            lab.step(Step::Add);
            lab.step(event);
            lab.settle();
            lab.settle();
            // The pages sent a part of the table, and the pass sends it whole.
            let sends_again = matches!(
                event,
                Step::Refresh | Step::Resend | Step::Limit(_) | Step::Full(_) | Step::Wide
            );
            let most = lab.clients[0].rows.len() + (EARLY + LATE + 20) as usize;
            let received = lab.clients[0].received;
            assert!(
                sends_again || received <= most,
                "{} {event:?}: {received} rows, {most} at most",
                lab.context
            );
            let steps = [Step::Add, event];
            lab.check(&steps);
            let refused = !lab.m.pending_group_admitted.contains_key(&peer)
                && lab.m.dirty_peers.contains(&peer);
            reached[0] += usize::from(building);
            reached[1] += usize::from(in_pages && refused);
            let refusals_before = refusals(&lab.m.metrics);
            let received = lab.clients[0].received;
            let ((), later) = measured(|| lab.settle());
            let context = &lab.context;
            assert_eq!(later.total("resync table rows"), 0, "{context} {event:?}");
            assert_eq!(lab.clients[0].received, received, "{context} {event:?}");
            assert!(
                refusals(&lab.m.metrics) - refusals_before < 0.5,
                "{context}"
            );
            lab.finish(&steps);
        }
    }
    assert!(reached.iter().all(|count| *count > 0), "{reached:?}");
}

/// A policy reload builds the new table of the clients' group in pages. Meanwhile
/// a client without a record is still owed its whole pass, or has had it. It
/// gets that pass from the old table, and then the new policy.
#[test]
fn a_whole_pass_beside_a_table_that_is_being_built() {
    use super::super::grouped_move_work::measured;
    use super::super::outbound_prefix_limits::fill_writer;
    use super::super::update_groups::{
        batch_replacements, community_chain, finish_paced_replacements,
    };
    for (full, turns) in [0, 1, 4, 8]
        .into_iter()
        .flat_map(|turns| [None, Some(0), Some(2), Some(100)].map(|full| (full, turns)))
    {
        for event in [
            Step::Leave,
            Step::Add,
            Step::Refresh,
            Step::Resend,
            Step::Host,
        ] {
            let context = format!("writer full for {full:?} turns, event after {turns}");
            let mut lab = Lab::with_early_v6(0, vec![], context);
            // The second client joins in the hold and is owed nothing.
            let client = peer_v4(CLIENTS[1]);
            let session_id = lab.clients[1].session;
            let down = RibUpdate::PeerDown {
                peer: client,
                session_id,
            };
            lab.m.handle_update(down);
            lab.connect(1, false);
            // The new policy only adds a community. It denies nothing here.
            lab.routes(SOURCE, 0..0, 0..128, 1);
            lab.routes(OTHER, 0..0, 100_000..100_001, 1);
            lab.settle();
            lab.check(&[]);
            lab.page_tables();

            let (mut slots, mut passes) = (vec![], 0);
            if full.is_some() {
                slots = fill_writer(&lab.m, peer_v4(CLIENTS[0]));
                lab.step(Step::Leave);
            }
            let policy = community_chain(7);
            let (reply, mut response) = oneshot::channel();
            let command = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&CLIENTS.map(peer_v4), &policy),
                reply,
            };
            lab.m.accept_authoritative_replacement(command);
            let context = lab.context.clone();
            assert!(lab.m.first_group_build.is_some(), "{context}: no build");
            for turn in 0..200 {
                if turn == turns {
                    lab.step(event);
                }
                if full == Some(turn) {
                    slots.clear();
                }
                let building = lab.m.first_group_build.is_some();
                let ((), work) = measured(|| {
                    lab.m.resync_dirty_peers_bounded();
                });
                passes += usize::from(building && work.total("resync table rows") > 0);
                lab.page();
                while lab.m.optional_destination_retirement_active() {
                    lab.m.advance_optional_destination_retirement();
                }
            }
            assert!(lab.m.first_group_build.is_none(), "{context}");
            let owed = usize::from(full.is_some_and(|turns| turns < 100));
            assert_eq!(passes, owed, "{context} {event:?}: passes beside the build");
            let pending = response.try_recv().unwrap().unwrap();
            finish_paced_replacements(&mut lab.m, pending, &policy);
            for client in &mut lab.clients {
                client.denied = true;
            }
            lab.settle();
            lab.check(&[event]);
            lab.finish(&[event]);
        }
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
        if !add_path && room == 0 {
            let sent = m.grouped_vpn_advertised_lens(peer);
            assert_eq!(sent, Some([vpn, 0]), "{context}");
            // An early client's count includes its frozen IPv6 rows.
            if early {
                let shown = m.neighbor_rib_snapshot(peer).advertised_count;
                assert_eq!(shown, got.len(), "{context}");
            }
        }
        let ends = &[V4, VPN, V6][..if early { 3 } else { 2 }];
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

/// The new policy denies one route and changes no other. The record goes after
/// the client has moved to its new update group and before its pass. That pass
/// only names the difference, so it is not a count of what the client has.
#[test]
fn a_pass_that_names_only_the_difference_is_not_counted() {
    let peer = peer_v4(CLIENTS[0]);
    let mut lab = Lab::new(usize::MAX, String::new());
    let [before, received] = [lab.clients[0].rows.len(), lab.clients[0].received];
    lab.m.pending_group_admitted.set_test_daemon_limit(0);
    let (reply, _) = oneshot::channel();
    lab.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: Some(deny_prefixes_chain(&[make_indexed_route(0, SOURCE).prefix])),
        reply,
    });
    lab.step(Step::Add);
    assert!(lab.m.initial_group_admitted(peer).is_none());
    assert!(lab.m.pending_regroup_baseline.contains_key(&peer));
    lab.settle();
    let client = &lab.clients[0];
    assert_eq!(client.rows.len(), before - 1 + 10);
    assert_eq!(client.received, received + 10, "only the new routes");
    assert_eq!(lab.m.initial_group_admitted_counts(peer), None);
}

/// A client misses withdrawals behind a full writer, and then its IPv4 table
/// is replayed. A replay names only the routes that it should have, so until
/// the withdrawals are out too, the client can have more. Its maximum holds at
/// every message, and a lower maximum than it has is refused. After each tick,
/// no count says that it has fewer.
#[test]
fn a_replay_beside_a_hold_counts_the_withdrawals_that_the_client_missed() {
    use super::super::outbound_prefix_limits::fill_writer;
    const FULL: u32 = EARLY + LATE;
    #[derive(Clone, Copy, Debug)]
    enum Replay {
        Raise,
        Remove,
        Refresh,
    }
    for room in [0, 8_000, usize::MAX] {
        for replay in [Replay::Raise, Replay::Remove, Replay::Refresh] {
            for limit_first in [None, Some(false), Some(true)] {
                for new in [0, 10, 25, 60] {
                    let context =
                        format!("room {room}, {replay:?}, limit first {limit_first:?}, {new} new");
                    let mut lab = Lab::new(room, context.clone());
                    let peer = peer_v4(CLIENTS[0]);
                    assert_eq!(lab.clients[0].v4(), FULL as usize, "{context}");
                    if limit_first == Some(true) {
                        lab.limit(Some(FULL));
                        lab.step(Step::Add);
                        lab.settle();
                        assert!(lab.m.outbound_blocking(peer, Afi::Ipv4), "{context}");
                    }
                    let full = fill_writer(&lab.m, peer);
                    lab.step(Step::Leave);
                    if limit_first == Some(false) {
                        lab.limit(Some(FULL));
                    }
                    lab.routes(SOURCE, 1_000..1_000 + new, 0..0, 1);
                    drop(full);
                    match replay {
                        Replay::Raise => lab.limit(Some(FULL + 5)),
                        Replay::Remove => lab.limit(None),
                        Replay::Refresh => lab.step(Step::Refresh),
                    }
                    for _ in 0..TICKS {
                        lab.read();
                        let has = lab.clients[0].v4();
                        if let Some(counts) = lab.m.initial_group_admitted_counts(peer) {
                            assert!(counts[0] >= has, "{context}: {counts:?} of {has}");
                        }
                        lab.m.drain_outbound_limit_recovery();
                        lab.read();
                        let has = lab.clients[0].v4();
                        let limit = lab.m.outbound_prefix_limit_rows(peer)[0].limit;
                        lab.limit(Some(u32::try_from(has).unwrap() - 1));
                        let after = lab.m.outbound_prefix_limit_rows(peer)[0].limit;
                        assert_eq!(limit, after, "{context}: below {has} routes");
                        lab.m.resync_dirty_peers_bounded();
                    }
                    lab.settle();
                    lab.check(&[]);
                    lab.finish(&[]);
                }
            }
        }
    }
}

/// The released family has no route for the client, and a blackhole route of
/// the held one waits because nothing proves whether the client has it. No tick
/// builds the table again.
#[test]
fn an_empty_released_family_costs_one_pass() {
    use super::super::grouped_move_work::measured;
    for room in [0, usize::MAX] {
        for left in [false, true] {
            let context = format!("room {room}, its routes left in the hold {left}");
            let mut lab = Lab::after(room, early_v6(), context, |lab| {
                if left {
                    return LATE;
                }
                lab.routes(OTHER, 0..0, 100_000..100_000 + EARLY, 1);
                lab.settle();
                0
            });
            if left {
                lab.routes(SOURCE, 0..0, 0..LATE, 1);
                lab.routes(OTHER, 0..0, 100_000..100_000 + EARLY, 1);
                lab.settle();
            }
            lab.step(Step::Wide);
            lab.settle();
            // The count that reads show has that route.
            assert!(lab.clients.iter().all(|client| client.v4() == 0));
            let refused = refusals(&lab.m.metrics);
            let ((), later) = measured(|| lab.settle());
            let context = &lab.context;
            assert_eq!(later.total("resync table rows"), 0, "{context}: passes");
            assert!(refusals(&lab.m.metrics) - refused < 0.5, "{context}");
            lab.finish(&[]);
        }
    }
}

/// A maximum goes while the client owes a resync, which then sends the routes
/// that it withheld. The released family goes out once.
#[test]
fn a_removed_maximum_beside_a_hold_costs_one_pass() {
    use super::super::outbound_prefix_limits::fill_writer;
    for room in [0, usize::MAX] {
        let mut lab = Lab::new(room, format!("room {room}"));
        lab.limit(Some(EARLY + LATE));
        lab.step(Step::Add);
        lab.settle();
        lab.check(&[]);
        let full = fill_writer(&lab.m, peer_v4(CLIENTS[0]));
        lab.step(Step::Leave);
        lab.limit(None);
        drop(full);
        let before = lab.clients[0].received;
        lab.settle();
        lab.check(&[]);
        let received = lab.clients[0].received - before;
        let most = lab.clients[0].v4();
        assert!(received <= most, "{}: {received} of {most}", lab.context);
        assert!(!lab.m.outbound_limit_recovery_pending(), "{}", lab.context);
        lab.finish(&[]);
    }
}

/// A raised maximum of the held family waits for its release. Changes of the
/// released family still go out on their own.
#[test]
fn a_maximum_of_the_held_family_does_not_repeat_the_released_one() {
    use super::super::grouped_move_work::measured;
    use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
    let peer = peer_v4(CLIENTS[0]);
    for room in [0, usize::MAX] {
        for removed in [false, true] {
            let mut lab = Lab::new(room, format!("room {room}, removed {removed}"));
            let limit = |lab: &mut Lab, most: Option<u32>| {
                lab.txn += 1;
                let rows: Vec<_> = most.iter().map(|most| (peer, None, Some(*most))).collect();
                prepare(&mut lab.m, lab.txn, limit_config(&rows, &[])).unwrap();
                apply(&mut lab.m, lab.txn, true).unwrap();
            };
            limit(&mut lab, Some(50));
            limit(&mut lab, (!removed).then_some(60));
            lab.settle();
            let context = lab.context.clone();
            assert_eq!(
                lab.m.outbound_limit_recovery_for(peer),
                [Afi::Ipv6],
                "{context}"
            );
            let received = lab.clients[0].received;
            let ((), later) = measured(|| {
                for _ in 0..5 {
                    lab.step(Step::Add);
                    lab.step(Step::Leave);
                    lab.settle();
                }
            });
            assert_eq!(later.total("resync table rows"), 0, "{context}: passes");
            assert_eq!(lab.clients[0].received - received, 50, "{context}");
            lab.finish(&[]);
        }
    }
}

/// A client without a record is isolated as slow in the hold, before or after
/// something else happens, and may be back in its group before the release. It
/// follows the released family like the others.
#[test]
fn a_slow_client_without_a_record_follows_the_released_family() {
    for event in STEPS {
        for steps in [
            vec![Step::Slow(true), event],
            vec![event, Step::Slow(true)],
            vec![Step::Slow(true), event, Step::Slow(false)],
            vec![Step::Slow(true), Step::Slow(false), event],
        ] {
            for apart in [false, true] {
                let mut lab = Lab::new(0, format!("slow, apart {apart}"));
                for step in &steps {
                    lab.step(*step);
                    if apart {
                        lab.settle();
                    }
                }
                lab.settle();
                lab.check(&steps);
                if lab.clients[0].rejoined.is_none() {
                    let has = u32::try_from(lab.clients[0].rows.len()).unwrap();
                    let peer = CLIENTS[0].to_string();
                    let shown = ["ipv4_unicast", "ipv6_unicast"].map(|family| {
                        let labels = [("peer", peer.as_str()), ("family", family)];
                        gauge_metric_value(&lab.m.metrics, "bgp_rib_adj_out_prefixes", &labels)
                    });
                    let shown = shown.iter().sum::<f64>() - f64::from(has);
                    assert!(shown.abs() < 0.5, "{steps:?}: metric {shown} off {has}");
                }
                let before = (refusals(&lab.m.metrics), lab.clients[0].received);
                lab.settle();
                let after = (refusals(&lab.m.metrics), lab.clients[0].received);
                assert!(after.0 - before.0 < 0.5, "{steps:?}: refused again");
                assert_eq!(after.1, before.1, "{steps:?}: sent again");
                lab.finish(&steps);
            }
        }
    }
}

/// A blackhole host route, IPv4 or IPv6.
fn host_blackhole(slot: usize) -> Route {
    let mut row = blackhole(false);
    let address = Ipv6Addr::new(0x2001, 0xdb8, 0xfffd, 0, 0, 0, 0, 1);
    row.prefix = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32)),
        Prefix::V6(Ipv6Prefix::new(address, 128)),
    ][slot];
    if slot == 0 {
        row.next_hop = Ipv4Addr::LOCALHOST.into();
    }
    row
}

impl Lab {
    /// A new export policy that denies blackholes or allows them, for all
    /// clients `together` or for the first one.
    fn blackhole_policy(&mut self, denied: bool, together: bool) {
        use super::super::update_groups::{
            batch_replacements, deny_statement, finish_paced_replacements,
        };
        let mut policy = deny_prefixes_chain(&[]);
        if denied {
            let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            deny.prefix = None;
            deny.match_community = vec![rustbgpd_policy::CommunityMatch::Standard {
                value: rustbgpd_wire::COMMUNITY_BLACKHOLE,
            }];
            policy.policies[0].policy.entries.push(deny);
        }
        if together {
            let (reply, mut response) = oneshot::channel();
            self.m
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: batch_replacements(&CLIENTS.map(peer_v4), &policy),
                    reply,
                });
            let pending = response.try_recv().unwrap().unwrap();
            finish_paced_replacements(&mut self.m, pending, &policy);
        } else {
            let (reply, _) = oneshot::channel();
            self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer: peer_v4(CLIENTS[0]),
                expected_registration: None,
                export_policy: Some(policy),
                reply,
            });
        }
    }

    fn delete(&mut self, prefix: Prefix) {
        let (reply, _) = oneshot::channel();
        self.m.handle_update(RibUpdate::WithdrawInjected {
            prefix,
            path_id: 0,
            allow_missing: true,
            owner: String::new(),
            override_owner: false,
            reply,
        });
    }
}

/// What happens to the client after a new policy has denied its blackhole.
#[derive(Clone, Copy, Debug, PartialEq)]
enum After {
    Stays,
    /// It reads the change late.
    FullWriter,
    /// Its session ends before it reads the change, and it returns in the hold.
    Returns,
    /// The same, but the change was never queued.
    FullWriterAndReturns,
}

/// A new policy denies blackholes in the hold. The client loses its one at
/// once, also in the family that is held, with a record of sent routes and
/// without. A learned route at the same prefix follows as soon as its family
/// is released.
fn a_denied_blackhole_leaves(room: usize, early: bool, slot: usize, together: bool, after: After) {
    use super::super::outbound_prefix_limits::fill_writer;
    let peer = peer_v4(CLIENTS[0]);
    for learned in [false, true] {
        let context = format!(
            "room {room}, before the hold {early}, slot {slot}, together {together}, {after:?}, \
             learned {learned}"
        );
        let mut lab = Lab::new(room, context.clone());
        if !early {
            lab.step(Step::Reconnect);
            lab.settle();
        }
        let row = host_blackhole(slot);
        let prefix = row.prefix;
        lab.inject(row.clone());
        lab.settle();
        assert!(lab.clients[0].rows.contains_key(&prefix), "{context}");
        let has_record = lab.m.initial_group_admitted(peer).is_some();
        assert_eq!(has_record, room > 0, "{context}");

        let full = [After::FullWriter, After::FullWriterAndReturns].contains(&after);
        let full = full.then(|| fill_writer(&lab.m, peer));
        lab.blackhole_policy(true, together);
        lab.m.resync_dirty_peers_bounded();
        if learned {
            let mut route = row;
            set_peer(&mut route, peer_v4(OTHER));
            route.origin_type = crate::route::RouteOrigin::Ibgp;
            route.attributes = v6_rows(1)[0].attributes.clone();
            lab.m.handle_update(update(OTHER, vec![route]));
            drain_route_chunks(&mut lab.m);
        }
        lab.delete(prefix);
        let returns = [After::Returns, After::FullWriterAndReturns].contains(&after);
        if returns {
            let kept = std::mem::take(&mut lab.clients[0].rows);
            lab.step(Step::Reconnect);
            lab.clients[0].kept = kept.keys().copied().collect();
            lab.clients[0].rows = kept;
        }
        drop(full);
        lab.settle();
        assert!(lab.m.selection_deferred(V6), "{context}");
        let has = lab.clients[0].rows.contains_key(&prefix);
        // What a returned client has may be the learned route, so it stays
        // until the family is released.
        if !(returns && learned && slot == 1) {
            assert_eq!(has, learned && slot == 0, "{context}: in the hold");
        }
        lab.m.handle_update(end_of_rib(V6_WAITER, V6));
        drain_unicast_release(&mut lab.m);
        lab.settle();
        let has = lab.clients[0].rows.get(&prefix);
        let want = learned.then(Vec::new);
        assert_eq!(has, want.as_ref(), "{context}: at the end");
        assert!(!lab.m.dirty_peers.contains(&peer), "{context}");
    }
}

#[test]
fn a_denied_blackhole_leaves_a_client_without_a_record_in_the_hold() {
    for room in [0, usize::MAX] {
        for early in [false, true] {
            for slot in [0, 1] {
                for together in [false, true] {
                    for after in [
                        After::Stays,
                        After::FullWriter,
                        After::Returns,
                        After::FullWriterAndReturns,
                    ] {
                        a_denied_blackhole_leaves(room, early, slot, together, after);
                    }
                }
            }
        }
    }
}

/// A policy change sends all clients a blackhole, and then the hold begins. No
/// record says so, but the local route's own mark on each client does. When the
/// blackhole is deleted or denied, it leaves in the hold.
#[test]
fn a_blackhole_from_a_policy_change_before_the_hold_leaves_without_a_record() {
    for room in [0, usize::MAX] {
        for slot in [0, 1] {
            for slow in [false, true] {
                for denied in [false, true] {
                    let context =
                        format!("room {room}, slot {slot}, slow {slow}, denied again {denied}");
                    let row = host_blackhole(slot);
                    let prefix = row.prefix;
                    let mut lab = Lab::after(room, early_v6(), context.clone(), |lab| {
                        lab.blackhole_policy(true, true);
                        lab.inject(row);
                        lab.settle();
                        assert!(!lab.clients[0].rows.contains_key(&prefix));
                        lab.blackhole_policy(false, true);
                        LATE
                    });
                    let peer = peer_v4(CLIENTS[0]);
                    let has = |lab: &Lab| lab.clients[0].rows.contains_key(&prefix);
                    assert!(has(&lab), "{context}");
                    let has_record = lab.m.initial_group_admitted(peer).is_some();
                    assert_eq!(has_record, room > 0, "{context}");
                    if slow {
                        lab.step(Step::Slow(true));
                    }
                    if denied {
                        lab.blackhole_policy(true, true);
                    } else {
                        lab.delete(prefix);
                    }
                    lab.settle();
                    assert!(lab.m.selection_deferred(V6), "{context}");
                    assert!(!has(&lab), "{context}: in the hold");
                    lab.m.handle_update(end_of_rib(V6_WAITER, V6));
                    drain_unicast_release(&mut lab.m);
                    lab.settle();
                    assert!(!has(&lab), "{context}: at the end");
                    assert!(!lab.m.dirty_peers.contains(&peer), "{context}");
                }
            }
        }
    }
}

mod advertised_count;
mod repeated_pass;

/// A client that connects while one family waits is not sent the routes of
/// that family that its group already has. Neither a changed route nor the
/// start of the other family's wait may count them.
#[test]
fn a_client_without_the_waiting_familys_routes_is_not_counted_as_its_group() {
    let (_tx, rx) = mpsc::channel(64);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: [(SOURCE, V4), (V6_WAITER, V6)]
                .map(|(peer, family)| SelectionDeferralWaiterConfig {
                    peer: peer_v4(peer).into(),
                    families: vec![family],
                })
                .into(),
        });
    m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
    let (up, _first) = client_up(CLIENTS[1], &[V4, V6]);
    m.handle_update(up);
    let mut v4 = v4_rows(20);
    for row in &mut v4 {
        set_peer(row, peer_v4(OTHER));
    }
    m.handle_update(update(OTHER, v4.clone()));
    m.handle_update(update(OTHER, early_v6()));
    drain_route_chunks(&mut m);
    m.pending_group_admitted.set_test_daemon_limit(0);

    let hold = |m: &mut RibManager, waiter, family| {
        for update in receive_only_waiter(peer_v4(waiter), 1, &[family]) {
            m.handle_update(update);
        }
        assert!(m.selection_deferred(family));
    };
    hold(&mut m, V6_WAITER, V6);
    let (up, mut client) = client_up(CLIENTS[0], &[V4, V6]);
    m.handle_update(up);
    let peer = peer_v4(CLIENTS[0]);
    let counts = |m: &RibManager| {
        let record = m.live_sessions[&peer].last().unwrap();
        record
            .selection_initial_admitted_valid
            .then_some(record.selection_initial_admitted)
    };
    assert_eq!(counts(&m), Some([20, 0, 0, 0, 20, 0, 20, 0]));
    // The changed host route makes only the count of host routes unknown.
    let mut changed = v4[0].clone();
    changed.attributes = AttrSet::new(
        (changed.attributes.iter().cloned())
            .chain([PathAttribute::Communities(vec![7])])
            .collect(),
    );
    m.handle_update(update(OTHER, vec![changed]));
    drain_route_chunks(&mut m);
    let sent = Some([20, 0, 0, 0, 20, 0, usize::MAX, 0]);
    assert_eq!(counts(&m), sent);

    hold(&mut m, SOURCE, V4);
    let mut rows = BTreeSet::new();
    while let Ok(update) = client.try_recv() {
        rows.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(rows.len(), 20, "only IPv4 routes were sent");
    let sent = Some([20, 0, 0, 0, 20, 0, 20, 0]);
    assert_eq!(counts(&m), sent, "the group's routes were counted");
}
