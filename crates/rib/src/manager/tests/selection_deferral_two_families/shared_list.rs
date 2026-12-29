//! Clients that are up before the first awaited source share one key list
//! during the release. Each test acts in the middle of that release.

mod late_order;

use super::super::update_groups::batch_replacements;
use super::early_clients::{Table, early_client};
use super::*;
use crate::manager::update_groups::admitted_recovery::{
    AdmittedKeyView, AdmittedRecovery, SnapshotHandle,
};

const ROWS: u32 = 4_096;
const MARKER_CLIENT: u8 = 200;
const FEED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

struct Client {
    n: u8,
    session: u64,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: Table,
    /// Rows it was sent although it already had them unchanged.
    repeats: usize,
    /// It has no record any more, so a resync can withdraw a row twice.
    lost_record: bool,
}

impl Client {
    fn up(m: &mut RibManager, n: u8, session: u64, families: &[(Afi, Safi)]) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let mut up = registration_with_sender(peer_v4(early_client(n)), session, tx);
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = families.to_vec();
        m.handle_update(up);
        Self {
            n,
            session,
            rx,
            table: Table::new(),
            repeats: 0,
            lost_record: false,
        }
    }

    fn id(&self) -> PeerId {
        peer_v4(early_client(self.n))
    }

    fn read(&mut self) {
        while let Ok(batch) = self.rx.try_recv() {
            for key in batch.unicast_withdrawals() {
                assert!(
                    self.table.remove(key).is_some() || self.lost_record,
                    "withdrew unsent {key:?}"
                );
            }
            for row in batch.announce.iter() {
                let new = (row.peer, row.next_hop);
                let old = self.table.insert((row.prefix, row.path_id), new);
                self.repeats += usize::from(old == Some(new));
            }
        }
    }
}

struct Rig {
    m: RibManager,
    clients: Vec<Client>,
    /// What the policy of the clients denies.
    denied: Vec<Prefix>,
}

fn v4_blackhole(prefix: Prefix) -> Route {
    let mut route = v6_blackhole();
    route.prefix = prefix;
    route.next_hop = IpAddr::V4(Ipv4Addr::LOCALHOST);
    route
}

fn waiter(address: Ipv4Addr, family: (Afi, Safi)) -> SelectionDeferralWaiterConfig {
    SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    }
}

impl Rig {
    /// `count` clients with `families` are up before both awaited sources.
    /// Nothing is released yet.
    fn held(rows: u32, count: u8, families: &[(Afi, Safi)]) -> Self {
        Self::held_after(vec![], rows, &vec![families; usize::from(count)])
    }

    /// The same after a neighbor that nobody waits for sent `early`.
    fn held_after(early: Vec<Route>, rows: u32, clients: &[&[(Afi, Safi)]]) -> Self {
        let (_tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(2),
                waiters: vec![waiter(SOURCE, V4), waiter(V6_WAITER, V6)],
            });
        register_test_peer(&mut m, peer_v4(FEED), 1);
        let clients = (0..).zip(clients);
        let clients = clients.map(|(n, families)| Client::up(&mut m, n, 1, families));
        let clients = clients.collect();
        let mut rig = Self {
            m,
            clients,
            denied: vec![],
        };
        rig.feed(early);
        let m = &mut rig.m;
        for (source, family) in [(SOURCE, V4), (V6_WAITER, V6)] {
            for event in receive_only_waiter(peer_v4(source), 1, &[family]) {
                m.handle_update(event);
            }
        }
        m.handle_update(update(SOURCE, v4_rows(rows)));
        drain_route_chunks(m);
        assert!(m.selection_deferred(V4) && m.selection_deferred(V6));
        rig
    }

    /// The IPv4 release has sent some of its pages.
    fn mid_release(rows: u32, count: u8, families: &[(Afi, Safi)]) -> Self {
        let mut rig = Self::held(rows, count, families);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.advance_past(0);
        rig.read();
        for client in &rig.clients {
            assert!(!client.table.is_empty() && client.table.len() < rows as usize);
        }
        assert_eq!(rig.lists(), 1);
        rig
    }

    /// The IPv6 release is over and the IPv4 one has sent some of its pages.
    /// Both lists are in use.
    fn mid_second_release(rows: u32, count: u8) -> Self {
        let mut rig = Self::held(rows, count, &[V4, V6]);
        rig.release_v6(3_000);
        rig.settle();
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.advance_past(3_000);
        assert!(rig.clients[0].table.len() < 3_000 + rows as usize);
        assert_eq!(rig.links(), [2, 1]);
        rig
    }

    /// The IPv6 routes come and their hold ends.
    fn release_v6(&mut self, rows: u16) {
        self.m.handle_update(update(V6_WAITER, v6_rows(rows)));
        drain_route_chunks(&mut self.m);
        self.m.handle_update(end_of_rib(V6_WAITER, V6));
    }

    /// Live lists, and those with a link.
    fn links(&self) -> [usize; 2] {
        let records = &self.m.pending_group_admitted;
        [records.replay_universes(), records.linked_lists()]
    }

    /// The keys that client `at` has in the lists and noted itself.
    fn noted(&self, at: usize) -> Option<[usize; 2]> {
        let record = self.m.pending_group_admitted.get(&self.clients[at].id());
        record.map(AdmittedKeyView::shape)
    }

    /// Release at least one whole page more than `sent` rows.
    fn advance_past(&mut self, sent: usize) {
        while self.m.release_delivery_pending() || {
            self.read();
            self.clients[0].table.len() <= sent
        } {
            assert!(self.m.unicast_release_runnable());
            self.m.advance_unicast_release();
        }
    }

    fn lists(&self) -> usize {
        self.m.pending_group_admitted.replay_universes()
    }

    fn read(&mut self) {
        let records = &self.m.pending_group_admitted;
        for client in &mut self.clients {
            client.read();
            // Its record, while it has one, is the table it was sent.
            if let Some(record) = records.get(&client.id()) {
                let mut sent = client.table.keys();
                assert!(
                    record.len() == client.table.len()
                        && sent.all(|&(p, id)| record.contains(&ExactExportKey::Unicast(p, id))),
                    "client {}: {} noted, {} sent",
                    client.n,
                    record.len(),
                    client.table.len()
                );
            }
        }
        assert_eq!(records.keys_noted_twice(), 0);
        records.check_accounting();
        crate::manager::tests::unicast_prefix_peers::check_counts(&self.m);
    }

    fn settle(&mut self) {
        for _ in 0..32 {
            drain_route_chunks(&mut self.m);
            drain_unicast_release(&mut self.m);
            for _ in 0..16 {
                self.m.service_initial_member_replay();
            }
            drain_resync_ticks(&mut self.m);
            self.read();
        }
    }

    /// After the release, every client has the table a new session gets in
    /// one turn, and nothing is left of the records and their list.
    fn check(&mut self, what: &str, families: &[(Afi, Safi)]) {
        for (source, family) in [(SOURCE, V4), (V6_WAITER, V6)] {
            self.m.handle_update(end_of_rib(source, family));
        }
        self.settle();
        let fresh = Client::up(&mut self.m, MARKER_CLIENT, 1, families);
        let id = fresh.id();
        self.clients.push(fresh);
        if !self.denied.is_empty() {
            self.set_policy(&[id]);
        }
        // A long table comes in pages as its channel is read.
        let mut had = None;
        while had != self.clients.last().map(|fresh| fresh.table.len()) {
            had = self.clients.last().map(|fresh| fresh.table.len());
            self.settle();
        }
        let fresh = self.clients.pop().unwrap();
        for client in &self.clients {
            assert!(!self.m.dirty_peers.contains(&client.id()), "{what}");
            let sizes = (client.table.len(), fresh.table.len());
            assert!(
                client.table == fresh.table,
                "{what}: {} {sizes:?}",
                client.n
            );
        }
        let exact = crate::manager::tests::unicast_prefix_peers::check_counts(&self.m);
        assert!(exact, "{what}: a prefix that nobody holds is counted");
        assert_eq!(self.lists(), 0, "{what}: the list outlives its clients");
        assert_eq!(
            self.m.pending_group_admitted.bytes(),
            AdmittedRecovery::new().bytes(),
            "{what}: bytes stay charged"
        );
    }

    fn repeats(&self) -> Vec<usize> {
        self.clients.iter().map(|client| client.repeats).collect()
    }

    fn down(&mut self, at: usize) -> Client {
        let client = self.clients.remove(at);
        self.m.handle_update(RibUpdate::PeerDown {
            peer: client.id(),
            session_id: client.session,
        });
        client
    }

    fn change(&mut self, announced: Vec<Route>, gone: Vec<(Prefix, u32)>) {
        let mut message = update(SOURCE, announced);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut message else {
            unreachable!()
        };
        *withdrawn = gone;
        self.m.handle_update(message);
        drain_route_chunks(&mut self.m);
    }

    fn refresh(&mut self, at: usize) {
        self.m.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: self.clients[at].id(),
            session_id: self.clients[at].session,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
    }

    fn resend(&mut self, at: usize) {
        let (reply, _response) = oneshot::channel();
        self.m.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: self.clients[at].id(),
            reply,
            done: None,
        });
    }

    /// A neighbor that nobody waits for sends `rows`. They stay when an
    /// awaited one connects again.
    fn feed(&mut self, mut rows: Vec<Route>) {
        for row in &mut rows {
            set_peer(row, peer_v4(FEED));
        }
        self.m.handle_update(update(FEED, rows));
        drain_route_chunks(&mut self.m);
    }

    /// The awaited IPv4 neighbor opens a second connection. IPv4 waits again.
    fn second_connection(&mut self, session: u64) {
        for event in receive_only_waiter(peer_v4(SOURCE), session, &[V4]) {
            self.m.handle_update(event);
        }
        assert!(!self.m.unicast_release_runnable(), "the walk goes on");
    }

    /// The second connection comes and goes. The first one then owes a
    /// refresh. What is selected goes out all the same.
    fn falls_back(&mut self, session: u64) {
        self.second_connection(session);
        self.connection_goes(session);
    }

    fn connection_goes(&mut self, session_id: u64) {
        let peer = peer_v4(SOURCE);
        self.m
            .handle_update(RibUpdate::PeerDown { peer, session_id });
    }

    fn refreshed(&mut self) {
        let (peer, session_id, (afi, safi)) = (peer_v4(SOURCE), 1, V4);
        for event in [
            RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            },
            RibUpdate::EndRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            },
        ] {
            self.m.handle_update(event);
        }
    }

    /// The client is isolated as slow and leaves its group.
    fn slow(&mut self, at: usize) {
        let peer = self.clients[at].id();
        self.m.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: self.clients[at].session,
            slow: true,
        });
        while self.m.slow_handoff_runnable() {
            self.m.advance_slow_handoff();
        }
        assert!(self.m.grouped_member_of(peer).is_none());
    }

    /// One policy change for all clients.
    fn deny(&mut self, prefixes: &[Prefix]) {
        self.denied = prefixes.to_vec();
        let clients: Vec<_> = self.clients.iter().map(Client::id).collect();
        self.set_policy(&clients);
    }

    fn set_policy(&mut self, clients: &[PeerId]) {
        while self.m.advance_denial_scans() {}
        while self.m.optional_destination_retirement_active() {
            self.m.advance_optional_destination_retirement();
        }
        let policy = deny_prefixes_chain(&self.denied);
        let (reply, mut response) = oneshot::channel();
        self.m
            .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(clients, &policy),
                reply,
            });
        // A hold hands the clients back for one command each.
        let mut pending = response.try_recv().unwrap().unwrap();
        while !pending.is_empty() {
            let (reply, mut response) = oneshot::channel();
            self.m.handle_update(RibUpdate::ApplyPacedExportPolicies {
                replacements: batch_replacements(&pending, &policy),
                cost: None,
                reply,
            });
            let left = response.try_recv().unwrap().unwrap().pending;
            assert!(left.len() < pending.len());
            pending = left;
        }
        self.read();
    }

    fn inject(&mut self, route: Route) {
        let reply = oneshot::channel().0;
        self.m
            .handle_update(RibUpdate::InjectRoute { route, reply });
        self.read();
    }

    /// Delete an injected route.
    fn delete(&mut self, prefix: Prefix) {
        self.m.handle_update(RibUpdate::WithdrawInjected {
            prefix,
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply: oneshot::channel().0,
        });
    }

    /// Which of `prefixes` each client has as a blackhole.
    fn blackholes(&self, prefixes: [Prefix; 3]) -> [[bool; 3]; 3] {
        let blackhole = (crate::PeerId::LOCAL, IpAddr::V4(Ipv4Addr::LOCALHOST));
        [0, 1, 2].map(|at| {
            let table = &self.clients[at].table;
            prefixes.map(|prefix| table.get(&(prefix, 0)) == Some(&blackhole))
        })
    }

    /// The key list that the record of client `at` is on.
    fn list_of(&self, at: usize) -> Option<SnapshotHandle> {
        let records = &self.m.pending_group_admitted;
        records
            .record_pool(self.clients[at].id())
            .map(|(list, _)| list)
    }

    /// The words of the bits that the record of client `at` has.
    fn list_words(&self, at: usize) -> usize {
        let records = &self.m.pending_group_admitted;
        records.record_pool(self.clients[at].id()).unwrap().1
    }

    /// The clients `at` miss what `step` sends, behind full writers.
    fn missed_by(&mut self, at: &[usize], step: impl FnOnce(&mut Self)) {
        let late: Vec<_> = at.iter().map(|at| self.clients[*at].id()).collect();
        let writers: Vec<_> = late
            .iter()
            .map(|client| self.m.outbound_peers[client].clone())
            .collect();
        let blocked: Vec<_> = writers
            .iter()
            .map(|writer| writer.try_reserve_many(writer.capacity()).unwrap())
            .collect();
        step(self);
        self.read();
        drop(blocked);
        assert!(late.iter().all(|c| self.m.dirty_peers.contains(c)));
    }

    fn source_down(&mut self) {
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        });
        drain_source_departure(&mut self.m);
    }

    fn source_up(&mut self) {
        for event in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
            self.m.handle_update(event);
        }
    }

    /// One key the clients were sent and one they were not.
    fn sent_and_unsent(&self) -> [Route; 2] {
        let sent = |route: &Route| {
            let key = (route.prefix, route.path_id);
            self.clients[0].table.contains_key(&key)
        };
        let rows = v4_rows(ROWS);
        [true, false].map(|want| rows.iter().find(|row| sent(row) == want).unwrap().clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Nothing,
    Withdraw,
    Replace,
    NewPrefixes,
    ClientFlaps,
    ClientLeaves,
    NewClient,
    FullWriter,
    Slow,
    Resend,
    Refresh,
    SourceFlaps,
    SecondFamily,
}

const EVENTS: [Event; 13] = [
    Event::Nothing,
    Event::Withdraw,
    Event::Replace,
    Event::NewPrefixes,
    Event::ClientFlaps,
    Event::ClientLeaves,
    Event::NewClient,
    Event::FullWriter,
    Event::Slow,
    Event::Resend,
    Event::Refresh,
    Event::SourceFlaps,
    Event::SecondFamily,
];

fn apply(rig: &mut Rig, event: Event, families: &[(Afi, Safi)]) {
    let [sent, unsent] = rig.sent_and_unsent();
    let keys = vec![(sent.prefix, 0), (unsent.prefix, 0)];
    match event {
        Event::Nothing => {}
        Event::Withdraw => rig.change(vec![], keys),
        Event::Replace => {
            let rows = [sent, unsent].map(|mut row| {
                row.next_hop = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
                row
            });
            rig.change(rows.to_vec(), vec![]);
        }
        Event::NewPrefixes => rig.change(
            (ROWS..ROWS + 40)
                .map(|n| make_indexed_route(n, SOURCE))
                .collect(),
            vec![],
        ),
        Event::ClientFlaps => {
            let old = rig.down(1);
            let new = Client::up(&mut rig.m, old.n, 2, families);
            rig.clients.push(new);
        }
        Event::ClientLeaves => drop(rig.down(1)),
        Event::NewClient => {
            let new = Client::up(
                &mut rig.m,
                50 + u8::try_from(rig.clients.len()).unwrap(),
                1,
                families,
            );
            rig.clients.push(new);
        }
        Event::FullWriter => {
            let writer = rig.m.outbound_peers[&rig.clients[1].id()].clone();
            let blocked = writer.try_reserve_many(writer.max_capacity()).unwrap();
            rig.change(vec![], keys);
            let before = rig.clients[0].table.len();
            rig.advance_past(before);
            assert!(rig.m.dirty_peers.contains(&rig.clients[1].id()));
            drop(blocked);
        }
        Event::Slow => rig.slow(1),
        Event::Resend => rig.resend(1),
        Event::Refresh => rig.refresh(1),
        Event::SourceFlaps => {
            rig.source_down();
            rig.source_up();
            rig.change(v4_rows(ROWS), vec![]);
        }
        Event::SecondFamily => {
            rig.m.handle_update(update(V6_WAITER, v6_rows(300)));
            drain_route_chunks(&mut rig.m);
            rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        }
    }
}

/// Whatever happens in the middle of the release, each client ends with the
/// table of a new session. Only what a client asks for again, or missed
/// behind a full writer, may be repeated, and only to that client.
#[test]
fn events_in_the_middle_of_a_shared_release_end_in_the_fresh_table() {
    for families in [&[V4][..], &[V4, V6]] {
        for event in EVENTS {
            let mut rig = Rig::mid_release(ROWS, 3, families);
            apply(&mut rig, event, families);
            let second = event == Event::SecondFamily && families.len() == 2;
            let most = 1 + usize::from(second);
            assert!(rig.lists() <= most, "{event:?}: too many lists");
            rig.check(&format!("{event:?} {families:?}"), families);
            let repeats = rig.repeats();
            if matches!(event, Event::Resend | Event::Refresh) {
                assert!(repeats[1] > 0, "{event:?}: {repeats:?}");
                assert_eq!([repeats[0], repeats[2]], [0, 0], "{event:?}");
            } else if event == Event::FullWriter {
                assert_eq!([repeats[0], repeats[2]], [0, 0], "{event:?}");
            } else if event != Event::SourceFlaps {
                assert!(repeats.iter().all(|n| *n == 0), "{event:?}: {repeats:?}");
            }
        }
    }
}

/// The same in the middle of the second release, when each client has the lists
/// of both families.
#[test]
fn events_in_the_middle_of_a_second_release_end_in_the_fresh_table() {
    for event in EVENTS {
        let mut rig = Rig::mid_second_release(ROWS, 3);
        if event != Event::SecondFamily {
            apply(&mut rig, event, &[V4, V6]);
            rig.read();
        }
        rig.check(&format!("{event:?} in the second release"), &[V4, V6]);
        let repeats = rig.repeats();
        if matches!(event, Event::Resend | Event::Refresh | Event::FullWriter) {
            assert_eq!([repeats[0], repeats[2]], [0, 0], "{event:?}");
        } else if event != Event::SourceFlaps {
            assert!(repeats.iter().all(|n| *n == 0), "{event:?}: {repeats:?}");
        }
    }
}

/// Two events in one release, in every order.
#[test]
fn two_events_in_a_shared_release_end_in_the_fresh_table() {
    for first in EVENTS {
        for second in EVENTS {
            let mut rig = Rig::mid_release(ROWS, 3, &[V4, V6]);
            apply(&mut rig, first, &[V4, V6]);
            rig.read();
            if rig.clients.len() < 2 || rig.clients[0].table.len() >= ROWS as usize {
                continue;
            }
            let [one, two] = [0, 1].map(|_| rig.sent_and_unsent().map(|row| row.prefix));
            assert_eq!(one, two);
            apply(&mut rig, second, &[V4, V6]);
            rig.check(&format!("{first:?} then {second:?}"), &[V4, V6]);
        }
    }
}

/// Half of IPv4 has gone out when the client reconnects. Its new session
/// must get those pages too, without a whole-table resend at the next tick.
#[test]
fn a_reconnect_during_the_second_release_gets_each_route_once() {
    const PER_FAMILY: u16 = 12_288;
    let rows = usize::from(PER_FAMILY);
    let mut rig = Rig::held(u32::from(PER_FAMILY), 2, &[V4, V6]);
    // Scale the production 64 MiB at one million routes per family.
    let limit = (64_u64 << 20) * u64::from(PER_FAMILY) / 1_000_000;
    rig.m
        .pending_group_admitted
        .set_test_peer_limit(usize::try_from(limit).unwrap());
    rig.release_v6(PER_FAMILY);
    rig.settle();
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.advance_past(rows + rows / 2 - 1);
    let old = rig.down(1);
    let new = Client::up(&mut rig.m, old.n, 2, &[V4, V6]);
    let peer = new.id();
    rig.clients.push(new);
    rig.read();
    assert_eq!(rig.clients[1].table.len(), rows);
    drain_unicast_release(&mut rig.m);
    assert_eq!(
        counter_metric_value(
            &rig.m.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", "peer_limit")],
        ),
        0.0
    );
    rig.read();
    assert!(rig.clients[1].table.len() > rows);
    rig.m.resync_dirty_peers_bounded();
    assert!(rig.m.is_initial_member_replay(peer));
    rig.check("reconnect during the second release", &[V4, V6]);
    assert_eq!(rig.clients[1].table.len(), 2 * rows);
    assert_eq!(rig.clients[1].repeats, 0);
}

/// A restored member asks for a refresh and an export retry before the
/// second family finishes. Other members must not repeat the shared page.
#[test]
fn one_row_release_with_reconnect_and_both_retries() {
    use super::super::orr_and_held_first_table::PageSizeGuard;

    let _pages = PageSizeGuard::set(1, 1);
    let families = &[V4, V6];
    let mut rig = Rig::held(8, 18, families);
    rig.release_v6(4);
    rig.settle();
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.advance_past(6);
    assert_eq!(rig.clients[1].table.len(), 7);
    assert_eq!(rig.links(), [2, 1]);
    let old = rig.down(1);
    rig.m.initial_member_replays.min_routes = Some(1);
    let new = Client::up(&mut rig.m, old.n, 2, families);
    rig.clients.insert(1, new);
    rig.refresh(1);
    rig.resend(1);
    rig.check("reconnect with both retries", families);
    for client in &rig.clients {
        assert_eq!(client.table.len(), 12);
        if client.n != old.n {
            assert_eq!(client.repeats, 0);
        }
    }
}

/// Only one member has a staged limit. Its explanation must follow the
/// rows that reached its writer, not the group's shared table.
#[test]
fn one_row_release_reports_prefix_admission_across_limit_rollback() {
    use super::super::orr_and_held_first_table::PageSizeGuard;
    use super::super::outbound_prefix_limits as limits;
    use crate::update::OUTBOUND_PREFIX_LIMIT_REACHED;

    let _pages = PageSizeGuard::set(1, 1);
    // Stay above the small-fleet cutoff: an inline release has no gap
    // between pages in which to stage the limit.
    let mut rig = Rig::mid_release(8, 18, &[V4, V6]);
    assert_eq!(rig.clients[1].table.len(), 1);
    let peer = rig.clients[1].id();
    let config = limits::limit_config(&[(peer, Some(2), None)], &[]);
    limits::prepare(&mut rig.m, 1, config).unwrap();
    limits::stage(&mut rig.m, 1).unwrap();
    rig.settle();
    assert_eq!(rig.clients[1].table.len(), 2);
    assert_eq!(rig.clients[0].table.len(), 8);
    for &(prefix, _) in rig.clients[0].table.keys() {
        let sent = rig.clients[1].table.contains_key(&(prefix, 0));
        let row = limits::explain_export(&mut rig.m, peer, prefix);
        assert_eq!(row.already_advertised, sent);
        assert_eq!(
            row.prefix_admission.map(|step| step.code),
            (!sent).then_some(OUTBOUND_PREFIX_LIMIT_REACHED)
        );
    }
    limits::apply(&mut rig.m, 1, false).unwrap();
    rig.check("limit rolled back", &[V4, V6]);
    for &(prefix, _) in rig.clients[0].table.keys() {
        let row = limits::explain_export(&mut rig.m, peer, prefix);
        assert!(row.already_advertised && row.prefix_admission.is_none());
    }
}

/// The list is charged once. It goes with the last client that uses it.
#[test]
fn the_shared_list_is_charged_once_and_goes_with_its_last_client() {
    let mut rig = Rig::mid_release(ROWS, 3, &[V4]);
    let with = |rig: &Rig| rig.m.pending_group_admitted.bytes();
    let three = with(&rig);
    drop(rig.down(2));
    let two = with(&rig);
    // A bit per key, and no more than a header beside it.
    let mask = (ROWS as usize).div_ceil(64) * 8;
    assert!((mask..mask + 256).contains(&(three - two)), "{three} {two}");
    drop(rig.down(1));
    assert_eq!(two - with(&rig), three - two);
    assert_eq!(rig.lists(), 1);
    assert!(with(&rig) > ROWS as usize * 32);
    drop(rig.down(0));
    assert_eq!(rig.lists(), 0);
    assert_eq!(with(&rig), AdmittedRecovery::new().bytes());
    // The walk goes on without a list, for a client that comes too late too.
    let late = Client::up(&mut rig.m, 9, 1, &[V4]);
    rig.clients.push(late);
    rig.check("all clients left", &[V4]);
}

/// A client that the list or its bits have no room for keeps its own record.
/// The others share the list, and neither limit is ever exceeded.
#[test]
fn a_list_without_room_leaves_each_client_its_own_record() {
    let bytes = |rig: &Rig| rig.m.pending_group_admitted.bytes();
    let full = bytes(&Rig::mid_release(ROWS, 3, &[V4]));
    let release = |set: &dyn Fn(&mut AdmittedRecovery)| {
        let mut rig = Rig::held(ROWS, 3, &[V4]);
        let before = bytes(&rig);
        set(&mut rig.m.pending_group_admitted);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.m.advance_unicast_release();
        (rig, before)
    };
    // No list fits below the client limit. A smaller table still does.
    let (mut rig, before) = release(&|records| records.set_test_peer_limit(ROWS as usize * 32));
    assert_eq!((rig.lists(), bytes(&rig)), (0, before));
    rig.check("client limit", &[V4]);
    // The total has room for the list, but not for the bits of the third client.
    let (mut rig, _) = release(&|records| records.set_test_daemon_limit(full - 1));
    assert_eq!(rig.lists(), 1);
    rig.check("total limit", &[V4]);
    assert!(rig.m.pending_group_admitted.peak_bytes() < full);
    assert_eq!(rig.repeats()[..2], [0, 0]);
}

/// The rows an Add-Path client gets have path IDs, so none is in the list. Its
/// record does not pay for the list.
#[test]
fn an_add_path_client_does_not_join_the_list() {
    const ADD_PATH: u8 = 20;
    let mut rig = Rig::held(ROWS, 2, &[V4]);
    let (tx, mut rx) = mpsc::channel(64);
    let who = peer_v4(early_client(ADD_PATH));
    let mut up = registration_with_sender(who, 1, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![V4];
    *add_path_send_families = vec![(V4, 2)];
    rig.m.handle_update(up);
    // A hold that starts while a client is up records what it was sent.
    assert!(rig.m.capture_group_admitted_keys(who));
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.m.advance_unicast_release();
    let records = &rig.m.pending_group_admitted;
    assert!(records.record_pool(rig.clients[0].id()).is_some());
    assert_eq!(records.record_pool(who), None);
    rig.check("Add-Path", &[V4]);
    let mut sent = 0;
    while let Ok(batch) = rx.try_recv() {
        assert!(batch.announce.iter().all(|row| row.path_id != 0));
        sent += batch.announce.len();
    }
    assert_eq!(sent, ROWS as usize);
}

/// A client joins the list of the family it gets, not of another one that
/// is released before.
#[test]
fn a_release_of_another_family_leaves_the_record_for_the_list() {
    let mut rig = Rig::held(ROWS, 3, &[V4]);
    rig.m.handle_update(update(V6_WAITER, v6_rows(300)));
    rig.m.handle_update(end_of_rib(V6_WAITER, V6));
    rig.settle();
    assert_eq!(rig.lists(), 0);
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.advance_past(0);
    assert_eq!(rig.lists(), 1);
    rig.check("the other family first", &[V4]);
}

/// A second awaited neighbor connects again in the middle, so the release
/// stops and later starts over. Clients go on with the list they have, and
/// it is gone after the second release.
#[test]
fn a_canceled_release_goes_on_with_its_list() {
    let mut rig = Rig::held(0, 3, &[V4]);
    rig.feed(v4_rows(ROWS));
    rig.falls_back(2);
    rig.advance_past(0);
    let sent = rig.clients[0].table.len();
    assert!(sent < ROWS as usize);
    assert_eq!(rig.m.pending_group_admitted.stored_keys(), sent);
    rig.falls_back(3);
    rig.advance_past(sent);
    assert_eq!(
        (rig.lists(), rig.m.pending_group_admitted.stored_keys()),
        (1, 2 * sent)
    );
    let bytes = rig.m.pending_group_admitted.peak_bytes();
    rig.refreshed();
    rig.check("canceled", &[V4]);
    assert_eq!(rig.m.pending_group_admitted.peak_bytes(), bytes);
    assert_eq!(rig.repeats(), [0; 3]);
}

/// Keys that a release notes, over all clients, and the most bytes charged.
fn release_cost(clients: u8) -> (usize, usize) {
    let mut rig = Rig::held(ROWS, clients, &[V4]);
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    let mut keys = 0;
    while rig.m.unicast_release_runnable() {
        rig.m.advance_unicast_release();
        rig.read();
        keys = keys.max(rig.m.pending_group_admitted.stored_keys());
    }
    let bytes = rig.m.pending_group_admitted.peak_bytes();
    rig.check("cost", &[V4]);
    assert_eq!(rig.repeats(), vec![0; clients.into()]);
    (keys, bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    V4First,
    V6First,
    /// The two releases take turns.
    Together,
    /// The second one starts in the middle of the first.
    Overlap,
}

const ORDERS: [Order; 4] = [
    Order::V4First,
    Order::V6First,
    Order::Together,
    Order::Overlap,
];

/// Release `ROWS` IPv4 and 3,000 IPv6 routes. The most keys noted over all
/// clients, those that a client noted itself, and the most bytes.
fn two_family_cost(clients: u8, order: Order) -> [usize; 3] {
    let mut rig = Rig::held(ROWS, clients, &[V4, V6]);
    rig.m.handle_update(update(V6_WAITER, v6_rows(3_000)));
    drain_route_chunks(&mut rig.m);
    let mut ends = vec![end_of_rib(SOURCE, V4), end_of_rib(V6_WAITER, V6)];
    if order == Order::V6First {
        ends.reverse();
    }
    let (mut keys, mut own) = (0, 0);
    while let Some(end) = (!ends.is_empty()).then(|| ends.remove(0)) {
        rig.m.handle_update(end);
        if order == Order::Together && !ends.is_empty() {
            continue;
        }
        while rig.m.unicast_release_runnable() {
            rig.m.advance_unicast_release();
            rig.read();
            keys = keys.max(rig.m.pending_group_admitted.stored_keys());
            let noted = (0..clients.into()).filter_map(|at| rig.noted(at));
            own = own.max(noted.map(|[_, own]| own).max().unwrap_or(0));
            if order == Order::Overlap && !ends.is_empty() && keys > 0 {
                break;
            }
        }
        if order != Order::Overlap {
            rig.settle();
        }
    }
    let bytes = rig.m.pending_group_admitted.peak_bytes();
    rig.check(&format!("{order:?}"), &[V4, V6]);
    assert_eq!(rig.repeats(), vec![0; clients.into()], "{order:?}");
    [keys, own, bytes]
}

/// The keys of both families are noted once however many clients they go to,
/// in whatever order the families are released.
#[test]
fn two_releases_note_each_key_once_for_8_or_32_clients() {
    let rows = ROWS as usize + 3_000;
    for order in ORDERS {
        let [few, many] = [8, 32].map(|clients| two_family_cost(clients, order));
        for cost in [few, many] {
            assert_eq!(cost[..2], [rows, 0], "{order:?}");
        }
        let each = (many[2] - few[2]) / 24;
        assert!(each < rows / 8 + 512, "{order:?}: {each} bytes a client");
    }
}

/// Early clients share both lists. Resolving a released page's keys should
/// cost the same regardless of the number of copies sent to writers.
#[test]
fn release_resolves_shared_keys_once_for_8_or_32_clients() {
    use crate::manager::update_groups::admitted_recovery::KEY_LOOKUPS;

    let lookups = [8, 32].map(|clients| {
        let mut rig = Rig::held(1_100, clients, &[V4, V6]);
        rig.m.handle_update(update(V6_WAITER, v6_rows(1_200)));
        drain_route_chunks(&mut rig.m);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        let mut work = 0;
        while rig.m.unicast_release_runnable() {
            let before = KEY_LOOKUPS.get();
            rig.m.advance_unicast_release();
            work += KEY_LOOKUPS.get() - before;
            // The oracle itself looks up every row on every client.
            rig.read();
        }
        rig.check("shared page", &[V4, V6]);
        assert_eq!(rig.repeats(), vec![0; clients.into()]);
        work
    });
    assert_eq!(lookups[0], lookups[1], "{lookups:?}");
}

/// A page looks up its own prefixes in the lists. It does not step through the
/// keys of the pages before it, so the last page costs what the first one does.
#[test]
fn each_page_of_two_releases_steps_through_its_own_keys_only() {
    let stepped = || {
        crate::manager::slice_timing::group_work()
            .get("prefix_walk_keys")
            .copied()
            .unwrap_or(0)
    };
    for v6_first in [false, true] {
        let mut rig = Rig::held(ROWS, 3, &[V4, V6]);
        rig.m.handle_update(update(V6_WAITER, v6_rows(4_000)));
        drain_route_chunks(&mut rig.m);
        let mut ends = [end_of_rib(SOURCE, V4), end_of_rib(V6_WAITER, V6)];
        ends.rotate_left(usize::from(v6_first));
        for end in ends {
            rig.m.handle_update(end);
            let mut pages = vec![];
            while rig.m.unicast_release_runnable() {
                let before = stepped();
                rig.m.advance_unicast_release();
                pages.push(stepped() - before);
                rig.read();
            }
            rig.settle();
            pages.retain(|steps| *steps > 0);
            assert_eq!(pages.len(), 4, "{v6_first}: {pages:?}");
            // Three clients, up to two walks for each of 1,024 prefixes, and in
            // each walk the prefix's key and the one behind it.
            let most = 3 * 2 * 1_024 * 2;
            assert!(pages.iter().all(|steps| *steps <= most), "{pages:?}");
        }
        rig.check("steps", &[V4, V6]);
    }
}

/// Clients with one family or both use the same lists. The second list goes
/// with its last client, or with the first list if that is later: the first
/// one's link to it counts as a user.
#[test]
fn each_list_goes_with_its_last_client() {
    let shapes: [&[(Afi, Safi)]; 4] = [&[V4, V6], &[V4], &[V6], &[V4, V6]];
    for v6_first in [false, true] {
        let first_only = if v6_first { 2 } else { 1 };
        for order in 0..24 {
            let mut rig = Rig::held_after(vec![], ROWS, &shapes);
            rig.m.handle_update(update(V6_WAITER, v6_rows(3_000)));
            drain_route_chunks(&mut rig.m);
            let mut ends = [end_of_rib(SOURCE, V4), end_of_rib(V6_WAITER, V6)];
            ends.rotate_left(usize::from(v6_first));
            for end in ends {
                rig.m.handle_update(end);
                for _ in 0..4 {
                    rig.m.advance_unicast_release();
                    rig.read();
                }
            }
            // Each order in which the four leave in the middle of both releases.
            let (mut left, mut pick) = (vec![0, 1, 2, 3], order);
            loop {
                let first = left.iter().any(|n| [0, first_only, 3].contains(n));
                let lists = match (first, left.is_empty()) {
                    (true, _) => [2, 1],
                    (false, false) => [1, 0],
                    (false, true) => [0, 0],
                };
                assert_eq!(rig.links(), lists, "{v6_first} {order} {left:?}");
                if left.is_empty() {
                    break;
                }
                let choices = left.len();
                let who = left.remove(pick % choices);
                pick /= choices;
                let at = rig.clients.iter().position(|client| client.n == who);
                drop(rig.down(at.unwrap()));
                rig.read();
            }
            let empty = AdmittedRecovery::new().bytes();
            assert_eq!(rig.m.pending_group_admitted.bytes(), empty);
            if order == 0 {
                rig.clients.push(Client::up(&mut rig.m, 9, 1, &[V4, V6]));
                rig.check("all clients left", &[V4, V6]);
            }
        }
    }
}

/// The hold ends by its timer when only some of the second family has come.
/// The list has room for those, and each client notes the later ones itself.
#[test]
fn routes_after_the_second_list_was_made_are_noted_by_each_client() {
    for (early, late) in [(1_500, 1_500), (3_000, 40), (1, 2_999)] {
        let mut rig = Rig::held(ROWS, 3, &[V4, V6]);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.settle();
        let mut rows = v6_rows(early + late);
        // Some sort before the last key of the walk, some behind it.
        rows.sort_by_key(|row| crate::fast_hash::FastState::default().hash_one(row.prefix));
        let rest = rows.split_off(early.into());
        rig.m.handle_update(update(V6_WAITER, rows));
        rig.settle();
        rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        rig.m.advance_unicast_release();
        rig.m.advance_unicast_release();
        rig.read();
        assert_eq!(rig.links(), [2, 1]);
        let words = rig.list_words(0);
        let mut most = 0;
        for rows in rest.chunks(500) {
            rig.m.handle_update(update(V6_WAITER, rows.to_vec()));
            drain_route_chunks(&mut rig.m);
            rig.m.advance_unicast_release();
            rig.read();
            if let Some([listed, own]) = rig.noted(0) {
                assert!(listed <= ROWS as usize + usize::from(early));
                assert_eq!(rig.list_words(0), words);
                most = most.max(own);
            }
        }
        rig.settle();
        assert!(early != 1_500 || most > 0, "{early} {late}: {most}");
        let gone = v6_rows(100);
        let mut change = update(V6_WAITER, vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut change else {
            unreachable!()
        };
        withdrawn.extend(gone.iter().map(|row| (row.prefix, 0)));
        rig.m.handle_update(change);
        rig.check("a short list", &[V4, V6]);
        assert_eq!(rig.repeats(), [0; 3]);
    }
}

/// Clients keep the first list and their bits when the second one has no room.
#[test]
fn a_second_list_without_room_leaves_the_first_one_in_use() {
    let release = |limit: Option<usize>| {
        let mut rig = Rig::held(ROWS, 3, &[V4, V6]);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.settle();
        let first = rig.m.pending_group_admitted.bytes();
        rig.m.handle_update(update(V6_WAITER, v6_rows(3_000)));
        drain_route_chunks(&mut rig.m);
        if let Some(more) = limit {
            let records = &mut rig.m.pending_group_admitted;
            records.set_test_daemon_limit(first + more);
        }
        rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        rig.m.advance_unicast_release();
        rig.read();
        (rig, first)
    };
    let (mut rig, first) = release(None);
    let second = rig.m.pending_group_admitted.bytes() - first;
    rig.check("room", &[V4, V6]);
    assert_eq!(rig.repeats(), [0; 3]);
    // None for the list, for the first client's bits, for the last one's.
    for (more, links) in [
        (1_000, [1, 0]),
        (second - 1_200, [1, 0]),
        (second - 100, [2, 1]),
    ] {
        let (mut rig, _) = release(Some(more));
        assert_eq!(rig.links(), links, "{more}");
        for at in 0..3 {
            if let Some([listed, _]) = rig.noted(at) {
                assert!(listed >= ROWS as usize, "{more}: {listed}");
            }
        }
        rig.check(&format!("{more} bytes for the second"), &[V4, V6]);
    }
}

/// A route of the waiting family that goes out in the hold does not keep the
/// clients from the family's list. Each of them has that key itself.
#[test]
fn an_injected_route_leaves_the_second_list_in_use() {
    let mut rig = Rig::held(ROWS, 3, &[V4, V6]);
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.settle();
    let mut injected = v6_blackhole();
    injected.prefix = v6_rows(3_000)[1_000].prefix;
    rig.inject(injected);
    rig.settle();
    assert_eq!(rig.noted(0), Some([ROWS as usize, 1]));
    rig.release_v6(3_000);
    while rig.m.unicast_release_runnable() {
        rig.m.advance_unicast_release();
        rig.read();
        for at in 0..3 {
            assert!(rig.noted(at).is_none_or(|[_, own]| own == 1), "{at}");
        }
    }
    rig.check("injected", &[V4, V6]);
    assert_eq!(rig.repeats(), [0; 3]);
}

/// A client whose bits had no room notes the keys of the second list itself.
/// When that release starts over and there is room, it still does: the list
/// has the same keys.
#[test]
fn a_client_with_own_keys_does_not_join_a_list_that_has_them() {
    // The IPv4 release has just given the clients their bits.
    let enrolled = |limit: usize| {
        let mut rig = Rig::held(0, 3, &[V4, V6]);
        rig.feed(v4_rows(ROWS));
        rig.release_v6(3_000);
        rig.settle();
        rig.m.pending_group_admitted.set_test_daemon_limit(limit);
        rig.falls_back(2);
        while rig.links() != [2, 1] {
            rig.m.advance_unicast_release();
        }
        rig
    };
    let room = 64 << 20;
    let full = enrolled(room).m.pending_group_admitted.bytes();
    let mut rig = enrolled(full - 1);
    rig.m.pending_group_admitted.set_test_daemon_limit(room);
    for session in [3, 4] {
        let sent = rig.clients[0].table.len();
        rig.advance_past(sent);
        let own = [0, 1, 2].map(|at| rig.noted(at).unwrap()[1]);
        assert_eq!(own.map(|own| own > 0), [false, false, true], "{own:?}");
        rig.falls_back(session);
    }
    rig.refreshed();
    rig.check("own keys", &[V4, V6]);
}

/// What clients have before the first release.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Before {
    LearnedV4,
    LearnedV6(u16),
    Injected,
    /// Injected after the policy change, not before.
    InjectedLast,
}

/// Clients had some routes before the hold, or got a blackhole in it, and
/// still share the list. After a policy change in the hold they need their
/// records. There is room for the list, but not for each to note IPv4 itself:
/// without it, they would miss IPv4 until IPv6 is released.
#[test]
fn clients_with_a_few_routes_before_a_release_share_its_list() {
    const NEW: u32 = 100;
    let families = [V4, V6];
    let host = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32));
    for before in [
        Before::LearnedV4,
        Before::LearnedV6(1),
        Before::LearnedV6(1_024),
        Before::Injected,
        Before::InjectedLast,
    ] {
        for moved in [true, false] {
            let what = format!("{before:?}, moved {moved}");
            let early = match before {
                Before::LearnedV4 => v4_rows(1),
                Before::LearnedV6(count) => v6_rows(count),
                Before::Injected | Before::InjectedLast => vec![],
            };
            let ipv6 = |row: &&Route| matches!(row.prefix, Prefix::V6(_));
            let early_v6 = early.iter().filter(ipv6).count();
            let mut rig = Rig::held_after(early, ROWS, &[&families[..]; 10]);
            // Ten lists of their own need 32 bytes for each route and client.
            let few = early_v6 + NEW as usize;
            let room = ROWS as usize * 48 + 10 * few * 2 * 32;
            assert!(room < 10 * ROWS as usize * 32);
            rig.m.pending_group_admitted.set_test_daemon_limit(room);
            if before == Before::Injected {
                rig.inject(v4_blackhole(host));
            }
            if moved {
                rig.deny(&[make_indexed_route(2 * ROWS, FEED).prefix]);
                rig.settle();
            }
            if before == Before::InjectedLast {
                rig.inject(v4_blackhole(host));
            }
            rig.settle();
            rig.m.handle_update(end_of_rib(SOURCE, V4));
            rig.settle();
            let blackhole = matches!(before, Before::Injected | Before::InjectedLast);
            let all = ROWS as usize + early_v6 + usize::from(blackhole);
            for (at, client) in rig.clients.iter().enumerate() {
                assert_eq!(client.table.len(), all, "{what}: client {at}");
                let [listed, _] = rig.noted(at).expect("a record");
                assert!(listed >= ROWS as usize - 1, "{what}: {listed} listed");
            }
            assert_eq!(rig.lists(), 1, "{what}");
            rig.change(v4_rows(ROWS + NEW).split_off(ROWS as usize), vec![]);
            rig.settle();
            assert!(rig.m.selection_deferred(V6));
            let all = all + NEW as usize;
            assert!(rig.clients.iter().all(|c| c.table.len() == all));
            rig.check(&what, &families);
            // After a policy change, each family goes out whole.
            assert!(moved || rig.repeats() == [0; 10], "{what}");
        }
    }
}

/// Clients that connect between the two releases, and get their first table then,
/// share the second list too.
#[test]
fn a_client_that_joins_between_two_releases_shares_the_second_list() {
    let mut rig = Rig::held(ROWS, 3, &[V4, V6]);
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.settle();
    for n in [50, 51] {
        let new = Client::up(&mut rig.m, n, 1, &[V4, V6]);
        rig.clients.push(new);
    }
    rig.settle();
    assert_eq!(rig.clients[4].table.len(), ROWS as usize);
    rig.release_v6(3_000);
    while rig.m.unicast_release_runnable() {
        rig.m.advance_unicast_release();
        rig.read();
        for at in 0..5 {
            assert!(rig.noted(at).is_none_or(|[_, own]| own == 0), "{at}");
        }
    }
    rig.check("between", &[V4, V6]);
    assert_eq!(rig.repeats(), [0; 5]);
}

/// A client connects beside the IPv6 hold. The list of its first table has the
/// IPv6 keys from before the hold too, and a route injected for one of them
/// goes out at once. The client gets no second list when IPv6 is released, or
/// it would miss that the route it was sent leaves.
#[test]
fn a_list_with_both_families_gets_no_second_one() {
    let mut rows = v6_rows(4_000);
    let early = rows.split_off(3_960);
    let known = early[20].prefix;
    let mut rig = Rig::held_after(early, ROWS, &[&[V4, V6]]);
    rig.m.initial_member_replays.min_routes = Some(1);
    rig.m.handle_update(update(V6_WAITER, rows));
    drain_route_chunks(&mut rig.m);
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut rig.m);
    let client = Client::up(&mut rig.m, 1, 1, &[V4, V6]);
    rig.clients.push(client);
    while rig.m.is_initial_member_replay(rig.clients[1].id()) {
        assert!(rig.m.service_initial_member_replay());
        rig.read();
    }
    let mut injected = v6_blackhole();
    injected.prefix = known;
    rig.inject(injected);
    // Every key is on the list, the injected one too.
    assert_eq!(rig.noted(1), Some([ROWS as usize + 1, 0]));
    let words = rig.list_words(1);
    rig.m.handle_update(end_of_rib(V6_WAITER, V6));
    rig.advance_past(rig.clients[0].table.len());
    let after = rig.list_words(1);
    rig.delete(known);
    let mut gone = update(FEED, vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.push((known, 0));
    rig.m.handle_update(gone);
    drain_route_chunks(&mut rig.m);
    rig.check("both families", &[V4, V6]);
    assert_eq!(after, words, "the client got a second list");
}

/// The IPv4 release stops and starts over while the IPv6 list is in use too.
/// Clients go on with both lists.
#[test]
fn a_canceled_second_release_goes_on_with_its_list() {
    let mut rig = Rig::held(0, 3, &[V4, V6]);
    rig.feed(v4_rows(ROWS));
    rig.release_v6(3_000);
    rig.settle();
    rig.falls_back(2);
    rig.advance_past(3_000);
    let sent = rig.clients[0].table.len();
    assert_eq!(rig.links(), [2, 1]);
    rig.falls_back(3);
    rig.advance_past(sent);
    assert_eq!(rig.links(), [2, 1]);
    for at in 0..3 {
        assert_eq!(rig.noted(at), Some([rig.clients[at].table.len(), 0]));
    }
    rig.refreshed();
    rig.check("canceled", &[V4, V6]);
    assert_eq!(rig.repeats(), [0; 3]);
}

/// The table of best paths has room for the first family before its first
/// page. The second one does not move the table in use at the start.
#[test]
fn a_release_moves_no_best_path_of_an_empty_table() {
    let moved = || crate::test_support::REHASHED_KEYS.get();
    for (v4, v6, first) in [
        (20_000, 0, V4),
        (20_000, 60_000, V4),
        (300, 20_000, V4),
        (0, 20_000, V6),
    ] {
        let mut rig = Rig::held(v4, 1, &[V4, V6]);
        rig.m.handle_update(update(V6_WAITER, v6_rows(v6)));
        rig.settle();
        let ends = [end_of_rib(SOURCE, V4), end_of_rib(V6_WAITER, V6)];
        let (mut ends, before) = (Vec::from(ends), moved());
        rig.m.handle_update(ends.remove(usize::from(first == V6)));
        while rig.m.unicast_release_runnable() {
            rig.m.advance_unicast_release();
            rig.read();
        }
        assert_eq!(moved(), before, "{v4} {v6}");
        // No more room than a table that these rows grew has. For a number of
        // rows just above a doubling it can be up to a third more.
        let mut grown = crate::loc_rib::LocRib::new();
        for route in rig.m.loc_rib.iter() {
            grown.recompute(route.prefix, std::iter::once(route));
        }
        assert!(rig.m.loc_rib.physical_buckets() <= grown.physical_buckets());
        rig.settle();
        let before = moved();
        let had = rig.m.loc_rib.len();
        rig.m.handle_update(ends.remove(0));
        while rig.m.unicast_release_runnable() && rig.m.loc_rib.len() == had {
            rig.m.advance_unicast_release();
            rig.read();
        }
        assert_eq!(moved(), before, "the second family: {v4} {v6}");
        rig.check("room", &[V4, V6]);
        assert_eq!(rig.m.loc_rib.len(), v4 as usize + usize::from(v6));
    }
}

/// Two families whose releases are both queued get their room together, before
/// the first turn of a release or the first page of a source that leaves.
#[test]
fn two_queued_releases_get_room_for_both_families() {
    let moved = || crate::test_support::REHASHED_KEYS.get();
    for leaves in [false, true] {
        let mut rig = Rig::held(300, 1, &[V4, V6]);
        rig.m.handle_update(update(V6_WAITER, v6_rows(20_000)));
        rig.m.handle_update(update(FEED, v6_rows(20_000)));
        rig.settle();
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        assert!(rig.m.loc_rib.is_empty());
        let before = moved();
        if leaves {
            rig.m.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(FEED),
                session_id: 1,
            });
            drain_source_departure(&mut rig.m);
            assert!(!rig.m.loc_rib.is_empty(), "the pages come first");
        }
        while rig.m.unicast_release_runnable() {
            rig.m.advance_unicast_release();
            rig.read();
        }
        assert_eq!(moved(), before, "a source leaves: {leaves}");
        rig.check("room", &[V4, V6]);
        assert_eq!(rig.m.loc_rib.len(), 20_300);
    }
}

/// Room for a family: neither the other one nor a second neighbor with the
/// same prefixes counts, nor one that left. The index keeps that one until the
/// release.
#[test]
fn a_release_counts_the_prefixes_of_its_family() {
    let mut rig = Rig::held(300, 1, &[V4, V6]);
    let mut v6 = v6_rows(500);
    let own = v6.split_off(200);
    for (source, rows) in [(SOURCE, v6), (FEED, own), (FEED, v4_rows(300))] {
        rig.m.handle_update(update(source, rows));
    }
    rig.settle();
    let most = |rig: &Rig| [Afi::Ipv4, Afi::Ipv6].map(|afi| rig.m.most_held_prefixes(afi));
    assert_eq!(most(&rig), [300, 500]);
    rig.m.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(FEED),
        session_id: 1,
    });
    drain_source_departure(&mut rig.m);
    assert_eq!(most(&rig), [300, 200]);
    assert_eq!(rig.m.unicast_prefix_peers.family_lens, [300, 500]);
    rig.check("the counts", &[V4, V6]);
    assert_eq!(rig.m.unicast_prefix_peers.family_lens, [300, 200]);
}

/// The pages of a release have the keys that were withdrawn in the hold too, so
/// the list has room for them. No client notes a key itself.
#[test]
fn keys_withdrawn_in_a_hold_leave_the_list_long_enough() {
    let mut rig = Rig::held(ROWS, 3, &[V4]);
    let mut second = v4_rows(ROWS);
    for row in &mut second {
        row.path_id = 1;
    }
    let gone = second[..1_000].iter();
    let gone = gone.flat_map(|row| [(row.prefix, 0), (row.prefix, 1)]);
    let gone = gone.collect();
    rig.change(second, vec![]);
    rig.change(vec![], gone);
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    let mut most = 0;
    while rig.m.unicast_release_runnable() {
        rig.m.advance_unicast_release();
        rig.read();
        for client in &rig.clients {
            if let Some(record) = rig.m.pending_group_admitted.get(&client.id()) {
                let [shared, own] = record.shape();
                most = most.max(shared);
                assert_eq!(own, 0);
            }
        }
    }
    assert_eq!(most, ROWS as usize - 1_000);
    rig.check("withdrawn in the hold", &[V4]);
}

/// The first table of a slow Add-Path client is half read when all rows of its
/// family leave. The next release gets no room then: the scan would be behind
/// the end of a smaller part.
#[test]
fn an_emptied_table_with_an_open_scan_gets_no_room() {
    const V6_ROWS: u16 = 10_000;
    let mut rig = Rig::held(2 * u32::from(V6_ROWS), 0, &[]);
    // One page in each update, so that the client's 8 slots hold half a table.
    rig.m.flush_poll_budget = Duration::ZERO;
    rig.m.handle_update(update(V6_WAITER, v6_rows(V6_ROWS)));
    drain_route_chunks(&mut rig.m);
    rig.m.handle_update(end_of_rib(V6_WAITER, V6));
    rig.settle();
    let (tx, rx) = mpsc::channel(8);
    let mut client = Client {
        n: 0,
        session: 1,
        rx,
        table: Table::new(),
        repeats: 0,
        lost_record: false,
    };
    let who = client.id();
    let mut up = registration_with_sender(who, 1, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![V6];
    *add_path_send_families = vec![(V6, 2)];
    rig.m.handle_update(up);
    drain_resync_ticks(&mut rig.m);
    assert!(rig.m.loc_rib.first_table_open(who) && !rig.m.loc_rib.first_table_unread(who));
    let mut gone = update(V6_WAITER, vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.extend(v6_rows(V6_ROWS).iter().map(|row| (row.prefix, 0)));
    rig.m.handle_update(gone);
    drain_route_chunks(&mut rig.m);
    assert!(rig.m.loc_rib.is_empty() && !rig.m.loc_rib.first_table_unread(who));
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    client.read();
    rig.clients.push(client);
    rig.check("an open scan", &[V6]);
    assert!(!rig.m.loc_rib.first_table_open(who));
    assert_eq!(rig.m.loc_rib.len(), 2 * usize::from(V6_ROWS));
}

/// Each key is noted once however many clients it goes to.
#[test]
fn a_release_notes_each_key_once_for_8_or_32_clients() {
    let [(few, few_bytes), (many, many_bytes)] = [8, 32].map(release_cost);
    assert_eq!((few, many), (ROWS as usize, ROWS as usize));
    let each = (many_bytes - few_bytes) / 24;
    assert!(each < ROWS as usize / 8 + 512, "{each} bytes a client");
}

/// A row that every client noted itself, as it came before its page, costs a
/// search per client in the page it belongs to and none in the others.
#[test]
fn a_changed_row_costs_other_pages_no_search() {
    let searches = || {
        let work = crate::manager::slice_timing::group_work();
        work.get("overlay_searches").copied().unwrap_or(0)
    };
    for clients in [8_u8, 32] {
        let mut rig = Rig::mid_release(ROWS, clients, &[V4]);
        let far = make_indexed_route(ROWS + 40, SOURCE);
        rig.change(vec![far], vec![]);
        let before = searches();
        let sent = rig.clients[0].table.len();
        rig.advance_past(sent + 1_024);
        assert_eq!(searches() - before, 0, "{clients} clients");
        rig.check("a far row", &[V4]);
        assert_eq!(rig.repeats(), vec![0; clients.into()]);
    }
}

/// Withdrawing rows from both ends of the list does not walk the keys between.
#[test]
fn far_apart_withdrawals_cost_the_same_in_a_long_list() {
    let [short, long] = [ROWS, 2 * ROWS].map(|rows| {
        let mut rig = Rig::mid_release(rows, 3, &[V4]);
        rig.advance_past(rows as usize - 1_500);
        let mut sent: Vec<_> = rig.clients[0].table.keys().copied().collect();
        sent.sort_unstable();
        let ends = vec![sent[0], *sent.last().unwrap()];
        let before = crate::manager::slice_timing::checkpoint_count();
        rig.change(vec![], ends);
        let cost = crate::manager::slice_timing::checkpoint_count() - before;
        rig.check("far apart", &[V4]);
        cost
    });
    assert!(long < short + 200, "{short} then {long}");
}

/// Clients that missed an injected route in the hold share the list of the
/// IPv6 release, and get their table in pages after it. IPv4 is released beside
/// those, rows come, and it waits again. The pages pass over rows that the
/// clients lack. If one replaces a row that they have, the record cannot tell
/// the two apart, and the pages stop. Either way the record stays on the list
/// until the last release brings the rest.
#[test]
fn pages_beside_a_second_hold_keep_the_record_on_the_list() {
    let families = [V4, V6];
    for sent in [false, true] {
        let mut rig = Rig::held(0, 0, &families);
        rig.m.initial_member_replays.min_routes = Some(1);
        for n in 0..3 {
            let client = Client::up(&mut rig.m, n, 1, &families);
            rig.clients.push(client);
        }
        let clients: Vec<_> = rig.clients.iter().map(Client::id).collect();
        let paged = |rig: &Rig| {
            let paged = |client: &&PeerId| rig.m.is_initial_member_replay(**client);
            clients.iter().filter(paged).count()
        };
        rig.missed_by(&[0, 1, 2], |rig| {
            let (route, reply) = (v6_blackhole(), oneshot::channel().0);
            rig.m.handle_update(RibUpdate::InjectRoute { route, reply });
        });
        rig.m.handle_update(update(V6_WAITER, v6_rows(4_000)));
        drain_route_chunks(&mut rig.m);
        rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        drain_unicast_release(&mut rig.m);
        let list = rig.list_of(0);
        assert!(list.is_some() && rig.lists() == 1);
        for _ in 0..4 {
            rig.m.resync_dirty_peers_bounded();
        }
        assert_eq!(paged(&rig), 3);
        if sent {
            while rig.clients.iter().any(|client| client.table.is_empty()) {
                assert!(rig.m.service_initial_member_replay());
                rig.read();
            }
        }
        let mut rows = v4_rows(40);
        if sent {
            rig.feed(rows.clone());
        }
        rig.falls_back(2);
        drain_unicast_release(&mut rig.m);
        rig.read();
        if sent {
            rows.truncate(1);
            rows[0].next_hop = IpAddr::V4(FEED);
        }
        rig.feed(rows.clone());
        rig.second_connection(3);
        let key = (rows[0].prefix, 0);
        assert!(rig.m.selection_deferred(V4) && paged(&rig) == 3);
        while paged(&rig) != 0 {
            rig.m.service_initial_member_replay();
            rig.read();
        }
        for (at, client) in clients.iter().enumerate() {
            let next_hop = rig.clients[at].table.get(&key).map(|row| row.1);
            assert_eq!(next_hop.is_some(), sent);
            assert_ne!(next_hop, Some(IpAddr::V4(FEED)));
            assert_eq!(rig.m.dirty_peers.contains(client), sent);
            assert_eq!(rig.list_of(at), list);
        }
        rig.connection_goes(3);
        rig.refreshed();
        rig.check(&format!("sent {sent}"), &families);
        if !sent {
            assert_eq!(rig.repeats(), [0; 3]);
        }
    }
}

/// Another client joins beside the IPv6 hold and gets IPv4 in pages. They
/// either pass over IPv6 routes from before the hold and end, or still run
/// when IPv6 is released to the clients on the list. Then it takes changes and
/// released rows beside its pages. Its record is not on the list, and every
/// client gets each row once.
#[test]
fn a_first_table_beside_the_list_takes_each_row_once() {
    const V6_ROWS: usize = 4_000;
    for during in [false, true] {
        let mut rows = v6_rows(u16::try_from(V6_ROWS).unwrap());
        let early = rows.split_off(V6_ROWS - 40);
        let mut rig = Rig::held_after(early, ROWS, &[&[V4, V6], &[V6], &[V6]]);
        rig.m.initial_member_replays.min_routes = Some(1);
        rig.m.handle_update(update(V6_WAITER, rows.clone()));
        drain_route_chunks(&mut rig.m);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        drain_unicast_release(&mut rig.m);
        let client = Client::up(&mut rig.m, 3, 1, &[V4, V6]);
        rig.clients.push(client);
        let joiner = rig.clients[3].id();
        while if during {
            rig.clients[3].table.is_empty()
        } else {
            rig.m.is_initial_member_replay(joiner)
        } {
            assert!(rig.m.service_initial_member_replay());
            rig.read();
        }
        assert!(during || rig.clients[3].table.len() == ROWS as usize);
        let own = rig.list_of(3);
        assert!(own.is_some());
        rig.m.handle_update(end_of_rib(V6_WAITER, V6));
        rig.advance_past(rig.clients[0].table.len());
        assert!(rig.list_of(1).is_some() && rig.list_of(1) == rig.list_of(2));
        assert!(rig.list_of(3) == own && rig.list_of(1) != own);
        assert_eq!(rig.m.replay_takes_change(joiner), during);

        for known in [true, false] {
            let has = |row: &&Route| rig.clients[1].table.contains_key(&(row.prefix, 0)) == known;
            let mut row = rows.iter().find(has).unwrap().clone();
            row.next_hop = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
            rig.m.handle_update(update(V6_WAITER, vec![row]));
            drain_route_chunks(&mut rig.m);
            rig.read();
            assert_eq!(rig.m.replay_takes_change(joiner), during);
        }
        let mut row = v4_rows(1).remove(0);
        row.next_hop = IpAddr::V4(FEED);
        rig.change(vec![row], vec![]);
        while rig.m.unicast_release_runnable() || rig.m.is_initial_member_replay(joiner) {
            if rig.m.unicast_release_runnable() {
                rig.m.advance_unicast_release();
            }
            rig.m.service_initial_member_replay();
            rig.read();
        }
        assert_eq!(rig.repeats(), [0; 4], "during {during}");
        let [joiner, first] = [3, 0].map(|at| rig.clients.remove(at));
        let fresh = Client::up(&mut rig.m, 51, 1, &[V4, V6]);
        rig.clients.push(fresh);
        rig.settle();
        let fresh = rig.clients.pop().unwrap();
        assert!(joiner.table == fresh.table && first.table == fresh.table);
        assert_eq!(fresh.table.len(), V6_ROWS + ROWS as usize);
        rig.check(&format!("during {during}"), &[V6]);
    }
}

/// The record of a client that missed a page has no room for new rows while
/// IPv6 waits. A row that left goes from the client before the record does,
/// also if the client leaves its group. The others go on with the list.
#[test]
fn a_record_that_leaves_the_list_first_withdraws_what_left() {
    for slow in [false, true] {
        let mut rig = Rig::held(ROWS, 3, &[V4, V6]);
        rig.m.handle_update(update(V6_WAITER, v6_rows(300)));
        drain_route_chunks(&mut rig.m);
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.advance_past(0);
        let list = rig.list_of(1);
        assert!(list.is_some());
        let [left, _] = rig.sent_and_unsent();
        rig.missed_by(&[1], |rig| {
            rig.change(vec![], vec![(left.prefix, 0)]);
            apply(rig, Event::NewPrefixes, &[V4, V6]);
            drain_unicast_release(&mut rig.m);
        });
        assert!(rig.clients[1].table.contains_key(&(left.prefix, 0)));
        rig.m.pending_group_admitted.set_test_peer_limit(1);
        if slow {
            rig.slow(1);
        }
        for _ in 0..4 {
            // The group remembers the row that left until no resync is owed.
            rig.clients[1].lost_record = rig.list_of(1).is_none();
            rig.m.resync_dirty_peers_bounded();
            rig.read();
        }
        assert!(!rig.clients[1].table.contains_key(&(left.prefix, 0)));
        assert_eq!(rig.list_of(1), None, "slow {slow}: the record had room");
        // If it comes back, no late withdrawal takes it away again.
        rig.change(vec![left.clone()], vec![]);
        for _ in 0..4 {
            rig.m.resync_dirty_peers_bounded();
            rig.read();
        }
        let sizes = [0, 1].map(|at| rig.clients[at].table.len());
        let same = rig.clients[1].table == rig.clients[0].table;
        assert!(same, "slow {slow}: {sizes:?} beside the wait");
        // It got the rest and at most the pages before it again, once.
        let repeats = rig.clients[1].repeats;
        assert!(repeats < sizes[0], "slow {slow}: {repeats} repeats");
        rig.settle();
        assert_eq!(rig.clients[1].repeats, repeats, "slow {slow}: sent again");
        assert!(rig.m.selection_deferred(V6));
        for at in [0, 2] {
            assert_eq!(rig.list_of(at), list, "slow {slow}");
            assert!(!rig.m.dirty_peers.contains(&rig.clients[at].id()));
        }
        rig.m.pending_group_admitted.set_test_peer_limit(1 << 20);
        rig.check(&format!("slow {slow}"), &[V4, V6]);
        assert_eq!([rig.repeats()[0], rig.repeats()[2]], [0; 2]);
    }
}

/// Injected blackholes pass a hold that stops the release. Each client notes
/// the ones it lacked itself, and the list then leaves those prefixes out. In
/// the hold, one of them can go again, be denied, or be replaced by another
/// injected host route, which passes the hold too.
#[test]
fn injected_routes_in_a_stopped_release_stay_out_of_the_list() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Then {
        Stays,
        Goes,
        /// By an injected host route without the blackhole community.
        Replaced,
        /// A policy change in the hold denies them.
        Denied,
    }
    for then in [Then::Stays, Then::Goes, Then::Replaced, Then::Denied] {
        let mut rig = Rig::held(0, 3, &[V4]);
        rig.feed(v4_rows(ROWS));
        rig.falls_back(2);
        rig.advance_past(0);
        let [listed, unlisted] = rig.sent_and_unsent().map(|row| row.prefix);
        let new = make_indexed_route(ROWS + 9, FEED).prefix;
        let prefixes = [listed, unlisted, new];
        rig.second_connection(3);
        let list = rig.list_of(0);
        assert!(list.is_some() && rig.m.selection_deferred(V4));
        let sent = rig.clients[0].table.len();
        for prefix in prefixes {
            rig.inject(v4_blackhole(prefix));
        }
        // Two of them, noted by each of three clients.
        assert_eq!(rig.m.pending_group_admitted.stored_keys(), sent + 6);
        assert_eq!(rig.blackholes(prefixes), [[true; 3]; 3], "{then:?}");
        match then {
            Then::Stays => {}
            Then::Goes => {
                for prefix in prefixes {
                    rig.delete(prefix);
                }
            }
            Then::Replaced => {
                for prefix in prefixes {
                    let mut route = v4_blackhole(prefix);
                    let mut attributes = route.attributes.to_vec();
                    attributes.pop();
                    route.attributes = AttrSet::new(attributes);
                    route.next_hop = IpAddr::V4(FEED);
                    rig.inject(route);
                }
            }
            Then::Denied => rig.deny(&prefixes),
        }
        for _ in 0..4 {
            rig.m.resync_dirty_peers_bounded();
        }
        rig.read();
        assert!(rig.m.selection_deferred(V4));
        assert_eq!(
            rig.blackholes(prefixes),
            [[then == Then::Stays; 3]; 3],
            "{then:?}: in the hold"
        );
        rig.connection_goes(3);
        // A policy change in the hold owes each client the rest of its table.
        if then != Then::Denied {
            rig.advance_past(sent + 2);
        }
        assert!((0..3).all(|at| rig.list_of(at) == list), "{then:?}");
        rig.refreshed();
        rig.check(&format!("{then:?}"), &[V4]);
        assert_eq!(rig.repeats(), [0; 3], "{then:?}");
    }
}

/// IPv4 is released and IPv6 still waits, so the clients are still on the list
/// when a policy change sends them injected blackholes that the old policy
/// denied. Then IPv4 waits again. Deleted or denied, each blackhole leaves the
/// clients in that hold.
#[test]
fn a_blackhole_that_a_policy_change_sent_leaves_clients_on_the_list_in_a_hold() {
    for denied in [false, true] {
        let mut rig = Rig::held(0, 3, &[V4, V6]);
        rig.feed(v4_rows(ROWS));
        rig.falls_back(2);
        drain_unicast_release(&mut rig.m);
        rig.read();
        let list = rig.list_of(0);
        assert!(list.is_some() && rig.lists() == 1);
        let [listed, other] = [7, 9].map(|n| make_indexed_route(n, FEED).prefix);
        let prefixes = [listed, other, make_indexed_route(ROWS + 9, FEED).prefix];
        rig.deny(&prefixes);
        for prefix in prefixes {
            rig.inject(v4_blackhole(prefix));
        }
        assert_eq!(rig.blackholes(prefixes), [[false; 3]; 3]);
        rig.deny(&[]);
        rig.settle();
        assert_eq!(rig.blackholes(prefixes), [[true; 3]; 3]);
        rig.second_connection(3);
        assert!(rig.m.selection_deferred(V4) && rig.m.selection_deferred(V6));
        assert!((0..3).all(|at| rig.list_of(at) == list));
        if denied {
            rig.deny(&prefixes);
        } else {
            for prefix in prefixes {
                rig.delete(prefix);
            }
        }
        for _ in 0..4 {
            rig.m.resync_dirty_peers_bounded();
        }
        rig.read();
        assert!(rig.m.selection_deferred(V4));
        assert_eq!(rig.blackholes(prefixes), [[false; 3]; 3], "{denied}");
        rig.connection_goes(3);
        rig.refreshed();
        rig.check(&format!("denied {denied}"), &[V4, V6]);
    }
}

/// One client has no record while the others share the list, because there was
/// no room for its bits, or later for its own keys. It gets IPv4 whole and
/// then the changes, IPv6 waits, and what is counted for it is what it was
/// sent. It can leave its group as slow. For the others nothing changes.
#[test]
fn a_client_without_a_record_beside_the_list_follows_the_released_family() {
    let families = [V4, V6];
    let bytes = |rig: &Rig| rig.m.pending_group_admitted.bytes();
    let held = || {
        let mut rig = Rig::held(ROWS, 3, &families);
        rig.m.handle_update(update(V6_WAITER, v6_rows(300)));
        drain_route_chunks(&mut rig.m);
        rig
    };
    let start = |rig: &mut Rig| {
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.advance_past(0);
        rig.read();
    };
    let mut roomy = held();
    start(&mut roomy);
    let listed = bytes(&roomy);
    apply(&mut roomy, Event::NewPrefixes, &families);
    let own_keys = (bytes(&roomy) - listed) / 3;
    assert!(own_keys > 0 && roomy.list_of(2).is_some());
    for (joined, slow) in [(false, false), (false, true), (true, false), (true, true)] {
        for event in [
            Event::Nothing,
            Event::Withdraw,
            Event::Replace,
            Event::Resend,
            Event::Refresh,
            Event::FullWriter,
        ] {
            let what = format!("joined {joined}, slow {slow}, {event:?}");
            let mut rig = held();
            rig.clients.iter_mut().for_each(|c| c.lost_record = true);
            let records = &mut rig.m.pending_group_admitted;
            records.set_test_daemon_limit(if joined { usize::MAX } else { listed - 1 });
            start(&mut rig);
            if joined {
                let limit = listed + 2 * own_keys;
                rig.m.pending_group_admitted.set_test_daemon_limit(limit);
                apply(&mut rig, Event::NewPrefixes, &families);
            }
            let records = &mut rig.m.pending_group_admitted;
            records.set_test_daemon_limit(usize::MAX);
            rig.read();
            let recorded = |rig: &Rig| {
                let records = &rig.m.pending_group_admitted;
                [0, 1, 2].map(|at| records.contains_key(&rig.clients[at].id()))
            };
            // Any client can be the one that finds no room. Events act on
            // client 1.
            let without = recorded(&rig).iter().position(|with| !with).unwrap();
            rig.clients.swap(1, without);
            rig.clients[0].lost_record = false;
            rig.clients[2].lost_record = false;
            assert_eq!(recorded(&rig), [true, false, true], "{what}");
            let list = rig.list_of(0);
            assert!(list.is_some(), "{what}");
            if slow {
                rig.slow(1);
            }
            apply(&mut rig, event, &families);
            rig.settle();
            assert_eq!(recorded(&rig), [true, false, true], "{what}");
            let (route, reply) = (v6_blackhole(), oneshot::channel().0);
            rig.m.handle_update(RibUpdate::InjectRoute { route, reply });
            let gone = make_indexed_route(7, SOURCE).prefix;
            rig.change(vec![], vec![(gone, 0)]);
            rig.settle();
            assert!(!rig.m.selection_deferred(V4) && rig.m.selection_deferred(V6));
            let repeats = rig.repeats();
            rig.settle();
            assert_eq!(rig.repeats(), repeats, "{what}: sent again");
            for (at, client) in rig.clients.iter().enumerate() {
                let sizes = (client.table.len(), rig.clients[0].table.len());
                let same = client.table == rig.clients[0].table;
                assert!(same, "{what}: {at} {sizes:?}");
                let count = rig.m.neighbor_rib_snapshot(client.id()).advertised_count;
                assert_eq!(count, client.table.len(), "{what}: {at} is counted wrong");
            }
            let lists = [0, 1, 2].map(|at| rig.list_of(at));
            assert_eq!(lists, [list, None, list], "{what}");
            rig.check(&what, &families);
            assert_eq!([rig.repeats()[0], rig.repeats()[2]], [0; 2], "{what}");
        }
    }
}

/// Early clients on a shared one-row release receive the validation-ranking
/// winner: the page's proof positions carry the selected route for both
/// settings.
#[test]
fn shared_release_content_follows_validation_ranking() {
    use super::super::orr_and_held_first_table::PageSizeGuard;
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let _pages = PageSizeGuard::set(1, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let other = Ipv4Addr::new(192, 0, 2, 33);
    for (ranking, winner) in [
        (crate::ValidationRanking::Off, SOURCE),
        (crate::ValidationRanking::On, other),
    ] {
        let mut rig = Rig::held(0, 18, &[V4]);
        rig.m.loc_rib.set_validation_ranking(ranking);
        rig.m.handle_rpki_cache_update(
            std::sync::Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: prefix.addr.into(),
                prefix_len: prefix.len,
                max_len: prefix.len,
                origin_asn: 65005,
            }])),
            None,
        );
        rig.m.handle_update(registering_peer_up(peer_v4(other), 1));
        let a = make_multipath_route(prefix, SOURCE, vec![65001, 65003], 200);
        let b = make_multipath_route(prefix, other, vec![65001, 65005], 100);
        let mut rows = v4_rows(4);
        rows.push(a);
        rig.m.handle_update(update(SOURCE, rows));
        rig.m.handle_update(update(other, vec![b]));
        drain_route_chunks(&mut rig.m);
        assert!(rig.m.loc_rib.get(&Prefix::V4(prefix)).is_none());
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.advance_past(0);
        rig.read();
        assert_eq!(rig.lists(), 1);
        rig.settle();
        for client in &rig.clients {
            let row = client
                .table
                .get(&(Prefix::V4(prefix), 0))
                .expect("the released prefix reached every early client");
            assert_eq!(row.0, peer_v4(winner), "{ranking:?} client {}", client.n);
        }
    }
}
