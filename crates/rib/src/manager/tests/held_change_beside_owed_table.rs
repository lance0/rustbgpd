//! Changes for clients whose table of one unicast family is still owed while
//! another restarting neighbor holds the other family again.
use rustbgpd_policy::PolicyChain;
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry};
use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};

use super::orr_and_held_first_table::*;
use super::own_policy_first_table::{own_up, run_jobs};
use super::*;
use crate::orr::fixtures::square_topology;

/// Routes of each family.
const N: usize = 16;
/// The restarting neighbors of each family.
const RESTARTING: [[Ipv4Addr; 2]; 2] = [
    [V6_WAITER, LATE_WAITER],
    [Ipv4Addr::new(10, 255, 2, 3), Ipv4Addr::new(10, 255, 2, 4)],
];
const FAMILIES: [(Afi, Safi); 2] = [V4, V6];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Grouped,
    OwnTable,
    AddPath,
    /// It sends outbound route filters for IPv4.
    Orf,
    Orr,
}

#[derive(Clone)]
struct Client {
    kind: Kind,
    policy: usize,
    limited: bool,
    /// The only IPv4 prefix that its filter permits.
    filter: Option<usize>,
    up: bool,
    session: u64,
}

fn addr(i: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 212, 0, u8::try_from(i + 1).unwrap())
}

fn peer(i: usize) -> PeerId {
    peer_v4(addr(i))
}

/// A dataset that names `prefixes`, and a policy that rejects them.
fn dataset(prefixes: &[Prefix]) -> (Arc<DatasetHandle>, PolicyChain) {
    let handle = Arc::new(DatasetHandle::new(
        "refused",
        DatasetKind::Prefix,
        named(prefixes),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let policy = super::cursor_presize::rpol_chain(
        "dataset prefix-set refused\n\
         policy p { term own { if route.prefix in refused { reject } } term rest { accept } }",
        &bindings,
    );
    (handle, policy)
}

fn named(prefixes: &[Prefix]) -> DatasetData {
    let entries = prefixes.iter().copied().map(PrefixSetEntry::exact);
    DatasetData::Prefix(PrefixSet::new(entries))
}

struct World {
    m: RibManager,
    clients: Vec<Client>,
    rx: Vec<Option<mpsc::Receiver<OutboundRouteUpdate>>>,
    readers: Vec<Reader>,
    paused: Vec<bool>,
    /// The last session of each restarting neighbor.
    sessions: [[u64; 2]; 2],
    capacity: usize,
    txn: u64,
}

impl World {
    /// `hold`: both families wait for their restarting neighbors.
    fn new(capacity: usize, clients: Vec<Client>, hold: bool) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let mut m = RibManager::new(rx, dummy_query_rx(), None, Some(CLUSTER_ID), metrics);
        if hold {
            let waiters = [0, 1].map(|f| {
                RESTARTING[f].map(|a| SelectionDeferralWaiterConfig {
                    peer: peer_v4(a).into(),
                    families: vec![FAMILIES[f]],
                })
            });
            m = m.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: waiters.into_iter().flatten().collect(),
            });
        }
        m.flush_poll_budget = Duration::ZERO;
        m.initial_dump_defer_min_routes = usize::MAX;
        m.initial_member_replays.min_routes = Some(usize::MAX);
        for source in [ORR_FEED, SRC_X, SRC_Y] {
            register_rr_source(&mut m, source, 1);
        }
        m.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id: 1,
            peer: peer_v4(ORR_FEED),
            announced: square_topology(ORR_FEED),
            withdrawn: Vec::new(),
        });
        Self {
            m,
            rx: clients.iter().map(|_| None).collect(),
            readers: clients.iter().map(|_| Reader::default()).collect(),
            paused: vec![false; clients.len()],
            clients,
            sessions: [[0; 2]; 2],
            capacity,
            txn: 0,
        }
    }

    fn connect(&mut self, i: usize, policy: Option<PolicyChain>) {
        let (tx, rx) = mpsc::channel(self.capacity);
        self.rx[i] = Some(rx);
        self.readers[i] = Reader::default();
        self.paused[i] = false;
        let Client { kind, session, .. } = self.clients[i];
        let families = FAMILIES.to_vec();
        let mut up = if kind == Kind::OwnTable {
            own_up(addr(i), session, tx, families, true, policy)
        } else {
            let vantage = (kind == Kind::Orr).then(orr_vantage_b);
            let paths = if kind == Kind::AddPath {
                vec![(V4, 2), (V6, 2)]
            } else {
                Vec::new()
            };
            rr_client_peer_up(addr(i), session, tx, families, vantage, paths, policy)
        };
        if kind == Kind::Orf
            && let RibUpdate::PeerUp {
                negotiated_orf_recv,
                ..
            } = &mut up
        {
            *negotiated_orf_recv = vec![V4];
        }
        self.m.handle_update(up);
        if self.m.pending_initial_registrations.contains(&peer(i)) {
            self.m.complete_outbound_registration(peer(i));
        }
        if kind == Kind::Orf {
            self.send_filter(i);
        }
    }

    fn send_filter(&mut self, i: usize) {
        let (prefix, min_len) = match self.clients[i].filter {
            Some(n) => (v4_prefix(n), 32),
            None => (Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)), 0),
        };
        let entry = |action| AddressPrefixOrf {
            action,
            match_: OrfMatch::Permit,
            sequence: 1,
            min_len,
            max_len: 32,
            prefix: Some(prefix),
        };
        self.m.handle_update(RibUpdate::PeerOrfUpdate {
            peer: peer(i),
            session_id: self.clients[i].session,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            when: WhenToRefresh::Immediate,
            groups: vec![vec![entry(OrfAction::RemoveAll), entry(OrfAction::Add)]],
            reply: oneshot::channel().0,
        });
    }

    fn set_limits(&mut self) {
        self.txn += 1;
        let limited = self.clients.iter().enumerate().filter(|(_, c)| c.limited);
        let peers: Vec<_> = limited.map(|(i, _)| peer(i)).collect();
        install_limits_of(&mut self.m, self.txn, &peers, 1_000, 1_000);
    }

    /// `source` announces `prefix` with this preference, or withdraws it.
    fn route(&mut self, source: Ipv4Addr, session: u64, prefix: Prefix, preference: Option<u32>) {
        let next_hop = next_hop_of(if source == SRC_Y { SRC_Y } else { SRC_X });
        let (come, go) = match preference {
            Some(lp) => (
                vec![ibgp_route(prefix, source, next_hop, lp, Vec::new())],
                Vec::new(),
            ),
            None => (Vec::new(), vec![(prefix, 0)]),
        };
        self.m.handle_update(received(source, session, come, go));
        drain_route_chunks(&mut self.m);
    }

    /// Restarting neighbor `n` of family `f` connects: the family is held.
    fn restart(&mut self, f: usize, n: usize) {
        self.sessions[f][n] += 1;
        waiter_up(
            &mut self.m,
            RESTARTING[f][n],
            self.sessions[f][n],
            FAMILIES[f],
        );
    }

    /// It leaves again before its End-of-RIB: the family is released.
    fn collide(&mut self, f: usize, n: usize) {
        self.restart(f, n);
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(RESTARTING[f][n]),
            session_id: self.sessions[f][n],
        });
    }

    fn releasing(&self) -> bool {
        [Afi::Ipv4, Afi::Ipv6]
            .into_iter()
            .any(|afi| self.m.unicast_release_in_progress(afi))
    }

    fn free_families(&self) -> Vec<(Afi, Safi)> {
        let free = |f: &(Afi, Safi)| !self.m.selection_deferred(*f);
        FAMILIES.into_iter().filter(free).collect()
    }

    fn read(&mut self) {
        for i in 0..self.rx.len() {
            if self.paused[i] {
                continue;
            }
            while let Some(Ok(mut update)) = self.rx[i].as_mut().map(mpsc::Receiver::try_recv) {
                // The writer leaves out what the client itself announced.
                if let Some(own) = update.announce_source_exclusion {
                    let rows = update.announce.iter().filter(|r| r.peer != own).cloned();
                    update.announce = Arc::new(rows.collect());
                }
                self.readers[i].take(&update, &|_, _| ());
            }
        }
    }

    fn is_idle(&self) -> bool {
        !self.m.resync_tick_pending()
            && !self.m.unicast_release_runnable()
            && !self.m.initial_member_replays.runnable()
            && self.m.first_group_build.is_none()
            && self.m.source_departure.is_none()
            && !self.m.validation_walk_runnable()
            && (0..self.clients.len()).all(|i| {
                !self.m.eor_retry_pending(peer(i)) && !self.m.loc_rib.first_table_open(peer(i))
            })
    }

    /// Runs what is left to do. Returns whether it came to an end.
    fn settle(&mut self) -> bool {
        self.paused.fill(false);
        (0..3_000).any(|n| {
            self.m.settle_orr_rebuild();
            self.m.wake_initial_member_replay();
            run_jobs(&mut self.m, peer(n % self.clients.len()));
            drain_route_chunks(&mut self.m);
            self.read();
            self.is_idle()
        })
    }

    /// The actor takes no command while a staged page waits for its members.
    fn finish_page(&mut self) {
        while self.m.release_delivery_pending() {
            self.m.advance_unicast_release();
            self.read();
        }
    }
}

/// A client that connected in the hold of both families has its IPv4 table,
/// and is owed IPv6, when another neighbor restarts and IPv4 is held again. A
/// dataset change then keeps back a changed IPv4 route. It must not keep back
/// the IPv6 table as well, which no hold is for.
#[test]
fn a_held_change_leaves_the_owed_table_of_the_other_family() {
    let _guard = PageSizeGuard::set(4, 16);
    for kind in [Kind::Orf, Kind::Orr] {
        for limited in [false, true] {
            let (handle, policy) = dataset(&[v4_prefix(5)]);
            let client = Client {
                kind,
                policy: 0,
                limited,
                filter: None,
                up: true,
                session: 1,
            };
            let mut w = World::new(64, vec![client], true);
            w.restart(0, 0);
            w.restart(1, 0);
            for i in 0..N {
                w.route(SRC_X, 1, v4_prefix(i), Some(100));
                w.route(SRC_X, 1, v6_prefix(i), Some(100));
            }
            w.set_limits();
            w.connect(0, Some(policy));
            assert!(w.settle());
            w.collide(0, 0);
            w.collide(1, 0);
            drain_unicast_release(&mut w.m);
            let sent = |w: &World| FAMILIES.map(|f| w.readers[0].paths(&[f]).len());
            for _ in 0..20 {
                w.read();
                if sent(&w) != [0, 0] {
                    break;
                }
                let _ = w.m.resync_dirty_peers(true);
            }
            let context = format!("{kind:?}, limited {limited}");
            assert_eq!(sent(&w), [N - 1, 0], "{context}: only IPv4 was sent");

            w.restart(0, 1);
            assert_eq!(w.free_families(), [V6]);
            handle.refresh(named(&[v4_prefix(6)]));
            w.m.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer(0)],
                swaps: None,
                reply: oneshot::channel().0,
            });
            assert!(w.settle());
            assert_eq!(w.free_families(), [V6]);
            assert_eq!(sent(&w), [N - 1, N], "{context}: in the hold");

            w.m.expire_selection_deferral();
            assert!(w.settle());
            assert_eq!(sent(&w), [N - 1, N], "{context}: after it");
            let held = w.readers[0].paths(&[V4]);
            assert!(held.contains_key(&v4_prefix(5)) && !held.contains_key(&v4_prefix(6)));
        }
    }
}

/// The client has both tables when IPv4 is held again, and an IPv6 change
/// reaches it. Then it stops reading and is owed changes of IPv6. A dataset
/// change that keeps back an IPv4 route must not keep those back too.
#[test]
fn a_held_change_leaves_rows_owed_after_a_send_in_the_hold() {
    let _guard = PageSizeGuard::set(4, 16);
    for kind in [Kind::Orf, Kind::Orr] {
        let (handle, policy) = dataset(&[v4_prefix(5)]);
        let client = Client {
            kind,
            policy: 0,
            limited: false,
            filter: None,
            up: true,
            session: 1,
        };
        let mut w = World::new(3, vec![client], true);
        w.restart(0, 0);
        w.restart(1, 0);
        for i in 0..N {
            w.route(SRC_X, 1, v4_prefix(i), Some(100));
            w.route(SRC_X, 1, v6_prefix(i), Some(100));
        }
        w.connect(0, Some(policy));
        assert!(w.settle());
        w.collide(0, 0);
        w.collide(1, 0);
        assert!(w.settle());
        let sent = |w: &World| FAMILIES.map(|f| w.readers[0].paths(&[f]).len());
        assert_eq!(sent(&w), [N - 1, N], "{kind:?}: both tables were sent");

        w.restart(0, 1);
        w.route(SRC_X, 1, v6_prefix(N), Some(100));
        w.read();
        w.paused[0] = true;
        for i in 0..6 {
            w.route(SRC_X, 1, v6_prefix(i), None);
        }
        assert!(w.m.owes_sendable_rows(peer(0)), "{kind:?}");
        // The writer has room for the changed IPv4 route.
        let update = w.rx[0].as_mut().unwrap().try_recv().unwrap();
        w.readers[0].take(&update, &|_, _| ());
        handle.refresh(named(&[v4_prefix(6)]));
        w.m.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
            peers: vec![peer(0)],
            swaps: None,
            reply: oneshot::channel().0,
        });
        assert!(w.m.dirty_peers.contains(&peer(0)), "{kind:?}");
        assert!(w.settle());
        assert_eq!(w.free_families(), [V6]);
        assert_eq!(sent(&w), [N - 1, N - 5], "{kind:?}: in the hold");
    }
}

/// Clients of every kind while a neighbor that restarted twice ends a release
/// early: routes, policies, datasets, limits, filters, sessions, resends and
/// more restarts at random. A family that no hold is for ends as in a daemon
/// that never held it, and so does each family after the hold.
fn history(seed: u64) {
    // The turns of the release, to start near its end.
    let turns = history_from(seed, None);
    history_from(seed, Some(turns));
}

#[expect(
    clippy::too_many_lines,
    reason = "one random history with every event, and its checks"
)]
fn history_from(seed: u64, turns: Option<usize>) -> usize {
    let mut rng = Rng::new(seed.wrapping_mul(0x5851_f42d_4c95_7f2d));
    for _ in 0..3 {
        rng.next(2);
    }
    let (handle, reads_dataset) = dataset(&[v4_prefix(5)]);
    let policies = [
        None,
        Some(deny_prefixes_chain(&[
            v4_prefix(3),
            v6_prefix(3),
            v4_prefix(9),
        ])),
        Some(reads_dataset),
    ];
    let kinds = [
        Kind::Grouped,
        Kind::Grouped,
        Kind::Grouped,
        Kind::Orr,
        Kind::OwnTable,
        Kind::OwnTable,
        Kind::AddPath,
        Kind::Orf,
        Kind::Orf,
    ];
    let clients = kinds.map(|kind| Client {
        kind,
        policy: if kind == Kind::AddPath {
            rng.next(2)
        } else {
            [0, 0, 1, 2][rng.next(4)]
        },
        limited: rng.next(4) == 0,
        filter: None,
        up: rng.next(8) != 0,
        session: 1,
    });
    let mut routes: BTreeMap<(Ipv4Addr, Prefix), u32> = BTreeMap::new();
    let mut w = World::new([2, 3, 64, 64][rng.next(4)], clients.to_vec(), true);
    if rng.next(2) == 0 {
        w.m.initial_dump_defer_min_routes = 1;
        w.m.initial_member_replays.min_routes = Some(1);
    }
    let both = rng.next(2) == 0;
    w.restart(0, 0);
    w.restart(1, 0);
    if !both {
        w.m.handle_update(eor(RESTARTING[1][0], 1, V6));
        w.m.handle_update(eor(RESTARTING[1][1], 1, V6));
    }
    for i in 0..N {
        for prefix in [v4_prefix(i), v6_prefix(i)] {
            for source in [SRC_X, SRC_Y] {
                if rng.next(4) != 0 {
                    let preference = [90, 100, 110][rng.next(3)];
                    routes.insert((source, prefix), preference);
                    w.route(source, 1, prefix, Some(preference));
                }
            }
        }
    }
    w.set_limits();
    for i in 0..w.clients.len() {
        if w.clients[i].up {
            w.connect(i, policies[w.clients[i].policy].clone());
            w.read();
        }
    }
    // Two of the clients announce routes too.
    for i in 0..2 {
        if w.clients[i].up {
            for n in 0..N {
                if rng.next(4) == 0 {
                    let prefix = [v4_prefix(n), v6_prefix(n)][rng.next(2)];
                    routes.insert((addr(i), prefix), 120);
                    w.route(addr(i), 1, prefix, Some(120));
                }
            }
        }
    }
    assert!(w.settle(), "seed {seed}: setup");
    w.collide(0, 0);
    if both {
        w.collide(1, 0);
    }
    let Some(turns) = turns else {
        let mut turns = 0;
        while w.releasing() {
            w.m.advance_unicast_release();
            w.read();
            turns += 1;
        }
        return turns;
    };
    let before_end = if rng.next(4) == 0 {
        rng.next(turns + 1)
    } else {
        1 + rng.next(6)
    };
    for _ in 0..turns.saturating_sub(before_end) {
        w.m.advance_unicast_release();
        w.read();
    }
    let resend = |w: &mut World, i: usize| {
        w.m.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: peer(i),
            reply: oneshot::channel().0,
            done: None,
        });
    };
    let mut log = Vec::new();
    for i in 0..w.clients.len() {
        if w.clients[i].up && rng.next(4) != 0 {
            resend(&mut w, i);
            log.push(format!("resend {i}"));
        }
    }
    let mut expired = false;
    for _ in 0..(6 + rng.next(20)) {
        let action = rng.next(26);
        if action >= 8 {
            w.finish_page();
        }
        if action >= 13 {
            drain_source_departure(&mut w.m);
        }
        let i = rng.next(w.clients.len());
        let n = rng.next(N);
        let prefix = [v4_prefix(n), v6_prefix(n)][rng.next(2)];
        log.push(match action {
            0..=4 => {
                w.m.advance_unicast_release();
                "turn".into()
            }
            5 | 6 => {
                run_jobs(&mut w.m, peer(i));
                "jobs".into()
            }
            7 => {
                w.paused[i] = !w.paused[i];
                format!("pause {i}")
            }
            8..=12 => {
                let (source, session) = match rng.next(5) {
                    c @ (0 | 1) if w.clients[c].up => (addr(c), w.clients[c].session),
                    2 => (SRC_Y, 1),
                    _ => (SRC_X, 1),
                };
                let preference = (rng.next(2) == 0).then(|| [80, 100, 130][rng.next(3)]);
                match preference {
                    Some(preference) => routes.insert((source, prefix), preference),
                    None => routes.remove(&(source, prefix)),
                };
                w.route(source, session, prefix, preference);
                format!("route {source} {prefix:?} {preference:?}")
            }
            13 | 14 if w.clients[i].up => {
                let choices = if w.clients[i].kind == Kind::AddPath {
                    2
                } else {
                    3
                };
                w.clients[i].policy = rng.next(choices);
                w.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: peer(i),
                    export_policy: policies[w.clients[i].policy].clone(),
                    reply: oneshot::channel().0,
                });
                format!("policy {i} {}", w.clients[i].policy)
            }
            15 => {
                let prior = handle.pin();
                let changed = handle.refresh(named(&[v4_prefix(n), v4_prefix(n + 1)]));
                let readers = w.clients.iter().enumerate();
                let peers: Vec<_> = readers
                    .filter(|(_, c)| c.up && c.policy == 2)
                    .map(|(i, _)| peer(i))
                    .collect();
                if changed.is_some() && !peers.is_empty() {
                    let swap = crate::update::DatasetSwap {
                        handle: Arc::clone(&handle),
                        prior,
                    };
                    w.m.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                        peers,
                        swaps: (rng.next(2) == 0).then(|| vec![swap]),
                        reply: oneshot::channel().0,
                    });
                }
                format!("dataset {n}")
            }
            16 => {
                w.clients[i].limited = !w.clients[i].limited;
                w.set_limits();
                format!("limit {i} {}", w.clients[i].limited)
            }
            17 | 18 => {
                let was = w.clients[i].up;
                if was {
                    w.m.handle_update(RibUpdate::PeerDown {
                        peer: peer(i),
                        session_id: w.clients[i].session,
                    });
                    w.rx[i] = None;
                    routes.retain(|(source, _), _| *source != addr(i));
                    w.clients[i].up = false;
                    w.clients[i].filter = None;
                }
                if !was || rng.next(3) != 0 {
                    if rng.next(2) == 0 {
                        drain_source_departure(&mut w.m);
                    }
                    w.clients[i].up = true;
                    w.clients[i].session += 1;
                    w.connect(i, policies[w.clients[i].policy].clone());
                }
                format!("session {i} was {was} now {}", w.clients[i].up)
            }
            19 | 20 if w.clients[i].up => {
                resend(&mut w, i);
                format!("resend {i}")
            }
            21 | 22 => {
                let i = 7 + rng.next(2);
                if w.clients[i].up {
                    w.clients[i].filter = (rng.next(2) == 0).then_some(n);
                    w.send_filter(i);
                }
                format!("filter {i} {:?}", w.clients[i].filter)
            }
            23 if !expired => {
                let f = rng.next(if both { 2 } else { 1 });
                w.restart(f, 1);
                format!("hold {f}")
            }
            24 if !expired => {
                let (f, n) = (rng.next(if both { 2 } else { 1 }), rng.next(2));
                w.collide(f, n);
                format!("collide {f} {n}")
            }
            25 if !expired && rng.next(3) == 0 => {
                expired = true;
                w.m.expire_selection_deferral();
                "expire".into()
            }
            _ => "none".into(),
        });
        w.read();
    }

    let mut never_held = World::new(4096, w.clients.clone(), false);
    never_held.set_limits();
    for i in 0..w.clients.len() {
        if w.clients[i].up {
            never_held.connect(i, policies[w.clients[i].policy].clone());
        }
    }
    for (&(source, prefix), &preference) in &routes {
        let client = (0..w.clients.len()).find(|&i| addr(i) == source);
        let session = client.map_or(1, |i| w.clients[i].session);
        never_held.route(source, session, prefix, Some(preference));
        never_held.read();
    }
    assert!(never_held.settle(), "seed {seed}: reference");
    let compare = |w: &World, families: &[(Afi, Safi)], when: &str| {
        for (i, client) in w.clients.iter().enumerate().filter(|(_, c)| c.up) {
            assert_eq!(
                w.readers[i].paths(families),
                never_held.readers[i].paths(families),
                "seed {seed} {when}: client {i} {:?} policy {} limited {} {families:?}\n{log:#?}",
                client.kind,
                client.policy,
                client.limited,
            );
        }
    };
    if !expired {
        assert!(w.settle(), "seed {seed}: in the hold\n{log:#?}");
        compare(&w, &w.free_families(), "in the hold");
        w.m.expire_selection_deferral();
    }
    assert!(w.settle(), "seed {seed}: after the hold\n{log:#?}");
    compare(&w, &FAMILIES, "after the hold");
    for (i, _) in w.clients.iter().enumerate().filter(|(_, c)| c.up) {
        let markers = FAMILIES.map(|f| w.readers[i].markers.get(&f).copied());
        assert_eq!(
            markers,
            [Some(1); 2],
            "seed {seed}: End-of-RIB {i}\n{log:#?}"
        );
        assert!(
            !w.m.resync_pending(peer(i)),
            "seed {seed}: client {i} is behind\n{log:#?}"
        );
    }
    turns
}

#[test]
fn random_histories_near_the_end_of_a_release_match_no_hold() {
    let _guard = PageSizeGuard::set(4, 16);
    let first = setting("HOLD_FIRST", 0);
    (first..first + setting("HOLD_SEEDS", 30)).for_each(history);
}

/// A random history in which a client that sends route filters got its IPv6
/// table only when the hold of IPv4 ended.
#[test]
fn history_11406_sends_the_owed_table_in_the_hold() {
    let _guard = PageSizeGuard::set(4, 16);
    history(11_406);
}
