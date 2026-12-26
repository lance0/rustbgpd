//! A client changes its route targets: only VPN and EVPN rows are compared
//! and sent, and the client ends with the table of a full resync.
use super::lifecycle::test_routes_received;
use super::update_groups::peer_context_chain;
use super::work_scaling::checkpoints_in;
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const SOURCES: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];

/// The address families of a client, and whether its policy reads the client,
/// so that it has a table of its own.
#[derive(Clone, Copy, Debug)]
struct Kind(&'static [(Afi, Safi)], bool);

const KINDS: [Kind; 6] = [
    Kind(&[V4, EVPN, RTC], false),
    Kind(&[V4, VPN, RTC], false),
    Kind(&[V4, VPN, RTC], true),
    Kind(&[V4, VPN, EVPN, RTC], false),
    Kind(&[V4, VPN, EVPN, RTC], true),
    Kind(&[V4, VPN, RTC], false),
];

fn client_up(
    kind: Kind,
    ip: Ipv4Addr,
    session: u64,
    out: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    let policy = kind.1.then(peer_context_chain);
    let mut up = super::update_groups_recovery::peer_up(peer_v4(ip), out, policy);
    if let RibUpdate::PeerUp {
        session_id,
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        *session_id = session;
        *sendable_families = kind.0.to_vec();
        *is_ebgp = true;
    }
    up
}

fn interest(ip: Ipv4Addr, session_id: u64, add: &[u16], remove: &[u16]) -> RibUpdate {
    let rows = |targets: &[u16]| -> Vec<_> {
        (targets.iter())
            .map(|&target| make_rtc_rib_route(ip, target, 100))
            .collect()
    };
    RibUpdate::RtcRoutesReceived {
        peer: peer_v4(ip),
        session_id,
        announced: rows(add),
        withdrawn: rows(remove)
            .iter()
            .map(crate::route::RtcRibRoute::key)
            .collect(),
    }
}

fn unicast_row(source: usize, n: u32, value: u8) -> Route {
    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + n), 32),
        SOURCES[source],
    );
    route.next_hop = IpAddr::V4(Ipv4Addr::new(198, 51, 100, value));
    route
}

fn vpn_row(source: usize, n: u8, target: u16, value: u8) -> VpnRibRoute {
    let mut route = make_vpn_rib_route_with_rts(SOURCES[source], n, vec![rt(target)]);
    route.next_hop = IpAddr::V4(Ipv4Addr::new(198, 51, 100, value));
    route
}

fn evpn_row(source: usize, n: u8, target: u16, value: u8) -> EvpnRibRoute {
    let mut route = make_evpn_imet(SOURCES[source], n.into());
    route.attributes = vpn_row(source, n, target, value).attributes;
    route.next_hop = IpAddr::V4(Ipv4Addr::new(198, 51, 100, value));
    route
}

/// The work and the rows of one change that the client wants, one that no
/// route has, and the removal of the first, with `routes` IPv4 routes.
fn change_work(kind: Kind, routes: u32) -> Vec<(usize, [usize; 3])> {
    let (_, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(SOURCES[0]), 0);
    let mut update = test_routes_received(
        peer_v4(SOURCES[0]),
        (0..routes).map(|n| unicast_row(0, n, 1)).collect(),
    );
    let target = |n: u8| 1 + u16::from(n % 2);
    if let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update {
        evpn_announced.extend((0..20).map(|n| evpn_row(0, n, target(n), 1)));
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let rows = (0..20).map(|n| vpn_row(0, n, target(n), 1)).collect();
    manager.handle_vpn_routes_received(peer_v4(SOURCES[0]), rows, vec![]);

    let ip = Ipv4Addr::new(10, 1, 0, 1);
    let (out, mut wire) = mpsc::channel(4096);
    manager.handle_update(client_up(kind, ip, 0, out));
    let mut read = || {
        let mut rows = [0; 3];
        while let Ok(update) = wire.try_recv().map(delivered) {
            rows[0] += update.announce.len() + update.unicast_withdrawals().count();
            rows[1] += update.vpn_announce.len() + update.evpn_announce.len();
            rows[2] += update.vpn_withdraw.len() + update.evpn_withdraw.len();
        }
        rows
    };
    manager.handle_update(interest(ip, 0, &[1], &[]));
    drain_resync_ticks(&mut manager);
    let first = read();
    assert_eq!(first[0], routes as usize, "{kind:?}: first table");
    [
        interest(ip, 0, &[2], &[]),
        interest(ip, 0, &[9], &[]),
        interest(ip, 0, &[], &[1]),
    ]
    .into_iter()
    .map(|change| {
        let work = checkpoints_in(|| manager.handle_update(change));
        assert!(!manager.dirty_peers.contains(&peer_v4(ip)), "{kind:?}");
        (work["checkpoints"], read())
    })
    .collect()
}

#[tokio::test]
async fn a_target_change_reads_and_sends_no_unicast_row() {
    for kind in KINDS {
        let half = 10 * (kind.0.len() - 2);
        let small = change_work(kind, 1_000);
        eprintln!("{kind:?}: {small:?}");
        assert_eq!(
            small.iter().map(|(_, rows)| *rows).collect::<Vec<_>>(),
            [[0, half, 0], [0, 0, 0], [0, 0, half]],
            "{kind:?}: unicast, announced and withdrawn rows"
        );
        assert_eq!(small, change_work(kind, 8_000), "{kind:?}");
    }
}

/// Withdraws 200 routes of target 200 in ten UPDATEs. The grouped client has
/// a full writer and `rows` routes of target 100, and wants `target`. Returns
/// the keys copied from its table, the work, and whether it is behind.
fn withdraw_work(target: u16, rows: u32) -> (usize, usize, bool) {
    let (_, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for source in SOURCES {
        register_test_peer(&mut manager, peer_v4(source), 0);
    }
    let send = |manager: &mut RibManager, source: usize, numbers: std::ops::Range<u32>| {
        let rows = numbers.map(|n| {
            let mut row = vpn_row(source, 0, 100 * (1 + u16::try_from(source).unwrap()), 1);
            row.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x1500_0000 + n), 32).unwrap();
            row
        });
        let rows: Vec<_> = rows.collect();
        let keys: Vec<_> = rows.iter().map(VpnRibRoute::key).collect();
        manager.handle_vpn_routes_received(peer_v4(SOURCES[source]), rows, vec![]);
        keys
    };
    send(&mut manager, 0, 0..rows);
    let leaving = send(&mut manager, 1, rows..rows + 200);
    let ip = Ipv4Addr::new(10, 1, 0, 1);
    let (out, mut wire) = mpsc::channel(8);
    manager.handle_update(client_up(KINDS[1], ip, 0, out.clone()));
    manager.handle_update(interest(ip, 0, &[target], &[]));
    while wire.try_recv().map(delivered).is_ok() {}
    drain_resync_ticks(&mut manager);
    let peer = peer_v4(ip);
    assert!(manager.vpn_grouped_member_of(peer).is_some() && !manager.dirty_peers.contains(&peer));
    while out.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let copied = manager.adj_rib_out_commit_stats.group_capture_projections;
    let work = checkpoints_in(|| {
        for page in leaving.chunks(20) {
            manager.handle_vpn_routes_received(peer_v4(SOURCES[1]), vec![], page.to_vec());
        }
    });
    (
        manager.adj_rib_out_commit_stats.group_capture_projections - copied,
        work["checkpoints"],
        manager.dirty_peers.contains(&peer),
    )
}

#[tokio::test]
async fn a_full_client_that_wants_none_of_the_withdrawn_routes_costs_no_copy() {
    let small = withdraw_work(100, 1_000);
    eprintln!("unaffected {small:?}, {:?}", withdraw_work(100, 4_000));
    assert_eq!((small.0, small.2), (0, false));
    assert_eq!(small, withdraw_work(100, 4_000));
    // A client that has them keeps the record of what it was sent.
    let (copied, _, behind) = withdraw_work(200, 1_000);
    assert!(copied >= 200 && behind, "{copied}");
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 8) % n as u64).unwrap()
    }
}

/// Next hops by family and number.
type Table = BTreeMap<(char, u32), IpAddr>;

struct Client {
    kind: Kind,
    ip: Ipv4Addr,
    room: usize,
    session: u64,
    targets: BTreeSet<u16>,
    /// None while its session is down.
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    /// It does not read.
    shut: bool,
    table: Table,
    ends: Vec<(Afi, Safi)>,
}

impl Client {
    fn read(&mut self) {
        let Some(rx) = self.rx.as_mut().filter(|_| !self.shut) else {
            return;
        };
        let unicast = |prefix: Prefix| match prefix {
            Prefix::V4(prefix) => ('4', u32::from(prefix.addr)),
            Prefix::V6(_) => unreachable!(),
        };
        let vpn = |key: &rustbgpd_wire::VpnRouteKey| match key.prefix {
            VpnPrefix::V4 { addr, .. } => ('v', u32::from(addr)),
            VpnPrefix::V6 { .. } => unreachable!(),
        };
        let evpn = |key: &rustbgpd_wire::EvpnRouteKey| match key {
            rustbgpd_wire::EvpnRouteKey::Imet { ethernet_tag, .. } => ('e', ethernet_tag.0),
            _ => unreachable!(),
        };
        while let Ok(update) = rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                self.table.remove(&unicast(*prefix));
            }
            for key in &update.vpn_withdraw {
                self.table.remove(&vpn(&key.nlri_key));
            }
            for key in &update.evpn_withdraw {
                self.table.remove(&evpn(key));
            }
            for route in update.announce.iter() {
                self.table.insert(unicast(route.prefix), route.next_hop);
            }
            for route in update.vpn_announce.iter() {
                self.table.insert(vpn(&route.nlri.key()), route.next_hop);
            }
            for route in update.evpn_announce.iter() {
                self.table.insert(evpn(&route.key()), route.next_hop);
            }
            self.ends.extend(&update.end_of_rib);
        }
    }
}

struct History {
    tx: mpsc::Sender<RibUpdate>,
    clients: Vec<Client>,
    rng: Rng,
    /// The routes of the sources: target and next hop.
    live: BTreeMap<(char, u32), (u16, IpAddr)>,
    held: Vec<(Afi, Safi)>,
    /// Resend everything after each change.
    whole: bool,
}

impl History {
    async fn send(&self, message: RibUpdate) {
        self.tx.send(message).await.unwrap();
    }

    async fn up(&mut self, at: usize) {
        let client = &mut self.clients[at];
        let (out, rx) = mpsc::channel(client.room);
        client.session += 1;
        client.rx = Some(rx);
        client.table.clear();
        client.ends.clear();
        client.targets.clear();
        let up = client_up(client.kind, client.ip, client.session, out);
        self.send(up).await;
    }

    /// A source announces or withdraws a route of some of the families.
    async fn route(&mut self) {
        let n = u8::try_from(self.rng.next(24)).unwrap();
        let source = usize::from(n % 2);
        let target = 1 + u16::try_from(self.rng.next(3)).unwrap();
        let value = 1 + u8::try_from(self.rng.next(200)).unwrap();
        let gone = self.rng.next(3) == 0;
        let families = 1 + self.rng.next(7);
        let peer = peer_v4(SOURCES[source]);
        let unicast = unicast_row(source, n.into(), value);
        let vpn = vpn_row(source, n, target, value);
        let evpn = evpn_row(source, n, target, value);
        let VpnPrefix::V4 {
            addr: vpn_address, ..
        } = vpn.nlri.prefix
        else {
            unreachable!()
        };
        let numbers = [
            ('4', 0x1400_0000 + u32::from(n)),
            ('e', n.into()),
            ('v', vpn_address.into()),
        ];
        for (at, key) in numbers.into_iter().enumerate() {
            if families & 1 << at == 0 {
                continue;
            }
            if gone {
                self.live.remove(&key);
            } else {
                self.live.insert(key, (target, unicast.next_hop));
            }
        }
        if families & 4 != 0 {
            let withdrawn = if gone { vec![vpn.key()] } else { vec![] };
            self.send(RibUpdate::VpnRoutesReceived {
                peer,
                session_id: 0,
                announced: if gone { vec![] } else { vec![vpn] },
                withdrawn,
            })
            .await;
        }
        let mut update = test_routes_received(peer, vec![]);
        if let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            evpn_announced,
            evpn_withdrawn,
            ..
        } = &mut update
        {
            match (families & 1 != 0, gone) {
                (true, true) => withdrawn.push((unicast.prefix, 0)),
                (true, false) => announced.push(unicast),
                _ => {}
            }
            match (families & 2 != 0, gone) {
                (true, true) => evpn_withdrawn.push(evpn.key()),
                (true, false) => evpn_announced.push(evpn),
                _ => {}
            }
        }
        self.send(update).await;
    }

    async fn targets(&mut self, at: usize) {
        let target = 1 + u16::try_from(self.rng.next(4)).unwrap();
        let swap = self.rng.next(3) == 0;
        let window = self.rng.next(8) == 0;
        let client = &mut self.clients[at];
        if client.rx.is_none() {
            return;
        }
        let (ip, session_id) = (client.ip, client.session);
        let (peer, (afi, safi)) = (peer_v4(ip), RTC);
        if window {
            // A refresh that repeats only one target withdraws the others.
            client.targets = BTreeSet::from([target]);
            self.send(RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            })
            .await;
            self.send(interest(ip, session_id, &[target], &[])).await;
            self.send(RibUpdate::EndRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            })
            .await;
        } else {
            let had = client.targets.contains(&target);
            let remove: Vec<_> = (client.targets.iter().copied())
                .filter(|&old| if old == target { had } else { swap })
                .collect();
            let add = if had { vec![] } else { vec![target] };
            client.targets.retain(|old| !remove.contains(old));
            client.targets.extend(&add);
            self.send(interest(ip, session_id, &add, &remove)).await;
        }
        if self.whole {
            let (reply, _answer) = oneshot::channel();
            self.send(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            })
            .await;
        }
    }

    async fn end_of_rib(&self, ip: Ipv4Addr, session_id: u64, (afi, safi): (Afi, Safi)) {
        self.send(RibUpdate::EndOfRib {
            peer: peer_v4(ip),
            session_id,
            afi,
            safi,
        })
        .await;
    }

    /// The rest: a refresh, a slow client, a session change or a release.
    async fn other(&mut self, at: usize) {
        let what = self.rng.next(5);
        let choice = self.rng.next(12);
        let client = &mut self.clients[at];
        let (peer, session_id) = (peer_v4(client.ip), client.session);
        let up = client.rx.is_some();
        match what {
            0 if up => {
                let (afi, safi) = client.kind.0[choice % client.kind.0.len()];
                self.send(RibUpdate::RouteRefreshRequest {
                    peer,
                    session_id,
                    afi,
                    safi,
                    queued: Arc::default(),
                })
                .await;
            }
            1 if up => {
                self.send(RibUpdate::PeerSlowState {
                    peer,
                    session_id,
                    slow: choice.is_multiple_of(2),
                })
                .await;
            }
            2 if up => {
                client.rx = None;
                self.send(RibUpdate::PeerDown { peer, session_id }).await;
            }
            3 if up => {
                let ip = client.ip;
                self.end_of_rib(ip, session_id, RTC).await;
            }
            4 => {
                if let Some(family) = self.held.pop() {
                    self.end_of_rib(WAITER, 77, family).await;
                }
            }
            _ if up => {}
            _ => self.up(at).await,
        }
    }

    async fn pass(&mut self, turns: usize) {
        for _ in 0..turns {
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.clients.iter_mut().for_each(Client::read);
        }
    }

    /// Every hold ends and every client reads: its table is compared with
    /// the routes that it wants.
    async fn finish(mut self, seed: u64, actor: tokio::task::JoinHandle<RibManager>) -> Vec<Table> {
        while let Some(family) = self.held.pop() {
            self.end_of_rib(WAITER, 77, family).await;
        }
        for at in 0..KINDS.len() {
            self.clients[at].shut = false;
            if self.clients[at].rx.is_none() {
                self.up(at).await;
            }
            let (ip, session) = (self.clients[at].ip, self.clients[at].session);
            self.end_of_rib(ip, session, RTC).await;
        }
        // A writer with one slot can get its last marker after several ticks.
        self.pass(2_000).await;
        drop(self.tx);
        let manager = actor.await.unwrap();
        for client in &self.clients {
            let context = format!("seed {seed} whole {} {:?}", self.whole, client.kind);
            assert!(
                !manager.dirty_peers.contains(&peer_v4(client.ip)),
                "{context}"
            );
            let families = client.kind.0;
            for family in families {
                assert!(
                    client.ends.contains(family),
                    "{context} End-of-RIB {family:?}"
                );
            }
            let expected: Table = (self.live.iter())
                .filter(|((family, _), (target, _))| match family {
                    'v' => families.contains(&VPN) && client.targets.contains(target),
                    'e' => families.contains(&EVPN) && client.targets.contains(target),
                    _ => true,
                })
                .map(|(key, (_, hop))| (*key, *hop))
                .collect();
            assert_eq!(client.table, expected, "{context} {:?}", client.targets);
        }
        self.clients
            .into_iter()
            .map(|client| client.table)
            .collect()
    }
}

const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 77);

/// What each client has at the end.
async fn history(seed: u64, whole: bool) -> Vec<Table> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let held: Vec<_> = [V4, VPN, EVPN, RTC]
        .into_iter()
        .filter(|_| seed.is_multiple_of(3) && rng.next(2) == 0)
        .collect();
    if !held.is_empty() {
        manager = manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(5),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: held.clone(),
            }],
        });
    }
    // First tables in pages, little credit, and records that are given up.
    if rng.next(2) == 0 {
        manager.initial_member_replays.min_routes = Some(1);
    }
    if rng.next(3) == 0 {
        manager.outbound_row_credit_override = Some(3);
        manager.owing_theta_floor = Some(200);
    }
    if rng.next(3) == 0 {
        manager.pending_group_admitted.set_test_peer_limit(1_000);
    }
    let actor = tokio::spawn(manager.run_actor());
    let clients = (KINDS.into_iter().zip(1..))
        .map(|(kind, at)| Client {
            kind,
            ip: Ipv4Addr::new(10, 1, 0, at),
            room: [1, 2, 64][rng.next(3)],
            session: 0,
            targets: BTreeSet::new(),
            rx: None,
            shut: false,
            table: Table::new(),
            ends: vec![],
        })
        .collect();
    let mut history = History {
        tx,
        clients,
        rng,
        live: BTreeMap::new(),
        held,
        whole,
    };
    if !history.held.is_empty() {
        for message in receive_only_waiter(peer_v4(WAITER), 77, &history.held) {
            history.send(message).await;
        }
    }
    for source in SOURCES {
        history.send(registering_peer_up(peer_v4(source), 0)).await;
    }
    for _ in 0..12 {
        history.route().await;
    }
    for at in 0..KINDS.len() {
        history.up(at).await;
    }
    for _ in 0..70 {
        let at = history.rng.next(KINDS.len());
        match history.rng.next(20) {
            0..=5 => history.route().await,
            6..=11 => history.targets(at).await,
            12 | 13 => history.clients[at].shut ^= true,
            14..=17 => history.other(at).await,
            _ => {
                let turns = 1 + history.rng.next(8);
                history.pass(turns).await;
            }
        }
        if history.rng.next(3) == 0 {
            history.pass(1).await;
        }
    }
    history.finish(seed, actor).await
}

/// A long run: `RTC_CHANGE_FIRST=1000 RTC_CHANGE_SEEDS=3000`.
#[tokio::test(start_paused = true)]
async fn a_target_change_ends_with_the_table_of_a_full_resync() {
    let prior = TEST_PAGE_ROWS.replace(2);
    let first = setting("RTC_CHANGE_FIRST", 1);
    for seed in first..first + setting("RTC_CHANGE_SEEDS", 24) {
        let changed = Box::pin(history(seed, false)).await;
        let resent = Box::pin(history(seed, true)).await;
        assert_eq!(changed, resent, "seed {seed}");
    }
    TEST_PAGE_ROWS.set(prior);
}
