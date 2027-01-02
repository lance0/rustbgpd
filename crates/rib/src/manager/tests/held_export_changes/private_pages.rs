//! Private VPN and EVPN first tables, read in small pages, with every other
//! event between the pages.
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;

const PAGED: [(Afi, Safi); 3] = [
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
    (Afi::L2Vpn, Safi::Evpn),
];
const SOURCES: [Ipv4Addr; 2] = [SOURCE, Ipv4Addr::new(10, 0, 0, 2)];
const TARGETS: [u16; 3] = [1, 2, 3];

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

/// Family as a place in [`PAGED`], and the row's name.
type Key = (usize, String);
/// Source, family, number.
type Row = (usize, usize, u8);

struct Reader {
    addr: Ipv4Addr,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: BTreeMap<Key, String>,
    /// Rows of the session before, which its End-of-RIB sweeps.
    stale: BTreeSet<Key>,
    ended: BTreeMap<usize, usize>,
    joined: usize,
    session: u64,
    interest: BTreeSet<u16>,
    interest_at: usize,
    /// Targets it asked for since the start. End-of-RIB does not wait for a
    /// target that is added after the interest was complete, nor for a new
    /// one if the interest of the session before was kept.
    steady: BTreeSet<u16>,
    policy: usize,
    policy_at: usize,
    paged: usize,
}

struct History {
    m: RibManager,
    rng: Rng,
    now: usize,
    /// Origin AS and target of each row, and when a row last changed.
    rows: BTreeMap<Row, (u32, u16)>,
    touched: BTreeMap<Row, usize>,
    policies: [PolicyChain; 3],
    readers: Vec<Reader>,
    waiting: Vec<usize>,
    started: Vec<usize>,
    others: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    source_sessions: [u64; 2],
    wrong: Vec<String>,
    keys: usize,
    /// Mostly new rows while a client reads its table, and few resyncs.
    inserts: bool,
    log: Vec<String>,
}

fn vpn(source: Ipv4Addr, v6: bool, key: u8) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, key, 100, 100);
    if v6 {
        let bits = [0x2001, 0xdb8, key.into(), 0, 0, 0, 0, 0];
        route.nlri.prefix = VpnPrefix::v6(bits.into(), 48).unwrap();
    }
    route
}

fn vpn_name(key: &rustbgpd_wire::VpnRouteKey) -> Key {
    let v6 = matches!(key.prefix, VpnPrefix::V6 { .. });
    (usize::from(v6), format!("{key:?}"))
}

fn row_name((source, family, n): Row) -> Key {
    let source = SOURCES[source];
    if family == 2 {
        (2, format!("{:?}", make_evpn_imet(source, n.into()).key()))
    } else {
        vpn_name(&vpn(source, family == 1, n).key().nlri_key)
    }
}

fn waiter(at: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 2, u8::try_from(at).unwrap())
}

impl History {
    fn new(seed: u64, min: usize, inserts: bool) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (_tx, rx) = mpsc::channel(1);
        let mut m = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 0, 0, 254)),
            BgpMetrics::new(),
        )
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_hours(1),
            waiters: (PAGED.iter().enumerate())
                .map(|(at, family)| crate::SelectionDeferralWaiterConfig {
                    peer: peer_v4(waiter(at)).into(),
                    families: vec![*family],
                })
                .collect(),
        });
        m.initial_member_replays.min_routes = Some(min);
        // Clients read their tables between the pages of a departed source.
        m.retention_page_rows = [1, 3, 1_024][usize::try_from(seed / 3 % 3).unwrap()];
        let private = |chain: PolicyChain| {
            let mut policies = super::super::update_groups::peer_context_chain().policies;
            policies.extend(chain.policies);
            PolicyChain::from_named(policies)
        };
        let open = policy(&dataset("open", &[]));
        let denied = policy(&dataset("denied", &[65_001]));
        let keys = if inserts {
            250
        } else {
            [4, 12, 30][rng.next(3)]
        };
        let mut h = Self {
            m,
            rng,
            now: 0,
            rows: BTreeMap::new(),
            touched: BTreeMap::new(),
            policies: [private(open.clone()), private(denied), open],
            readers: vec![],
            waiting: (0..3).collect(),
            started: vec![],
            others: vec![],
            source_sessions: [0; 2],
            wrong: vec![],
            keys,
            inserts,
            log: vec![],
        };
        for at in 0..2 {
            h.source_up(at);
        }
        for _ in 0..h.rng.next(6) {
            h.routes();
        }
        for at in 0..2 {
            let interest = h.interest();
            let policy = h.rng.next(2);
            let reader = h.connect(Ipv4Addr::new(10, 0, 1, at), 1, interest, policy, false);
            h.readers.push(reader);
            // Its End-of-RIB is checked against the policy and interest of now.
            h.read(at.into());
        }
        h
    }

    fn up(
        &mut self,
        addr: Ipv4Addr,
        session_id: u64,
        client: bool,
        export_policy: Option<PolicyChain>,
        restarting: bool,
        slots: usize,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        let peer = peer_v4(addr);
        let (outbound_tx, rx) = mpsc::channel(slots);
        let mut families = PAGED.to_vec();
        families.push(RTC);
        self.m
            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state: restarting,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved(families.clone()),
                peer_enhanced_refresh: false,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        self.m.handle_update(RibUpdate::PeerUp {
            peer,
            session_id,
            supersedes: std::num::NonZeroU64::new(session_id - 1),
            peer_router_id: addr,
            peer_asn: 65_000,
            outbound_tx,
            export_policy,
            sendable_families: families,
            is_ebgp: false,
            route_reflector_client: client,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        rx
    }

    fn source_up(&mut self, at: usize) {
        self.source_sessions[at] += 1;
        let session = self.source_sessions[at];
        let rx = self.up(SOURCES[at], session, true, None, false, 4096);
        self.others.push(rx);
    }

    fn interest(&mut self) -> BTreeSet<u16> {
        TARGETS
            .into_iter()
            .filter(|_| self.rng.next(3) != 0)
            .collect()
    }

    fn connect(
        &mut self,
        addr: Ipv4Addr,
        session: u64,
        interest: BTreeSet<u16>,
        policy: usize,
        returning: bool,
    ) -> Reader {
        let slots = [1, 2, 64][self.rng.next(3)];
        let chain = Some(self.policies[policy].clone());
        let rx = self.up(addr, session, false, chain, returning, slots);
        let mut reader = Reader {
            addr,
            rx,
            table: BTreeMap::new(),
            stale: BTreeSet::new(),
            ended: BTreeMap::new(),
            joined: self.now,
            session,
            interest: BTreeSet::new(),
            interest_at: self.now,
            steady: interest.clone(),
            policy,
            policy_at: self.now,
            paged: self.owed(peer_v4(addr)),
        };
        if returning {
            // Its kept interest counts at once.
            reader.interest = interest;
        } else {
            self.tell(&mut reader, interest);
            self.end_interest(&reader);
        }
        reader
    }

    fn owed(&self, peer: PeerId) -> usize {
        PAGED.iter().filter(|f| self.m.owes(peer, **f)).count()
    }

    fn tell(&mut self, reader: &mut Reader, new: BTreeSet<u16>) {
        let route = |target: &u16| make_rtc_rib_route(reader.addr, *target, 100);
        self.m.handle_update(RibUpdate::RtcRoutesReceived {
            peer: peer_v4(reader.addr),
            session_id: reader.session,
            announced: new.iter().map(route).collect(),
            withdrawn: (reader.interest.difference(&new))
                .map(|old| route(old).key())
                .collect(),
        });
        reader.steady = reader.steady.intersection(&new).copied().collect();
        reader.interest = new;
        reader.interest_at = self.now;
        reader.paged += self.owed(peer_v4(reader.addr));
    }

    fn end_interest(&mut self, reader: &Reader) {
        self.m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(reader.addr),
            session_id: reader.session,
            afi: RTC.0,
            safi: RTC.1,
        });
    }

    fn routes(&mut self) {
        let (at, family) = (self.rng.next(2), self.rng.next(3));
        let (mut new, mut gone) = (vec![], vec![]);
        let odds = [2, 6, 12][self.rng.next(3)];
        for n in 0..self.keys {
            let n = u8::try_from(n).unwrap();
            if self.rng.next(odds) != 0 {
                continue;
            }
            self.touched.insert((at, family, n), self.now);
            if self.rng.next(if self.inserts { 9 } else { 3 }) == 0 {
                self.rows.remove(&(at, family, n));
                gone.push(n);
            } else {
                let origin = 65_001 + u32::try_from(self.rng.next(2)).unwrap();
                let row = (origin, TARGETS[self.rng.next(3)]);
                self.rows.insert((at, family, n), row);
                new.push((n, row));
            }
        }
        self.send(at, family, &new, &gone);
    }

    fn send(&mut self, at: usize, family: usize, new: &[(u8, (u32, u16))], gone: &[u8]) {
        let source = SOURCES[at];
        let (peer, session_id) = (peer_v4(source), self.source_sessions[at]);
        let update = if family == 2 {
            RibUpdate::RoutesReceived {
                peer,
                session_id,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: (new.iter())
                    .map(|&(n, row)| {
                        let mut route = make_evpn_imet(source, n.into());
                        tagged(&mut route.attributes, row);
                        route
                    })
                    .collect(),
                evpn_withdrawn: (gone.iter())
                    .map(|n| make_evpn_imet(source, (*n).into()).key())
                    .collect(),
                validated_with: None,
            }
        } else {
            RibUpdate::VpnRoutesReceived {
                peer,
                session_id,
                announced: (new.iter())
                    .map(|&(n, row)| {
                        let mut route = vpn(source, family == 1, n);
                        tagged(&mut route.attributes, row);
                        route
                    })
                    .collect(),
                withdrawn: (gone.iter())
                    .map(|n| vpn(source, family == 1, *n).key())
                    .collect(),
            }
        };
        self.m.handle_update(update);
        drain_route_chunks(&mut self.m);
    }

    fn read(&mut self, at: usize) {
        let mut reader = self.readers.remove(at);
        self.read_one(&mut reader, at);
        self.readers.insert(at, reader);
    }

    fn read_one(&mut self, reader: &mut Reader, at: usize) {
        while let Ok(update) = reader.rx.try_recv() {
            let update = delivered(update);
            let gone = (update.vpn_withdraw.iter())
                .map(|key| vpn_name(&key.nlri_key))
                .chain((update.evpn_withdraw.iter()).map(|key| (2, format!("{key:?}"))));
            for key in gone {
                reader.stale.remove(&key);
                reader.table.remove(&key);
            }
            let vpn = (update.vpn_announce.iter())
                .map(|route| (vpn_name(&route.key().nlri_key), &route.attributes));
            let evpn = (update.evpn_announce.iter())
                .map(|route| ((2, format!("{:?}", route.key())), &route.attributes));
            for (key, attributes) in vpn.chain(evpn) {
                reader.stale.remove(&key);
                reader.table.insert(key, format!("{attributes:?}"));
            }
            for pair in &update.end_of_rib {
                let Some(family) = PAGED.iter().position(|f| f == pair) else {
                    continue;
                };
                let count = reader.ended.entry(family).or_default();
                *count += 1;
                if *count == 1 {
                    let table = &mut reader.table;
                    reader.stale.retain(|key| {
                        if key.0 == family {
                            table.remove(key);
                        }
                        key.0 != family
                    });
                    self.check_end(reader, at, family);
                }
            }
        }
    }

    /// At the first End-of-RIB the client has every row that it may have and
    /// that no event touched since it connected.
    fn check_end(&mut self, reader: &Reader, at: usize, family: usize) {
        let calm = reader.joined.max(reader.interest_at).max(reader.policy_at);
        for n in 0..self.keys {
            let n = u8::try_from(n).unwrap();
            // The two sources' EVPN rows have different keys.
            let groups: &[&[usize]] = if family == 2 {
                &[&[0], &[1]]
            } else {
                &[&[0, 1]]
            };
            for sources in groups {
                let of = |s: &usize| (*s, family, n);
                let rows: Vec<_> = (sources.iter())
                    .filter_map(|s| self.rows.get(&of(s)))
                    .collect();
                let may = !rows.is_empty()
                    && rows.iter().all(|(origin, target)| {
                        reader.steady.contains(target) && (reader.policy != 1 || *origin != 65_001)
                    });
                let still =
                    (sources.iter()).all(|s| self.touched.get(&of(s)).is_none_or(|t| *t < calm));
                if may && still && !reader.table.contains_key(&row_name(of(&sources[0]))) {
                    self.wrong.push(format!(
                        "client {at} step {}: End-of-RIB {family} before row {n}",
                        self.now
                    ));
                }
            }
        }
    }

    fn step(&mut self) {
        // The actor finishes a departure before the next lifecycle event.
        drain_source_departure(&mut self.m);
        self.now += 1;
        let at = self.rng.next(2);
        let peer = peer_v4(self.readers[at].addr);
        let mut event = self.rng.next(20);
        if self.inserts && !matches!(event, 13 | 14) {
            event = if self.rng.next(12) == 0 { 10 } else { 0 };
        }
        self.log
            .push(format!("{} client {at} event {event}", self.now));
        match event {
            0..=5 => self.routes(),
            6..=8 => {
                let new = self.interest();
                let mut reader = self.readers.remove(at);
                self.log.push(format!("{:?} -> {new:?}", reader.interest));
                self.tell(&mut reader, new);
                self.readers.insert(at, reader);
            }
            9 => {
                let policy = self.rng.next(3);
                let (reply, mut result) = oneshot::channel();
                self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer,
                    expected_registration: None,
                    export_policy: Some(self.policies[policy].clone()),
                    reply,
                });
                result.try_recv().unwrap().unwrap();
                self.readers[at].policy = policy;
                self.readers[at].policy_at = self.now;
            }
            10..=12 => self.reconnect(at),
            13 if !self.waiting.is_empty() && self.rng.next(2) == 0 => self.start_hold(),
            14 if !self.started.is_empty() => self.end_hold(),
            15 => {
                let (afi, safi) = PAGED[self.rng.next(3)];
                self.m.handle_update(RibUpdate::RouteRefreshRequest {
                    peer,
                    session_id: self.readers[at].session,
                    afi,
                    safi,
                    queued: Arc::default(),
                });
            }
            16 => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply,
                    done: None,
                });
            }
            17 if self.rng.next(2) == 0 => self.source_restarts(),
            18 => {
                let slow = !self.m.slow_isolated_peers.contains(&peer);
                self.m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: self.readers[at].session,
                    slow,
                });
            }
            _ => {}
        }
        self.pages();
    }

    fn source_restarts(&mut self) {
        let at = self.rng.next(2);
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCES[at]),
            session_id: self.source_sessions[at],
        });
        let gone: Vec<_> = (self.rows.keys()).filter(|k| k.0 == at).copied().collect();
        for key in gone {
            self.rows.remove(&key);
            self.touched.insert(key, self.now);
        }
        self.pages();
        drain_source_departure(&mut self.m);
        self.source_up(at);
    }

    /// Some pages, with and without a reader, and some ticks.
    fn pages(&mut self) {
        for _ in 0..self.rng.next(5) {
            let at = self.rng.next(2);
            let peer = peer_v4(self.readers[at].addr);
            if self.m.source_departure.is_some() && self.rng.next(2) == 0 {
                self.m.advance_source_departure();
            }
            match self.rng.next(4) {
                0 | 1 => {
                    self.read(at);
                    self.m.owing_peer_step(peer);
                }
                2 => {
                    self.m.owing_peer_step(peer);
                }
                _ => {
                    self.read(at);
                    self.m.resync_dirty_peers_bounded();
                }
            }
        }
        if !self.inserts && self.rng.next(12) == 0 {
            self.settle();
        }
        for at in 0..2 {
            self.read(at);
        }
    }

    fn reconnect(&mut self, at: usize) {
        let old = self.readers.remove(at);
        let peer = peer_v4(old.addr);
        let kind = self.rng.next(3);
        let (session, policy) = (old.session + 1, self.rng.next(2));
        let returning = kind == 2;
        let mut interest = self.interest();
        if kind == 1 {
            self.m.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: old.session,
            });
        } else if returning {
            self.m.handle_update(RibUpdate::PeerGracefulRestart {
                peer,
                session_id: old.session,
                restart_time: 120,
                stale_routes_time: 360,
                gr_families: PAGED.iter().copied().chain([RTC]).collect(),
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            });
            interest.clone_from(&old.interest);
        }
        self.log
            .push(format!("kind {kind} policy {policy} {interest:?}"));
        drain_source_departure(&mut self.m);
        let mut reader = self.connect(old.addr, session, interest, policy, returning);
        if kind == 0 {
            reader.steady = (reader.steady.intersection(&old.interest))
                .copied()
                .collect();
        }
        if returning {
            reader.stale = old.table.keys().cloned().collect();
            reader.table = old.table;
            for _ in 0..self.rng.next(4) {
                self.read_one(&mut reader, at);
                self.m.owing_peer_step(peer);
            }
            self.read_one(&mut reader, at);
            // It announces an interest again, the same one or another.
            let again = if self.rng.next(2) == 0 {
                reader.interest.clone()
            } else {
                self.interest()
            };
            self.tell(&mut reader, again);
            self.end_interest(&reader);
        }
        reader.paged += old.paged;
        self.readers.insert(at, reader);
    }

    fn start_hold(&mut self) {
        let at = self.waiting.swap_remove(self.rng.next(self.waiting.len()));
        let rx = self.up(waiter(at), 1, false, None, false, 4096);
        self.others.push(rx);
        self.log.push(format!("hold {at}"));
        assert!(self.m.selection_deferred(PAGED[at]));
        self.started.push(at);
    }

    fn end_hold(&mut self) {
        let at = self.started.swap_remove(self.rng.next(self.started.len()));
        self.log.push(format!("release {at}"));
        self.m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(waiter(at)),
            session_id: 1,
            afi: PAGED[at].0,
            safi: PAGED[at].1,
        });
    }

    fn settle(&mut self) {
        drain_source_departure(&mut self.m);
        drain_unicast_release(&mut self.m);
        for _ in 0..600 {
            for at in 0..self.readers.len() {
                self.read(at);
            }
            for rx in &mut self.others {
                while rx.try_recv().is_ok() {}
            }
            if !self.m.resync_tick_pending() {
                return;
            }
            self.m.resync_dirty_peers_bounded();
        }
        let m = &self.m;
        self.wrong.push(format!(
            "step {}: the ticks do not finish: dirty {:?} forced {:?} held {:?}",
            self.now,
            m.dirty_peers,
            m.force_outbound_peers,
            PAGED.map(|f| m.selection_deferred(f)),
        ));
    }

    fn finish(&mut self) {
        while !self.waiting.is_empty() {
            self.start_hold();
        }
        while !self.started.is_empty() {
            self.end_hold();
            self.pages();
        }
        self.settle();
        // A fresh private client gets its table in one turn.
        self.m.initial_member_replays.min_routes = Some(usize::MAX);
        for at in 0..2 {
            let (interest, policy) = (self.readers[at].interest.clone(), self.readers[at].policy);
            let policy = usize::from(policy == 1);
            let addr = Ipv4Addr::new(10, 0, 3, u8::try_from(at).unwrap());
            let fresh = self.connect(addr, 1, interest, policy, false);
            self.readers.push(fresh);
            self.settle();
            let fresh = self.readers.pop().unwrap();
            let has = &self.readers[at];
            for family in 0..3 {
                if !has.ended.contains_key(&family) {
                    self.wrong
                        .push(format!("client {at}: no End-of-RIB of {family}"));
                }
            }
            let keys: BTreeSet<_> = has.table.keys().chain(fresh.table.keys()).collect();
            for key in keys {
                let (a, b) = (has.table.get(key), fresh.table.get(key));
                if a != b {
                    let (a, b) = (a.is_some(), b.is_some());
                    self.wrong
                        .push(format!("client {at}: {key:?} has {a} wants {b}"));
                }
            }
        }
    }
}

/// A long run chooses the histories itself: `PAGE_FIRST=1000 PAGE_SEEDS=3000`.
/// `PAGE_LOG=1` prints the events, `PAGE_MIN=0` sends every table in one turn.
#[test]
fn private_first_tables_with_every_event_between_pages() {
    let first = setting("PAGE_FIRST", 0);
    let min = usize::try_from(setting("PAGE_MIN", 1)).unwrap();
    let min = if min == 0 { usize::MAX } else { min };
    let page_rows = TEST_PAGE_ROWS.get();
    let (mut wrong, mut paged) = (vec![], 0);
    for seed in first..first + setting("PAGE_SEEDS", 200) {
        TEST_PAGE_ROWS.set([1, 2, 4, 9][usize::try_from(seed % 4).unwrap()]);
        let mut history = History::new(seed, min, seed % 3 == 0);
        for _ in 0..setting("PAGE_STEPS", 40) {
            history.step();
        }
        history.finish();
        paged += history.readers.iter().map(|r| r.paged).sum::<usize>();
        if setting("PAGE_LOG", 0) == 1 {
            eprintln!("{}", history.log.join("\n"));
        }
        wrong.extend((history.wrong.iter()).map(|text| format!("seed {seed} {text}")));
    }
    TEST_PAGE_ROWS.set(page_rows);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    assert!(paged > 0 || min == usize::MAX);
}
