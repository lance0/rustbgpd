//! Random histories: VPN and unicast routes, route target interest, policies
//! and sessions change while some of the four families are held. At the end
//! every client has what a client that joins then gets. Until then a client
//! with a route that its policy denies is pending.

use super::*;

const HELD: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
];
const SOURCES: [Ipv4Addr; 2] = [SOURCE, Ipv4Addr::new(10, 0, 0, 2)];
const CLIENTS: u8 = 4;
const KEYS: usize = 5;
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

fn waiter(at: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 2, u8::try_from(at).unwrap())
}

/// Row `key` of `source`, for each of [`HELD`].
fn unicast(source: Ipv4Addr, v6: bool, key: u8) -> Route {
    let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, key, 0), 24), source);
    if v6 {
        let bits = [0x2001, 0xdb8, key.into(), 0, 0, 0, 0, 0];
        route.prefix = Prefix::V6(Ipv6Prefix::new(bits.into(), 48));
    }
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    route.peer_router_id = source;
    route
}

fn vpn(source: Ipv4Addr, v6: bool, key: u8) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, key, 100, 100);
    if v6 {
        let bits = [0x2001, 0xdb8, key.into(), 0, 0, 0, 0, 0];
        route.nlri.prefix = VpnPrefix::v6(bits.into(), 48).unwrap();
    }
    route
}

struct History {
    case: Case,
    rng: Rng,
    policies: [PolicyChain; 2],
    /// Session, interest and policy of each client.
    clients: Vec<(u64, BTreeSet<u16>, usize)>,
    /// Holds not started and holds not ended, as places in [`HELD`].
    waiting: Vec<usize>,
    started: Vec<usize>,
    /// Clients that gave up an interest in a held family while they were up
    /// to date and had no record.
    unrecorded: usize,
    /// The clients take only unicast routes, so that a policy change can move
    /// a whole update group in a hold.
    unicast: bool,
    /// How often a client that waits for a hold had a route its policy denies.
    denied_in_hold: usize,
}

impl History {
    fn new(seed: u64, unicast: bool) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 0, 0, 254)),
            BgpMetrics::new(),
        )
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_hours(1),
            waiters: (HELD.iter().enumerate())
                .map(|(at, family)| crate::SelectionDeferralWaiterConfig {
                    peer: peer_v4(waiter(at)).into(),
                    families: vec![*family],
                })
                .collect(),
        });
        match rng.next(4) {
            0 => {}
            1 => (manager.pending_group_admitted).set_test_peer_limit(100 + rng.next(900)),
            _ => manager.pending_group_admitted.set_test_peer_limit(0),
        }
        let families = if unicast { &HELD[..2] } else { &HELD[..] };
        let mut sendable = families.to_vec();
        if !unicast {
            sendable.push(RTC);
        }
        let mut history = Self {
            case: Case {
                manager,
                family: HELD[2],
                held: HELD.to_vec(),
                sendable,
                clients: vec![],
                others: vec![],
            },
            rng,
            policies: [("open", &[][..]), ("denied", &[65_001])]
                .map(|(name, denied)| policy(&dataset(name, denied))),
            clients: vec![],
            waiting: (0..families.len()).collect(),
            started: vec![],
            unrecorded: 0,
            unicast,
            denied_in_hold: 0,
        };
        for source in SOURCES {
            let source = history.case.up(source, 1, true, None);
            history.case.others.push(source);
        }
        for at in 0..CLIENTS {
            let interest = history.interest();
            history.clients.push((0, interest, 0));
            let client = history.join(at.into());
            history.case.clients.push(client);
        }
        history
    }

    fn interest(&mut self) -> BTreeSet<u16> {
        TARGETS
            .into_iter()
            .filter(|_| self.rng.next(2) == 0)
            .collect()
    }

    fn join(&mut self, at: usize) -> Client {
        let addr = Ipv4Addr::new(10, 0, 1, u8::try_from(at).unwrap());
        self.clients[at].0 += 1;
        let (session, interest, policy) = self.clients[at].clone();
        let policy = Some(self.policies[policy].clone());
        let client = self.case.up(addr, session, false, policy);
        self.tell(addr, session, &interest, &BTreeSet::new());
        self.case.register();
        client
    }

    fn tell(&mut self, addr: Ipv4Addr, session: u64, new: &BTreeSet<u16>, old: &BTreeSet<u16>) {
        if self.unicast {
            return;
        }
        let route = |target: &u16| make_rtc_rib_route(addr, *target, 100);
        let peer = peer_v4(addr);
        self.case
            .manager
            .handle_update(RibUpdate::RtcRoutesReceived {
                peer,
                session_id: session,
                announced: new.difference(old).map(route).collect(),
                withdrawn: old.difference(new).map(|old| route(old).key()).collect(),
            });
        if old.is_empty() {
            self.case.manager.handle_update(RibUpdate::EndOfRib {
                peer,
                session_id: session,
                afi: RTC.0,
                safi: RTC.1,
            });
        }
    }

    /// One source announces some rows of one kind and withdraws others.
    fn routes(&mut self, is_vpn: bool) {
        let source = SOURCES[self.rng.next(2)];
        let (peer, v6) = (peer_v4(source), self.rng.next(2) == 0);
        let (mut new, mut gone) = (vec![], vec![]);
        for key in 0..KEYS {
            match self.rng.next(4) {
                0 | 1 => {}
                2 => gone.push(u8::try_from(key).unwrap()),
                _ => {
                    let origin_as = 65_001 + u32::try_from(self.rng.next(2)).unwrap();
                    let target = TARGETS[self.rng.next(TARGETS.len())];
                    new.push((u8::try_from(key).unwrap(), (origin_as, target)));
                }
            }
        }
        let update = if is_vpn {
            let row = |&(key, row): &(u8, (u32, u16))| {
                let mut route = vpn(source, v6, key);
                tagged(&mut route.attributes, row);
                route
            };
            RibUpdate::VpnRoutesReceived {
                peer,
                session_id: 1,
                announced: new.iter().map(row).collect(),
                withdrawn: gone.iter().map(|key| vpn(source, v6, *key).key()).collect(),
            }
        } else {
            let row = |&(key, row): &(u8, (u32, u16))| {
                let mut route = unicast(source, v6, key);
                tagged(&mut route.attributes, row);
                route
            };
            RibUpdate::RoutesReceived {
                peer,
                session_id: 1,
                announced: new.iter().map(row).collect(),
                withdrawn: (gone.iter())
                    .map(|key| (unicast(source, v6, *key).prefix, 0))
                    .collect(),
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            }
        };
        self.case.manager.handle_update(update);
        drain_route_chunks(&mut self.case.manager);
    }

    fn change_interest(&mut self) {
        let at = self.rng.next(CLIENTS.into());
        let new = self.interest();
        let (session, old, _) = self.clients[at].clone();
        let peer = self.case.clients[at].peer;
        let IpAddr::V4(addr) = peer.addr() else {
            unreachable!()
        };
        let manager = &self.case.manager;
        let held = HELD[2..].iter().any(|f| manager.selection_deferred(*f));
        self.unrecorded += usize::from(
            held && new.is_subset(&old)
                && new != old
                && !manager.dirty_peers.contains(&peer)
                && manager.admission_proof_refused(peer),
        );
        self.tell(addr, session, &new, &old);
        self.clients[at].1 = new;
    }

    fn change_policy(&mut self) {
        let at = self.rng.next(CLIENTS.into());
        let policy = 1 - self.clients[at].2;
        self.clients[at].2 = policy;
        let (reply, mut result) = oneshot::channel();
        self.case
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer: self.case.clients[at].peer,
                expected_registration: None,
                export_policy: Some(self.policies[policy].clone()),
                reply,
            });
        result.try_recv().unwrap().unwrap();
    }

    /// Several clients get one policy in one reload.
    fn change_policies(&mut self) {
        let policy = self.rng.next(2);
        let mut peers = vec![];
        for at in 0..self.clients.len() {
            if self.rng.next(3) != 0 {
                self.clients[at].2 = policy;
                peers.push(self.case.clients[at].peer);
            }
        }
        if !peers.is_empty() {
            reload_together(&mut self.case.manager, &peers, &self.policies[policy]);
        }
    }

    /// The end of the last hold completes each client. Until then one with a
    /// route that its policy denies is pending.
    fn check(&mut self) {
        let manager = &self.case.manager;
        let mut all = 0;
        for (client, (.., policy)) in self.case.clients.iter().zip(&self.clients) {
            let peer = client.peer;
            let denied = *policy == 1 && client.table.values().any(|row| row.contains("[65001]"));
            let pending = manager.neighbor_rib_snapshot(peer).outbound_resync.pending;
            assert!(pending || !denied, "{peer} has a denied route");
            assert!(!pending || !self.started.is_empty(), "{peer} stays pending");
            all += usize::from(pending);
            let waits = manager.held_policy_since(peer).is_some();
            self.denied_in_hold += usize::from(denied && waits);
        }
        // A source or a restarting neighbor can be pending too.
        let pending = manager.outbound_convergence().pending_peers;
        assert!(pending >= all && (pending == 0 || !self.started.is_empty()));
    }

    /// A client leaves its update group, or returns to it.
    fn split(&mut self) {
        let at = self.rng.next(CLIENTS.into());
        let peer = self.case.clients[at].peer;
        let slow = !self.case.manager.slow_isolated_peers.contains(&peer);
        self.case.manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: self.clients[at].0,
            slow,
        });
    }

    fn start_hold(&mut self) {
        let at = self.waiting.swap_remove(self.rng.next(self.waiting.len()));
        let client = self.case.up(waiter(at), 1, false, None);
        self.case.others.push(client);
        assert!(self.case.manager.selection_deferred(HELD[at]));
        self.started.push(at);
    }

    fn end_hold(&mut self) {
        if self.unicast && self.rng.next(4) == 0 {
            self.waiting.clear();
            self.started.clear();
            self.case.manager.expire_selection_deferral();
            return;
        }
        let at = self.started.swap_remove(self.rng.next(self.started.len()));
        self.case.end_of_rib(peer_v4(waiter(at)), HELD[at]);
    }

    fn step(&mut self) {
        match self.rng.next(16) {
            0..=2 if self.unicast => self.change_policies(),
            0..=2 => self.routes(true),
            3 | 4 => self.routes(false),
            5..=8 => self.change_interest(),
            9 => self.change_policy(),
            10 if self.rng.next(2) == 0 => {
                let at = self.rng.next(CLIENTS.into());
                self.case.clients[at] = self.join(at);
            }
            11 | 12 if !self.waiting.is_empty() => self.start_hold(),
            13 if !self.started.is_empty() => self.end_hold(),
            14 => self.split(),
            _ => {}
        }
        match self.rng.next(4) {
            0 => {}
            1 => drain_unicast_release(&mut self.case.manager),
            _ => {
                self.case.settle();
                self.check();
            }
        }
    }

    /// What is wrong at the end, if anything.
    fn finish(mut self) -> Vec<String> {
        while !self.waiting.is_empty() {
            self.start_hold();
        }
        while !self.started.is_empty() {
            self.end_hold();
            self.case.settle();
            self.check();
        }
        self.case.manager.test_force_ungrouped = true;
        let mut wrong = vec![];
        for at in 0..CLIENTS {
            let addr = Ipv4Addr::new(10, 0, 3, at);
            let (_, interest, policy) = self.clients[usize::from(at)].clone();
            let policy = Some(self.policies[policy].clone());
            let fresh = self.case.up(addr, 1, false, policy);
            self.tell(addr, 1, &interest, &BTreeSet::new());
            self.case.clients.push(fresh);
            self.case.settle();
            let fresh = self.case.clients.pop().unwrap().table;
            let has = &self.case.clients[usize::from(at)].table;
            let keys: BTreeSet<_> = has.keys().chain(fresh.keys()).collect();
            for key in keys
                .into_iter()
                .filter(|key| has.get(*key) != fresh.get(*key))
            {
                let (has, wants) = (has.contains_key(key), fresh.contains_key(key));
                wrong.push(format!("client {at}: {key} has {has} wants {wants}"));
            }
        }
        wrong
    }
}

/// A long run chooses the histories itself: `HOLD_FIRST=1000 HOLD_SEEDS=3000`.
#[test]
fn random_changes_during_holds_reach_every_client() {
    let (unrecorded, _) = run(false);
    assert!(unrecorded > 0);
}

#[test]
fn random_policy_changes_of_a_group_during_holds_reach_every_client() {
    let (_, denied_in_hold) = run(true);
    assert!(denied_in_hold > 0);
}

fn run(unicast: bool) -> (usize, usize) {
    let first = setting("HOLD_FIRST", 0);
    let (mut wrong, mut unrecorded, mut denied_in_hold) = (vec![], 0, 0);
    for seed in first..first + setting("HOLD_SEEDS", 100) {
        let mut history = History::new(seed, unicast);
        for _ in 0..setting("HOLD_STEPS", 60) {
            history.step();
        }
        unrecorded += history.unrecorded;
        denied_in_hold += history.denied_in_hold;
        wrong.extend(
            history
                .finish()
                .iter()
                .map(|text| format!("seed {seed} {text}")),
        );
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    (unrecorded, denied_in_hold)
}
