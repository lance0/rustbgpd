//! Random VPN histories: clients in update groups end with the same tables as
//! isolated ones.

use super::update_groups::deny_statement;
use super::*;
use crate::orr::fixtures::{A, B, X, Y};
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const FEED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const SOURCES: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(192, 0, 2, 11),
    Ipv4Addr::new(192, 0, 2, 12),
];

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

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Prefix,
    Path,
    Rtc,
    RtcPlain,
    AddPath,
    AddPathRtc,
    Vantage,
    Unicast,
    V4Only,
}

fn chain(kind: Kind) -> Option<PolicyChain> {
    let any = |med: u32| {
        let mut stmt = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        stmt.prefix = None;
        stmt.action = PolicyAction::Permit;
        stmt.modifications.set_med = Some(med);
        stmt
    };
    let entries = match kind {
        Kind::Prefix | Kind::AddPath | Kind::V4Only => {
            let deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
            let mut first = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
            first.action = PolicyAction::Permit;
            first.modifications.set_med = Some(11);
            let mut second = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16));
            second.ge = Some(16);
            second.le = Some(32);
            second.action = PolicyAction::Permit;
            second.modifications.set_med = Some(22);
            vec![deny, first, second, any(50)]
        }
        Kind::Path => {
            let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            deny.prefix = None;
            deny.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("_65203_").unwrap());
            let mut edit = any(77);
            edit.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("_65201_").unwrap());
            edit.modifications.communities_add.push(0xFDE8_0063);
            vec![deny, edit]
        }
        Kind::Rtc | Kind::AddPathRtc => {
            let mut edit = any(33);
            edit.modifications.extended_communities_add.push(rt(300));
            vec![edit]
        }
        Kind::RtcPlain | Kind::Vantage | Kind::Unicast => return None,
    };
    Some(PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }]))
}

type Wire = BTreeMap<String, String>;

struct Client {
    ip: Ipv4Addr,
    kind: Kind,
    room: usize,
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    wire: Wire,
    shut: bool,
    session: u64,
    ends: usize,
}

impl Client {
    fn read(&mut self) {
        let Some(rx) = self.rx.as_mut() else { return };
        if self.shut {
            return;
        }
        while let Ok(update) = rx.try_recv().map(delivered) {
            for key in &update.vpn_withdraw {
                self.wire.remove(&format!("{key:?}"));
            }
            for route in update.vpn_announce.iter() {
                let row = format!("{:?} {} {:?}", route.nlri, route.next_hop, route.attributes);
                self.wire.insert(format!("{:?}", route.key()), row);
            }
            self.ends += update.end_of_rib.len();
        }
    }
}

struct Side {
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<RibManager>,
    clients: Vec<Client>,
    private: bool,
}

const KINDS: [Kind; 13] = [
    Kind::Prefix,
    Kind::Prefix,
    Kind::Path,
    Kind::Path,
    Kind::Rtc,
    Kind::Rtc,
    Kind::RtcPlain,
    Kind::AddPath,
    Kind::AddPathRtc,
    Kind::Vantage,
    Kind::Unicast,
    Kind::V4Only,
    Kind::Prefix,
];

impl Side {
    async fn new(private: bool, hold: bool, rng: &mut Rng) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let id = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, id, BgpMetrics::new());
        if hold {
            let source = peer_v4(SOURCES[0]);
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: source.into(),
                    families: vec![V4, V6],
                }],
            });
        }
        // Some records of sent routes have to be given up.
        manager.pending_group_admitted.set_test_peer_limit(3_000);
        let clients = KINDS
            .into_iter()
            .enumerate()
            .map(|(at, kind)| Client {
                // The last client is a source too.
                ip: if at == 12 {
                    SOURCES[2]
                } else {
                    Ipv4Addr::new(10, 0, 1, u8::try_from(at + 1).unwrap())
                },
                kind,
                room: [1, 2, 64][rng.next(3)],
                rx: None,
                wire: Wire::new(),
                shut: false,
                session: 0,
                ends: 0,
            })
            .collect();
        let actor = tokio::spawn(manager.run_actor());
        let side = Self {
            tx,
            actor,
            clients,
            private,
        };
        for source in [SOURCES[0], SOURCES[1], FEED] {
            if hold && source == SOURCES[0] {
                for message in receive_only_waiter(peer_v4(source), 77, &[V4, V6]) {
                    side.send(message).await;
                }
            } else {
                side.send(registering_peer_up(peer_v4(source), 0)).await;
            }
        }
        side.send(RibUpdate::BgpLsRoutesReceived {
            session_id: 0,
            peer: peer_v4(FEED),
            announced: crate::orr::fixtures::square_topology(FEED),
            withdrawn: vec![],
        })
        .await;
        side
    }

    async fn send(&self, message: RibUpdate) {
        self.tx.send(message).await.unwrap();
    }

    async fn up(&mut self, at: usize) {
        let private = self.private;
        let client = &mut self.clients[at];
        let (out, rx) = mpsc::channel(client.room);
        client.rx = Some(rx);
        client.wire.clear();
        client.session += 1;
        let (peer, session_id, kind, ip) =
            (peer_v4(client.ip), client.session, client.kind, client.ip);
        let mut sendable_families = match kind {
            Kind::Unicast => ipv4_sendable(),
            Kind::V4Only => vec![V4],
            _ => vec![V4, V6],
        };
        if matches!(kind, Kind::Rtc | Kind::RtcPlain | Kind::AddPathRtc) {
            sendable_families.push((Afi::Ipv4, Safi::RtConstrain));
        }
        let add_path = matches!(kind, Kind::AddPath | Kind::AddPathRtc);
        let vantage = kind == Kind::Vantage;
        self.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id,
            peer_asn: if vantage { 65000 } else { 65001 },
            peer_router_id: ip,
            outbound_tx: out,
            export_policy: chain(kind),
            sendable_families,
            is_ebgp: !vantage,
            route_reflector_client: vantage,
            sole_neighbor: false,
            orr_vantage: vantage.then(|| IpAddr::V4(Ipv4Addr::new(10, 0, B, X))),
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: if add_path {
                vec![(V4, 2), (V6, 2)]
            } else {
                vec![]
            },
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        })
        .await;
        if private {
            self.send(RibUpdate::PeerSlowState {
                peer,
                session_id,
                slow: true,
            })
            .await;
        }
    }

    async fn pass(&mut self, turns: usize) {
        for _ in 0..turns {
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.clients.iter_mut().for_each(Client::read);
        }
    }

    async fn barrier(&self) {
        let (reply, answer) = oneshot::channel();
        self.send(RibUpdate::QueryLocRibCount { reply }).await;
        answer.await.unwrap();
    }

    /// Every client connects and reads.
    async fn finish(mut self, seed: u64) -> Vec<Wire> {
        for at in 0..KINDS.len() {
            self.clients[at].shut = false;
            if self.clients[at].rx.is_none() {
                self.up(at).await;
            }
        }
        self.pass(1_500).await;
        self.barrier().await;
        self.clients.iter_mut().for_each(Client::read);
        let private = self.private;
        let Self {
            tx, actor, clients, ..
        } = self;
        drop(tx);
        let manager = actor.await.unwrap();
        for client in &clients {
            let (peer, kind) = (peer_v4(client.ip), client.kind);
            let context = format!("seed {seed} {kind:?}");
            assert!(!manager.dirty_peers.contains(&peer), "{context} dirty");
            let alone = matches!(
                kind,
                Kind::AddPath | Kind::AddPathRtc | Kind::Vantage | Kind::Unicast
            );
            let grouped = manager.vpn_grouped_member_of(peer).is_some();
            assert_eq!(grouped, !alone && !private, "{context}");
            assert!(client.ends > 0, "{context} has no End-of-RIB");
        }
        clients.into_iter().map(|client| client.wire).collect()
    }
}

fn route(rng: &mut Rng, source: usize, wide: Option<usize>, pool: &[Arc<AttrSet>]) -> VpnRibRoute {
    let label = 100 + u32::try_from(rng.next(4)).unwrap();
    let mut route = make_vpn_rib_route(SOURCES[source], 0, label, 100);
    let (a, b) = wide.map_or_else(|| (rng.next(2), rng.next(4)), |n| (2 + n / 250, n % 250));
    let (a, b) = (u8::try_from(a).unwrap(), u8::try_from(b).unwrap());
    route.nlri.prefix = if rng.next(2) == 0 {
        VpnPrefix::v4(Ipv4Addr::new(10, a, b, 0), 24).unwrap()
    } else {
        let bits = [0x2001, 0xdb8, a.into(), b.into(), 0, 0, 0, 0];
        VpnPrefix::v6(Ipv6Addr::from(bits), 64).unwrap()
    };
    let rd = 1 + u8::try_from(rng.next(2)).unwrap();
    route.nlri.route_distinguisher = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, rd]);
    route.origin_type = crate::route::RouteOrigin::Ebgp;
    route.attributes = Arc::clone(&pool[rng.next(pool.len())]);
    if rng.next(3) == 0 {
        // Its own allocation, which goes when the row goes.
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Med(b.into()));
        });
    }
    let hop = [(A, X), (B, X), (B, Y)][source];
    route.next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, hop.0, hop.1));
    route
}

fn attribute_pool() -> Vec<Arc<AttrSet>> {
    let mut pool = Vec::new();
    for asn in 65200..65204 {
        for (pref, target) in [(100, 100), (150, 200), (200, 100)] {
            pool.push(AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65100, asn])],
                }),
                PathAttribute::LocalPref(pref),
                PathAttribute::ExtendedCommunities(vec![rt(target)]),
            ]));
        }
    }
    pool
}

/// One side of a history. Both sides draw the same numbers.
struct History {
    side: Side,
    rng: Rng,
    /// Rows of each source.
    live: [Vec<crate::route::VpnRibRouteKey>; 3],
    pool: Vec<Arc<AttrSet>>,
    hold: bool,
    /// One batch can take several memo pages.
    large: bool,
}

impl History {
    async fn change(&mut self, source: usize, announced: Vec<VpnRibRoute>, count: usize) {
        let withdrawn: Vec<_> = self.live[source].drain(..count).collect();
        for row in &announced {
            if !self.live[source].contains(&row.key()) {
                self.live[source].push(row.key());
            }
        }
        let session_id = match source {
            0 if self.hold => 77,
            2 => self.side.clients[12].session,
            _ => 0,
        };
        self.side
            .send(RibUpdate::VpnRoutesReceived {
                peer: peer_v4(SOURCES[source]),
                session_id,
                announced,
                withdrawn,
            })
            .await;
    }

    async fn announce(&mut self) {
        let source = self.rng.next(3);
        let wide = (self.large && self.rng.next(6) == 0).then_some(1_300);
        let mut rows = BTreeMap::new();
        for n in 0..wide.unwrap_or(1 + self.rng.next(12)) {
            let row = route(&mut self.rng, source, wide.map(|_| n), &self.pool);
            rows.insert(format!("{:?}", row.key()), row);
        }
        let count = usize::from(self.rng.next(3) == 0 && !self.live[source].is_empty());
        let gone = self.live[source][..count].to_vec();
        let mut announced: Vec<_> = rows.into_values().collect();
        announced.retain(|row| !gone.contains(&row.key()));
        self.change(source, announced, count).await;
    }

    async fn withdraw(&mut self) {
        let source = self.rng.next(3);
        let mut count = self.live[source].len();
        if self.rng.next(5) != 0 {
            count = count.min(1 + self.rng.next(4));
        }
        self.change(source, vec![], count).await;
    }

    async fn interest(&mut self) {
        let client = &self.side.clients[[4, 5, 6, 8][self.rng.next(4)]];
        let target = [100, 200, 300][self.rng.next(3)];
        let interest = make_rtc_rib_route(client.ip, target, 100);
        let add = self.rng.next(3) != 0;
        if client.rx.is_some() {
            let key = interest.key();
            self.side
                .send(RibUpdate::RtcRoutesReceived {
                    peer: peer_v4(client.ip),
                    session_id: client.session,
                    announced: if add { vec![interest] } else { vec![] },
                    withdrawn: if add { vec![] } else { vec![key] },
                })
                .await;
        }
    }

    async fn session(&mut self) {
        let at = self.rng.next(12);
        let client = &mut self.side.clients[at];
        if client.rx.take().is_none() {
            self.side.up(at).await;
            return;
        }
        client.wire.clear();
        let (peer, session_id) = (peer_v4(client.ip), client.session);
        self.side
            .send(RibUpdate::PeerDown { peer, session_id })
            .await;
    }

    async fn release(&mut self) {
        let mut families = [V4, V6];
        families.rotate_left(self.rng.next(2));
        for (afi, safi) in families {
            self.side
                .send(RibUpdate::EndOfRib {
                    peer: peer_v4(SOURCES[0]),
                    session_id: 77,
                    afi,
                    safi,
                })
                .await;
        }
    }
}

/// What each client has at the end.
async fn history(seed: u64, private: bool) -> Vec<Wire> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let hold = seed.is_multiple_of(3);
    let mut history = History {
        side: Box::pin(Side::new(private, hold, &mut rng)).await,
        rng,
        live: Default::default(),
        pool: attribute_pool(),
        hold,
        large: seed.is_multiple_of(5),
    };
    for at in 0..KINDS.len() {
        if at != 5 {
            history.side.up(at).await;
        }
    }
    let release = hold.then(|| history.rng.next(40));
    for step in 0..60 {
        if release == Some(step) {
            history.release().await;
        }
        match history.rng.next(16) {
            0..=6 => history.announce().await,
            7..=9 => history.withdraw().await,
            10 | 11 => history.interest().await,
            12 | 13 => {
                let at = history.rng.next(KINDS.len());
                history.side.clients[at].shut ^= true;
            }
            14 => history.session().await,
            _ => history.side.pass(50).await,
        }
        if history.rng.next(3) != 0 {
            history.side.barrier().await;
            history.side.clients.iter_mut().for_each(Client::read);
        }
    }
    history.side.finish(seed).await
}

/// 5 and 20 find a withdrawal that is not noted for a client whose send failed
/// or was skipped, and whose record of sent routes was given up.
const CHOSEN: [u64; 6] = [1, 2, 3, 5, 6, 20];

/// A long run chooses the histories itself: `HOLD_FIRST=1000 HOLD_SEEDS=300`.
#[tokio::test(start_paused = true)]
async fn grouped_vpn_clients_match_isolated_ones_over_random_histories() {
    let first = setting("HOLD_FIRST", 0);
    let seeds: Vec<_> = match setting("HOLD_SEEDS", 0) {
        0 => CHOSEN.to_vec(),
        count => (first..first + count).collect(),
    };
    for seed in seeds {
        let grouped = Box::pin(history(seed, false)).await;
        let isolated = Box::pin(history(seed, true)).await;
        for (at, (left, right)) in grouped.iter().zip(&isolated).enumerate() {
            assert_eq!(left, right, "seed {seed} client {at} {:?}", KINDS[at]);
        }
    }
}
