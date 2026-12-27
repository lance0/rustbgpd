//! Random histories in which sources with EVPN, VPN, unicast, `FlowSpec`,
//! labeled and RT-Constrain routes leave while other input goes on. Each one must end as a new RIB that only ever
//! saw what is left of the input.
//!
//! The second set of histories has clients whose first tables go out in pages,
//! each in its own way: one with a policy of its own, with and without VPN and
//! EVPN, a second reflector, one with `FlowSpec`, and a reflector client that
//! shares its unicast and VPN tables. Some routes can't be sent to some of
//! them, clients are marked slow, and three families are held.

use super::evpn::make_evpn_macip;
use super::exportability::{MockExactExportEncoder, ReusableExactExportEncoder};
use super::orr_and_held_first_table::PageSizeGuard;
use super::*;
use crate::orr::fixtures::{A, B, X, Y};
use rustbgpd_policy::{NeighborSetMatch, Policy, PolicyAction, PolicyChain};
use std::cell::Cell;

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const V4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const UNICAST: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const LABELED: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
const RULE: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const FAMILIES: [(Afi, Safi); 7] = [EVPN, V4, V6, UNICAST, LABELED, RULE, RTC];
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
    Plain,
    Policy,
    Rtc,
    AddPath,
    Vantage,
    /// An export policy that reads the client: its own table.
    Own,
    OwnVpn,
    OwnAll,
    /// An iBGP neighbor that is not a client.
    Reflector,
    Flow,
    /// A reflector client with only unicast, VPN and RT-Constrain.
    Mixed,
}

impl Kind {
    fn families(self) -> Vec<(Afi, Safi)> {
        match self {
            Self::Own => vec![UNICAST],
            Self::OwnVpn => vec![EVPN, V4, V6],
            Self::OwnAll => vec![EVPN, V4, V6, UNICAST],
            Self::Reflector | Self::Flow => vec![UNICAST, RULE],
            Self::Mixed => vec![UNICAST, V4, V6, RTC],
            Self::Rtc => FAMILIES.to_vec(),
            // RT-Constrain is last.
            _ => FAMILIES[..6].to_vec(),
        }
    }

    fn reads_client(self) -> bool {
        matches!(self, Self::Own | Self::OwnVpn | Self::OwnAll)
    }
}

const PAGED_KINDS: [Kind; 9] = [
    Kind::Own,
    Kind::OwnAll,
    Kind::Reflector,
    Kind::Flow,
    Kind::Rtc,
    Kind::Mixed,
    Kind::OwnVpn,
    Kind::Vantage,
    Kind::Plain,
];
/// The families that a restart holds in the second set, and whose End-of-RIB
/// each hold waits for.
const HELD: [((Afi, Safi), Ipv4Addr); 3] = [
    (UNICAST, Ipv4Addr::new(10, 0, 2, 1)),
    (V4, Ipv4Addr::new(10, 0, 2, 2)),
    (EVPN, Ipv4Addr::new(10, 0, 2, 3)),
];

const KINDS: [Kind; 9] = [
    Kind::Plain,
    Kind::Plain,
    Kind::Policy,
    Kind::Policy,
    Kind::Rtc,
    Kind::Rtc,
    Kind::AddPath,
    Kind::Vantage,
    // The third source.
    Kind::Plain,
];
const SOURCE_CLIENT: usize = 8;

fn chain(kind: Kind, version: u32) -> Option<PolicyChain> {
    let open = matches!(
        kind,
        Kind::Plain | Kind::Reflector | Kind::Flow | Kind::Mixed
    );
    if (open && version == 0) || kind == Kind::Vantage {
        return None;
    }
    let mut edit = super::update_groups::deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    edit.prefix = None;
    if kind.reads_client() {
        let mut clients = NeighborSetMatch::default();
        clients.remote_asns.push(65001);
        edit.match_neighbor_set = Some(clients.into());
    }
    let mut deny = edit.clone();
    edit.action = PolicyAction::Permit;
    edit.modifications.set_med = Some(50 + version);
    let mut entries = vec![edit];
    if kind == Kind::Policy || kind.reads_client() {
        let pattern = ["_65201_", "_65203_"][version as usize % 2];
        deny.match_as_path = Some(rustbgpd_policy::AsPathRegex::new(pattern).unwrap());
        entries.insert(0, deny);
    }
    Some(PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }]))
}

#[derive(Clone)]
enum Row {
    Evpn(EvpnRibRoute),
    Vpn(VpnRibRoute),
    Unicast(Route),
    Labeled(crate::route::LabeledRibRoute),
    Rule(FlowSpecRoute),
    Rtc(crate::route::RtcRibRoute),
}

impl Row {
    fn key(&self) -> String {
        match self {
            Self::Evpn(route) => format!("{:?}", route.key()),
            Self::Vpn(route) => format!("{:?}", route.key()),
            Self::Unicast(route) => format!("{:?} {}", route.prefix, route.path_id),
            Self::Labeled(route) => format!("{:?}", route.key()),
            Self::Rule(route) => format!("{:?}", route.selection_key()),
            Self::Rtc(route) => format!("{:?}", route.key()),
        }
    }

    fn family(&self) -> (Afi, Safi) {
        match self {
            Self::Evpn(_) => EVPN,
            Self::Vpn(route) => route.key().afi_safi(),
            Self::Unicast(_) => UNICAST,
            Self::Labeled(_) => LABELED,
            Self::Rule(_) => RULE,
            Self::Rtc(_) => RTC,
        }
    }
}

/// One UPDATE of EVPN, unicast and `FlowSpec` rows.
#[derive(Default)]
struct Batch {
    evpn: Vec<EvpnRibRoute>,
    evpn_gone: Vec<rustbgpd_wire::EvpnRouteKey>,
    unicast: Vec<Route>,
    unicast_gone: Vec<(Prefix, u32)>,
    rules: Vec<FlowSpecRoute>,
    rules_gone: Vec<crate::route::FlowSpecKey>,
}

type Wire = BTreeMap<String, String>;

struct Client {
    ip: Ipv4Addr,
    slow: bool,
    kind: Kind,
    room: usize,
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    wire: Wire,
    shut: bool,
    session: u64,
    ends: usize,
    policy: u32,
    interest: BTreeSet<u16>,
    /// Each delivered row or withdrawal but unicast: key, content, source.
    log: Vec<(String, String, Option<PeerId>)>,
}

impl Client {
    fn read(&mut self) {
        let Some(rx) = self.rx.as_mut() else { return };
        if self.shut {
            return;
        }
        while let Ok(update) = rx.try_recv().map(delivered) {
            for key in &update.evpn_withdraw {
                self.log.push((format!("{key:?}"), "-".into(), None));
                self.wire.remove(&format!("{key:?}"));
            }
            for route in update.evpn_announce.iter() {
                let row = format!(
                    "{:?} {} {:?}",
                    route.route, route.next_hop, route.attributes
                );
                self.log
                    .push((format!("{:?}", route.key()), row.clone(), Some(route.peer)));
                self.wire.insert(format!("{:?}", route.key()), row);
            }
            for key in &update.vpn_withdraw {
                self.log.push((format!("{key:?}"), "-".into(), None));
                self.wire.remove(&format!("{key:?}"));
            }
            for route in update.vpn_announce.iter() {
                let row = format!("{:?} {} {:?}", route.nlri, route.next_hop, route.attributes);
                self.log
                    .push((format!("{:?}", route.key()), row.clone(), Some(route.peer)));
                self.wire.insert(format!("{:?}", route.key()), row);
            }
            for (prefix, id) in update.unicast_withdrawals() {
                self.wire.remove(&format!("{prefix:?} {id}"));
            }
            for (index, route) in update.announce.iter().enumerate() {
                // The session leaves these out.
                if !update.announces(index) {
                    continue;
                }
                let row = format!("{} {:?}", route.next_hop, route.attributes);
                let key = format!("{:?} {}", route.prefix, route.path_id);
                self.wire.insert(key, row);
            }
            let gone = (update.labeled_withdraw.iter().map(|key| format!("{key:?}")))
                .chain((update.flowspec_withdraw.iter()).map(|key| format!("{key:?}")))
                .chain(update.rtc_withdraw.iter().map(|key| format!("{key:?}")));
            for key in gone {
                self.wire.remove(&key);
                self.log.push((key, "-".into(), None));
            }
            let labeled = update.labeled_announce.iter().map(|route| {
                let row = format!("{:?} {} {:?}", route.nlri, route.next_hop, route.attributes);
                (format!("{:?}", route.key()), row, route.peer)
            });
            let rules = update.flowspec_announce.iter().map(|route| {
                let key = format!("{:?}", route.selection_key());
                (key, format!("{:?}", route.attributes), route.peer)
            });
            let rtc = update.rtc_announce.iter().map(|route| {
                let row = format!("{} {:?}", route.next_hop, route.attributes);
                (format!("{:?}", route.key()), row, route.peer)
            });
            for (key, row, peer) in labeled.chain(rules).chain(rtc) {
                self.wire.insert(key.clone(), row.clone());
                self.log.push((key, row, Some(peer)));
            }
            self.ends += update.end_of_rib.len();
        }
    }
}

thread_local! {
    /// EVPN and VPN rows of the sources, and whether a departure was live.
    static LAST: Cell<(usize, bool)> = const { Cell::new((0, false)) };
    /// Turns inside a departure that changed those rows.
    static MIDWAY: Cell<usize> = const { Cell::new(0) };
    /// Turns inside a departure with a first table of each kind open: private
    /// unicast, private VPN or EVPN, grouped, and grouped with VPN.
    static OPEN: Cell<[usize; 4]> = const { Cell::new([0; 4]) };
}

fn count_midway(manager: &RibManager) {
    let live = manager.source_departure.is_some();
    let rows = SOURCES
        .iter()
        .filter_map(|&ip| manager.ribs.get(&peer_v4(ip)))
        .map(|rib| rib.evpn_len() * 1_000 + rib.vpn_len())
        .sum();
    let (last, was_live) = LAST.replace((rows, live));
    if was_live && live && rows != last {
        MIDWAY.set(MIDWAY.get() + 1);
    }
    if live {
        let clients = || (1..=8).map(|at| peer_v4(Ipv4Addr::new(10, 0, 1, at)));
        let mut open = OPEN.get();
        let scans = |peer| {
            [Afi::Ipv4, Afi::Ipv6, Afi::L2Vpn]
                .into_iter()
                .any(|afi| manager.loc_rib.vpn_scan_rewinds(peer, afi).is_some())
        };
        open[0] += usize::from(clients().any(|peer| manager.loc_rib.first_table_open(peer)));
        open[1] += usize::from(clients().any(scans));
        open[2] += usize::from(
            manager.first_group_build.is_some()
                || clients().any(|peer| manager.is_initial_member_replay(peer)),
        );
        open[3] += usize::from(clients().any(|peer| {
            manager.is_initial_member_replay(peer) && manager.vpn_grouped_member_of(peer).is_some()
        }));
        OPEN.set(open);
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Down,
    Up,
    /// Restarting: its routes stay for a while.
    Away,
}

struct Source {
    state: State,
    session: u64,
    live: BTreeMap<String, Row>,
}

struct Side {
    paged: bool,
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<RibManager>,
    clients: Vec<Client>,
}

impl Side {
    async fn new(page: usize, rooms: [usize; 9], paged: bool) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let id = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, id, BgpMetrics::new());
        manager.retention_page_rows = page;
        if paged && page < 1_000 {
            manager.first_group_build_min_routes = 1;
            manager.initial_member_replays.min_routes = Some(1);
            manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
                timeout: Duration::from_hours(1),
                waiters: HELD
                    .map(|(family, waiter)| crate::SelectionDeferralWaiterConfig {
                        peer: peer_v4(waiter).into(),
                        families: vec![family],
                    })
                    .to_vec(),
            });
        }
        if page < 1_000 {
            // An EVPN page stops after each client.
            manager.flush_poll_budget = Duration::ZERO;
        }
        manager.actor_turn_check = Some(count_midway);
        let kinds = if paged { PAGED_KINDS } else { KINDS };
        let clients = kinds
            .into_iter()
            .zip(rooms)
            .enumerate()
            .map(|(at, (kind, room))| Client {
                ip: if at == SOURCE_CLIENT {
                    SOURCES[2]
                } else {
                    Ipv4Addr::new(10, 0, 1, u8::try_from(at + 1).unwrap())
                },
                slow: false,
                kind,
                room,
                rx: None,
                wire: Wire::new(),
                shut: false,
                session: 0,
                ends: 0,
                policy: 0,
                interest: BTreeSet::new(),
                log: Vec::new(),
            })
            .collect();
        let side = Self {
            paged,
            tx,
            actor: tokio::spawn(manager.run_actor()),
            clients,
        };
        side.send(registering_peer_up(peer_v4(FEED), 0)).await;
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

    async fn client_up(&mut self, at: usize) {
        let client = &mut self.clients[at];
        let (out, rx) = mpsc::channel(client.room);
        client.rx = Some(rx);
        client.wire.clear();
        client.ends = 0;
        client.session += 1;
        client.slow = false;
        let (session_id, kind, ip) = (client.session, client.kind, client.ip);
        let (peer, policy) = (peer_v4(ip), client.policy);
        let sendable_families = kind.families();
        self.send(if self.paged {
            let encoder = MockExactExportEncoder::accepting(1);
            if at.is_multiple_of(2) {
                encoder.set_profile(1, (3..UNICAST_KEYS).step_by(5).flat_map(refused_keys));
            }
            RibUpdate::SetPeerExportEncoder {
                peer,
                session_id,
                encoder,
            }
        } else {
            RibUpdate::SetPeerExportEncoder {
                peer,
                session_id,
                encoder: ReusableExactExportEncoder::new(1 + at as u64, 1),
            }
        })
        .await;
        let vantage = kind == Kind::Vantage;
        let internal = vantage || matches!(kind, Kind::Reflector | Kind::Mixed);
        self.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id,
            peer_asn: if internal { 65000 } else { 65001 },
            peer_router_id: ip,
            outbound_tx: out,
            export_policy: chain(kind, policy),
            sendable_families,
            is_ebgp: !internal,
            route_reflector_client: vantage || kind == Kind::Mixed,
            orr_vantage: vantage.then(|| IpAddr::V4(Ipv4Addr::new(10, 0, B, X))),
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: if kind == Kind::AddPath {
                vec![(V4, 2), (V6, 2)]
            } else {
                vec![]
            },
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        })
        .await;
    }

    async fn interest(&mut self, at: usize, target: u16, add: bool) {
        let client = &mut self.clients[at];
        if client.rx.is_none() {
            return;
        }
        if add {
            client.interest.insert(target);
        } else {
            client.interest.remove(&target);
        }
        let route = make_rtc_rib_route(client.ip, target, 100);
        let key = route.key();
        let (peer, session_id) = (peer_v4(client.ip), client.session);
        self.send(RibUpdate::RtcRoutesReceived {
            peer,
            session_id,
            announced: if add { vec![route] } else { vec![] },
            withdrawn: if add { vec![] } else { vec![key] },
        })
        .await;
    }

    async fn reload(&mut self, at: usize) {
        let client = &mut self.clients[at];
        client.policy += 1;
        if client.rx.is_none() {
            return;
        }
        let (peer, export_policy) = (peer_v4(client.ip), chain(client.kind, client.policy));
        self.send(RibUpdate::ReplacePeerExportPolicy {
            peer,
            expected_registration: None,
            export_policy,
            reply: oneshot::channel().0,
        })
        .await;
    }

    /// Send `rows` and the withdrawal of `gone`: VPN rows in their own
    /// UPDATE, the others in one or, unless `mixed`, two.
    async fn routes(
        &self,
        source: usize,
        session_id: u64,
        rows: Vec<Row>,
        gone: &[Row],
        mixed: bool,
    ) {
        let peer = peer_v4(SOURCES[source]);
        let (mut vpn, mut vpn_gone) = (Vec::new(), Vec::new());
        let (mut labeled, mut labeled_gone) = (Vec::new(), Vec::new());
        let (mut rtc, mut rtc_gone) = (Vec::new(), Vec::new());
        let mut batches = [Batch::default(), Batch::default()];
        let unicast_at = usize::from(!mixed);
        for row in rows {
            match row {
                Row::Evpn(route) => batches[0].evpn.push(route),
                Row::Vpn(route) => vpn.push(route),
                Row::Unicast(route) => batches[unicast_at].unicast.push(route),
                Row::Labeled(route) => labeled.push(route),
                Row::Rule(route) => batches[unicast_at].rules.push(route),
                Row::Rtc(route) => rtc.push(route),
            }
        }
        for row in gone {
            match row {
                Row::Evpn(route) => batches[0].evpn_gone.push(route.key()),
                Row::Vpn(route) => vpn_gone.push(route.key()),
                Row::Unicast(route) => {
                    let key = (route.prefix, route.path_id);
                    batches[unicast_at].unicast_gone.push(key);
                }
                Row::Labeled(route) => labeled_gone.push(route.key()),
                Row::Rule(route) => batches[unicast_at].rules_gone.push(route.selection_key()),
                Row::Rtc(route) => rtc_gone.push(route.key()),
            }
        }
        if !vpn.is_empty() || !vpn_gone.is_empty() {
            self.send(RibUpdate::VpnRoutesReceived {
                peer,
                session_id,
                announced: vpn,
                withdrawn: vpn_gone,
            })
            .await;
        }
        if !labeled.is_empty() || !labeled_gone.is_empty() {
            self.send(RibUpdate::LabeledRoutesReceived {
                peer,
                session_id,
                announced: labeled,
                withdrawn: labeled_gone,
            })
            .await;
        }
        if !rtc.is_empty() || !rtc_gone.is_empty() {
            self.send(RibUpdate::RtcRoutesReceived {
                peer,
                session_id,
                announced: rtc,
                withdrawn: rtc_gone,
            })
            .await;
        }
        for batch in batches {
            let rows = batch.evpn.len() + batch.unicast.len() + batch.rules.len();
            let gone = batch.evpn_gone.len() + batch.unicast_gone.len() + batch.rules_gone.len();
            if rows + gone == 0 {
                continue;
            }
            self.send(RibUpdate::RoutesReceived {
                session_id,
                peer,
                announced: batch.unicast,
                withdrawn: batch.unicast_gone,
                flowspec_announced: batch.rules,
                flowspec_withdrawn: batch.rules_gone,
                evpn_announced: batch.evpn,
                evpn_withdrawn: batch.evpn_gone,
                validated_with: None,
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
    async fn finish(mut self, context: &str) -> End {
        for at in 0..self.clients.len() {
            self.clients[at].shut = false;
            if self.clients[at].rx.is_none() {
                self.client_up(at).await;
                for target in std::mem::take(&mut self.clients[at].interest) {
                    self.interest(at, target, true).await;
                }
            }
        }
        self.pass(1_000).await;
        self.barrier().await;
        self.clients.iter_mut().for_each(Client::read);
        let Self {
            paged,
            tx,
            actor,
            clients,
        } = self;
        drop(tx);
        let manager = actor.await.unwrap();
        assert!(manager.source_departure.is_none(), "{context}");
        assert!(manager.pending_evpn_fanout.is_none(), "{context}");
        assert!(paged || manager.peer_unexportable.is_empty(), "{context}");
        for client in &clients {
            let kind = client.kind;
            let dirty = manager.dirty_peers.contains(&peer_v4(client.ip));
            assert!(!dirty, "{context} {kind:?} dirty");
            assert!(client.ends > 0, "{context} {kind:?} has no End-of-RIB");
        }
        let mut refused: Vec<_> = (manager.peer_unexportable.iter())
            .flat_map(|(peer, keys)| keys.iter().map(move |key| format!("{peer:?} {key:?}")))
            .collect();
        refused.sort_unstable();
        End {
            refused,
            best: best_routes(&manager),
            gauges: prefix_gauges(&manager),
            wires: clients.into_iter().map(|client| client.wire).collect(),
        }
    }
}

fn best_routes(manager: &RibManager) -> Vec<String> {
    let best = &manager.loc_rib;
    let evpn = (best.iter_evpn())
        .map(|route| format!("{:?} {} {:?}", route.route, route.peer, route.attributes));
    let vpn = (best.iter_vpn())
        .map(|route| format!("{:?} {} {:?}", route.nlri, route.peer, route.attributes));
    let unicast = (best.iter())
        .map(|route| format!("{:?} {} {:?}", route.prefix, route.peer, route.attributes));
    let labeled = (best.iter_labeled())
        .map(|route| format!("{:?} {} {:?}", route.nlri, route.peer, route.attributes));
    let rules = (best.iter_flowspec())
        .map(|route| format!("{:?} {} {:?}", route.rule, route.peer, route.attributes));
    let rtc = (best.iter_rtc())
        .map(|route| format!("{:?} {} {:?}", route.nlri, route.peer, route.attributes));
    let mut rows: Vec<_> = (evpn.chain(vpn).chain(unicast))
        .chain(labeled)
        .chain(rules)
        .chain(rtc)
        .collect();
    rows.sort_unstable();
    rows
}

fn prefix_gauges(manager: &RibManager) -> Vec<String> {
    let mut rows = Vec::new();
    for family in manager.metrics.registry().gather() {
        if !family.name().ends_with("_prefixes") {
            continue;
        }
        for metric in family.get_metric() {
            let value = metric.get_gauge().get_value();
            if value.abs() > 0.5 {
                let labels: Vec<_> = (metric.get_label().iter())
                    .map(|label| label.value().to_owned())
                    .collect();
                // A new RIB waits for nobody.
                if HELD.iter().any(|(_, ip)| labels.contains(&ip.to_string())) {
                    continue;
                }
                rows.push(format!("{} {labels:?} {value}", family.name()));
            }
        }
    }
    rows.sort_unstable();
    rows
}

/// What each client has, the refused routes, the best routes and the prefix
/// gauges at the end.
struct End {
    refused: Vec<String>,
    wires: Vec<Wire>,
    best: Vec<String>,
    gauges: Vec<String>,
}

fn attribute_pool() -> Vec<Vec<PathAttribute>> {
    let mut pool = Vec::new();
    for asn in 65200..65204 {
        for (pref, target) in [(100, 100), (150, 200), (200, 100)] {
            pool.push(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65100, asn])],
                }),
                PathAttribute::LocalPref(pref),
                PathAttribute::ExtendedCommunities(vec![rt(target)]),
            ]);
        }
    }
    pool
}

struct History {
    side: Side,
    rng: Rng,
    sources: [Source; 3],
    /// Sources that also send VPN routes.
    vpn: [bool; 3],
    /// Whether new rows can be of any family but EVPN and VPN. An UPDATE
    /// with one often waits.
    unicast: bool,
    /// Routes that this router injects.
    local: BTreeMap<String, EvpnRibRoute>,
    pool: Vec<Vec<PathAttribute>>,
    /// Holds that have not started, and that have not ended.
    holds: [Vec<(Afi, Safi)>; 2],
}

const UNICAST_KEYS: u8 = 60;

fn vpn_route(source: Ipv4Addr, octet: u8, label: u32) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, octet, label, 100);
    if octet.is_multiple_of(2) {
        let bits = [0x2001, 0xdb8, 0, octet.into(), 0, 0, 0, 0];
        route.nlri.prefix = VpnPrefix::v6(Ipv6Addr::from(bits), 64).unwrap();
    }
    route
}

/// Some clients cannot be sent these unicast, VPN and EVPN routes.
fn refused_keys(octet: u8) -> impl Iterator<Item = ExactExportKey> {
    let prefix = Prefix::V4(unicast_prefix(octet));
    let mac = [2, 0, 0, 0, 0, octet];
    let evpn = make_evpn_macip(SOURCES[0], mac, None, false).key();
    let vpn = vpn_route(SOURCES[0], octet, 100).key();
    (0..8)
        .map(move |id| ExactExportKey::Unicast(prefix, id))
        .chain([ExactExportKey::Evpn(evpn), ExactExportKey::Vpn(vpn)])
}

fn unicast_prefix(octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 2, octet, 0), 24)
}

impl History {
    fn row(&mut self, source: usize) -> Row {
        let at = self.rng.next(self.pool.len());
        let mut attrs = self.pool[at].clone();
        let octet = u8::try_from(self.rng.next(20)).unwrap();
        if self.side.paged && self.unicast && self.rng.next(2) == 0 {
            // Enough for several pages.
            let octet = u8::try_from(self.rng.next(UNICAST_KEYS.into())).unwrap();
            let mut route = make_route(unicast_prefix(octet), SOURCES[source]);
            route.attributes = AttrSet::new(attrs);
            return Row::Unicast(route);
        }
        let kind = match self.rng.next(8) {
            3 | 4 if !self.vpn[source] => 1,
            5..=7 if !self.unicast => 0,
            kind => kind,
        };
        match kind {
            0 => self.segment_row(source, octet, attrs),
            1 | 2 => {
                if self.rng.next(2) == 0 {
                    // The MAC moves: the highest sequence wins, whatever else.
                    let sequence = u32::try_from(self.rng.next(4)).unwrap();
                    let sticky = self.rng.next(4) == 0;
                    let Some(PathAttribute::ExtendedCommunities(communities)) = attrs.last_mut()
                    else {
                        unreachable!()
                    };
                    communities.push(ExtendedCommunity::mac_mobility(sticky, sequence));
                }
                let mac = [2, 0, 0, 0, 0, octet];
                let mut route = make_evpn_macip(SOURCES[source], mac, None, false);
                route.attributes = AttrSet::new(attrs);
                Row::Evpn(route)
            }
            3 | 4 => {
                let label = 100 + u32::try_from(self.rng.next(4)).unwrap();
                let mut route = vpn_route(SOURCES[source], octet, label);
                // Path ID zero has an index of its own.
                route.path_id = u32::try_from(self.rng.next(4)).unwrap().saturating_sub(1);
                let hop = [(A, X), (B, X), (B, Y)][source];
                route.next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, hop.0, hop.1));
                route.origin_type = crate::route::RouteOrigin::Ebgp;
                route.attributes = AttrSet::new(attrs);
                Row::Vpn(route)
            }
            6 => {
                let mut route = make_labeled_rib_route(SOURCES[source], octet, 100, 100);
                route.attributes = AttrSet::new(attrs);
                Row::Labeled(route)
            }
            7 if octet.is_multiple_of(2) => {
                let mut route = make_flowspec_route(SOURCES[source]);
                let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 3, octet, 0), 24);
                route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                    rustbgpd_wire::FlowSpecPrefix::V4(prefix),
                )];
                route.attributes = AttrSet::new(attrs);
                Row::Rule(route)
            }
            // The third source is a client that did not negotiate RT-Constrain.
            7 if source != 2 => {
                // Clients ask for some of these targets too.
                let target = 100 * (1 + u16::from(octet) % 5);
                let mut route = make_rtc_rib_route(SOURCES[source], target, 100);
                route.attributes = AttrSet::new(attrs);
                Row::Rtc(route)
            }
            _ => {
                let mut route = make_route(unicast_prefix(octet), SOURCES[source]);
                route.attributes = AttrSet::new(attrs);
                Row::Unicast(route)
            }
        }
    }

    /// A route on which others act for a whole segment or service.
    fn segment_row(&mut self, source: usize, octet: u8, attrs: Vec<PathAttribute>) -> Row {
        let mut route = make_evpn_imet(SOURCES[source], octet.into());
        let EvpnRoute::Imet(service) = &mut route.route else {
            unreachable!()
        };
        // Two sources can send the same key.
        service.originator_ip = IpAddr::V4(SOURCES[self.rng.next(3)]);
        let service = *service;
        let esi = EthernetSegmentIdentifier([3, 2, 0, 0, 0, 0, 0x44, 0, 0, octet % 4]);
        match self.rng.next(3) {
            0 => {}
            1 => {
                route.route = EvpnRoute::Es(rustbgpd_wire::EvpnEs {
                    rd: service.rd,
                    esi,
                    originator_ip: service.originator_ip,
                });
            }
            _ => {
                route.route = EvpnRoute::EadPerEvi(rustbgpd_wire::EvpnEadPerEvi {
                    rd: service.rd,
                    esi,
                    ethernet_tag: service.ethernet_tag,
                    label: MplsLabel::new(100),
                });
            }
        }
        route.attributes = AttrSet::new(attrs);
        Row::Evpn(route)
    }

    async fn announce(&mut self, source: usize, count: usize) {
        if self.sources[source].state != State::Up {
            return;
        }
        let mut rows = BTreeMap::new();
        for _ in 0..count {
            let row = self.row(source);
            rows.insert(row.key(), row);
        }
        let live = &mut self.sources[source].live;
        let mut gone = Vec::new();
        if self.rng.next(3) == 0
            && let Some(key) = live.keys().find(|&key| !rows.contains_key(key)).cloned()
        {
            gone.extend(live.remove(&key));
        }
        live.extend(rows.clone());
        let mixed = self.rng.next(2) == 0;
        let session = self.sources[source].session;
        let rows = rows.into_values().collect();
        self.side.routes(source, session, rows, &gone, mixed).await;
    }

    async fn withdraw(&mut self, source: usize) {
        let mut count = self.sources[source].live.len();
        if self.sources[source].state != State::Up || count == 0 {
            return;
        }
        if self.rng.next(5) != 0 {
            count = count.min(1 + self.rng.next(4));
        }
        let mut gone = Vec::new();
        for _ in 0..count {
            let live = &mut self.sources[source].live;
            let at = self.rng.next(live.len());
            let key = live.keys().nth(at).unwrap().clone();
            gone.extend(live.remove(&key));
        }
        let session = self.sources[source].session;
        self.side
            .routes(source, session, vec![], &gone, false)
            .await;
    }

    async fn change(&mut self, source: usize) {
        if self.rng.next(3) == 0 {
            self.withdraw(source).await;
        } else {
            let count = 1 + self.rng.next(12);
            self.announce(source, count).await;
        }
    }

    async fn source_up(&mut self, source: usize) {
        if source == 2 {
            self.side.client_up(SOURCE_CLIENT).await;
            self.sources[2].session = self.side.clients[SOURCE_CLIENT].session;
        } else {
            self.sources[source].session += 1;
            let up = registering_peer_up(peer_v4(SOURCES[source]), self.sources[source].session);
            self.side.send(up).await;
        }
        self.sources[source].state = State::Up;
    }

    async fn source_down(&mut self, source: usize) {
        if source == 2 {
            let client = &mut self.side.clients[SOURCE_CLIENT];
            client.rx = None;
            client.wire.clear();
        }
        self.sources[source].state = State::Down;
        self.sources[source].live.clear();
        self.side
            .send(RibUpdate::PeerDown {
                peer: peer_v4(SOURCES[source]),
                session_id: self.sources[source].session,
            })
            .await;
    }

    /// A source leaves, and with luck it is back, and gone again, before the
    /// last page of its departure.
    async fn leave(&mut self, source: usize) {
        for _ in 0..if self.side.paged { 2 } else { 0 } {
            self.rejoin().await;
        }
        self.source_down(source).await;
        self.unicast = self.rng.next(4) == 0;
        for _ in 0..self.rng.next(8) {
            if self.side.paged && self.rng.next(4) == 0 {
                self.rejoin().await;
            }
            let other = (source + 1 + self.rng.next(2)) % 3;
            self.change(other).await;
        }
        self.unicast = true;
        if self.rng.next(2) == 0 {
            self.source_up(source).await;
            let count = 1 + self.rng.next(12);
            self.announce(source, count).await;
            if self.rng.next(2) == 0 {
                self.source_down(source).await;
            }
        }
    }

    async fn restart(&mut self, source: usize) {
        let mut families = FAMILIES.to_vec();
        if self.rng.next(3) == 0 {
            families.remove(self.rng.next(FAMILIES.len()));
        }
        let long_lived = self.rng.next(3) == 0;
        self.sources[source].state = State::Away;
        let live = &mut self.sources[source].live;
        live.retain(|_, row| families.contains(&row.family()));
        let long_lived_families = (families.iter())
            .filter(|_| long_lived)
            .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
                afi,
                safi,
                forwarding_preserved: true,
                stale_time: 20,
            })
            .collect();
        self.side
            .send(RibUpdate::PeerGracefulRestart {
                peer: peer_v4(SOURCES[source]),
                session_id: self.sources[source].session,
                restart_time: 30,
                stale_routes_time: 60,
                gr_families: families,
                peer_notification_gr: false,
                peer_llgr_capable: long_lived,
                peer_llgr_families: long_lived_families,
                llgr_stale_time: if long_lived { 20 } else { 0 },
            })
            .await;
    }

    /// All timers end, or the source is back with some of its routes.
    async fn end_restart(&mut self, source: usize) {
        if self.rng.next(2) == 0 {
            tokio::time::sleep(Duration::from_secs(120)).await;
            for source in &mut self.sources {
                if source.state == State::Away {
                    source.state = State::Down;
                    source.live.clear();
                }
            }
            return;
        }
        // Families without the Forwarding State bit lose their stale routes
        // before the new session sends anything, so no End-of-RIB is needed.
        let mut lost = Vec::new();
        match self.rng.next(4) {
            0 => lost = FAMILIES.to_vec(),
            1 => lost.extend(FAMILIES.iter().filter(|_| self.rng.next(2) == 0)),
            _ => {}
        }
        if !lost.is_empty() {
            self.open_without_state(source, &lost).await;
        }
        self.source_up(source).await;
        let mut live = std::mem::take(&mut self.sources[source].live);
        if self.rng.next(2) == 0 {
            live.retain(|_, _| self.rng.next(2) == 0);
        }
        self.sources[source].live = live.clone();
        let session_id = self.sources[source].session;
        let rows = live.into_values().collect();
        self.side.routes(source, session_id, rows, &[], false).await;
        if self.rng.next(4) == 0 {
            self.source_down(source).await;
            return;
        }
        for (afi, safi) in FAMILIES.into_iter().filter(|family| !lost.contains(family)) {
            self.side
                .send(RibUpdate::EndOfRib {
                    peer: peer_v4(SOURCES[source]),
                    session_id,
                    afi,
                    safi,
                })
                .await;
        }
    }

    /// The OPEN of the next session of `source`, whose forwarding bits for GR
    /// and LLGR are clear for the `lost` families.
    async fn open_without_state(&mut self, source: usize, lost: &[(Afi, Safi)]) {
        let session = if source == 2 {
            self.side.clients[SOURCE_CLIENT].session
        } else {
            self.sources[source].session
        };
        let mut open = RibUpdate::SetPeerGracefulRestartContext {
            peer: peer_v4(SOURCES[source]),
            session_id: session + 1,
            peer_restart_state: true,
            peer_gr_helper: true,
            peer_restart_time: 30,
            peer_gr_families: preserved(FAMILIES),
            peer_enhanced_refresh: false,
            peer_llgr_families: FAMILIES
                .map(|family| rustbgpd_wire::LlgrFamily {
                    afi: family.0,
                    safi: family.1,
                    forwarding_preserved: !lost.contains(&family),
                    stale_time: 20,
                })
                .to_vec(),
            local_llgr_stale_time: 20,
        };
        if let RibUpdate::SetPeerGracefulRestartContext {
            peer_gr_families, ..
        } = &mut open
        {
            for family in peer_gr_families {
                family.forwarding_preserved = !lost.contains(&(family.afi, family.safi));
            }
        }
        self.side.send(open).await;
    }

    async fn client_session(&mut self, at: usize) {
        if self.side.clients[at].rx.is_none() {
            self.side.client_up(at).await;
            return;
        }
        let client = &mut self.side.clients[at];
        client.rx = None;
        client.wire.clear();
        client.interest.clear();
        let (peer, session_id) = (peer_v4(client.ip), client.session);
        self.side
            .send(RibUpdate::PeerDown { peer, session_id })
            .await;
    }

    /// A client starts a new session and gets its first table.
    async fn rejoin(&mut self) {
        let at = self.rng.next(SOURCE_CLIENT);
        if self.side.clients[at].rx.is_some() {
            self.client_session(at).await;
        }
        self.client_session(at).await;
    }

    async fn inject(&mut self) {
        let octet = u8::try_from(self.rng.next(20)).unwrap();
        let sequence = u32::try_from(self.rng.next(5)).unwrap();
        let route = local_route(octet, sequence, self.rng.next(4) == 0);
        let key = format!("{:?}", route.key());
        let origin = crate::update::LocalEvpnOrigin::Api;
        let reply = oneshot::channel().0;
        let update = if self.local.remove(&key).is_some() {
            RibUpdate::WithdrawEvpn {
                key: route.key(),
                origin,
                reply,
            }
        } else {
            self.local.insert(key, route.clone());
            RibUpdate::InjectEvpn {
                route,
                origin,
                reply,
            }
        };
        self.side.send(update).await;
    }

    async fn refresh(&mut self) {
        let at = self.rng.next(SOURCE_CLIENT);
        // Not RT-Constrain, which few clients have.
        let (afi, safi) = FAMILIES[self.rng.next(6)];
        let client = &self.side.clients[at];
        if client.rx.is_some() && client.kind.families().contains(&(afi, safi)) {
            let (peer, session_id) = (peer_v4(client.ip), client.session);
            let request = RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id,
                afi,
                safi,
            };
            self.side.send(request).await;
        }
    }

    /// The session that a hold waits for comes up, or sends its End-of-RIB.
    async fn hold(&mut self) {
        let [waiting, started] = &mut self.holds;
        let start = started.is_empty() || !waiting.is_empty() && self.rng.next(2) == 0;
        let from = if start { waiting } else { started };
        if from.is_empty() {
            return;
        }
        let at = self.rng.next(from.len());
        let family = from.swap_remove(at);
        let waiter = HELD.iter().find(|held| held.0 == family).unwrap().1;
        let peer = peer_v4(waiter);
        if start {
            self.holds[1].push(family);
            self.side
                .send(RibUpdate::SetPeerGracefulRestartContext {
                    peer,
                    session_id: 1,
                    peer_restart_state: false,
                    peer_gr_helper: true,
                    peer_restart_time: 120,
                    peer_gr_families: preserved([family]),
                    peer_enhanced_refresh: false,
                    peer_llgr_families: vec![],
                    local_llgr_stale_time: 0,
                })
                .await;
            let mut up = registering_peer_up(peer, 1);
            if let RibUpdate::PeerUp {
                sendable_families, ..
            } = &mut up
            {
                sendable_families.push(family);
            }
            self.side.send(up).await;
        } else {
            let (afi, safi) = family;
            let update = RibUpdate::EndOfRib {
                peer,
                session_id: 1,
                afi,
                safi,
            };
            self.side.send(update).await;
        }
    }

    async fn mark_slow(&mut self) {
        let at = self.rng.next(SOURCE_CLIENT);
        let client = &mut self.side.clients[at];
        if client.rx.is_none() {
            return;
        }
        client.slow ^= true;
        let update = RibUpdate::PeerSlowState {
            peer: peer_v4(client.ip),
            session_id: client.session,
            slow: client.slow,
        };
        self.side.send(update).await;
    }

    async fn step(&mut self) {
        let source = self.rng.next(3);
        if self.sources[source].state == State::Away && self.rng.next(3) == 0 {
            self.end_restart(source).await;
            return;
        }
        match self.rng.next(24) {
            0..=8 => self.change(source).await,
            9..=11 => match self.sources[source].state {
                State::Up => self.leave(source).await,
                State::Down => self.source_up(source).await,
                State::Away => {}
            },
            12 if source != 2 && self.sources[source].state == State::Up => {
                self.restart(source).await;
            }
            12 | 13 => {
                let at = [4, 5][self.rng.next(2)];
                let target = [100, 200, 300][self.rng.next(3)];
                let add = self.rng.next(3) != 0;
                self.side.interest(at, target, add).await;
            }
            14 | 15 => {
                let at = self.rng.next(self.side.clients.len());
                self.side.clients[at].shut ^= true;
            }
            16 => {
                let at = self.rng.next(SOURCE_CLIENT);
                self.client_session(at).await;
            }
            17 => {
                let at = self.rng.next(SOURCE_CLIENT);
                self.side.reload(at).await;
            }
            18 if self.side.paged => self.hold().await,
            19 if self.side.paged => self.mark_slow().await,
            20 => self.inject().await,
            21 => self.refresh().await,
            22 if source != 2 && self.sources[source].state == State::Up => {
                self.source_down(source).await;
                self.side
                    .send(RibUpdate::PeerDeleted {
                        peer: peer_v4(SOURCES[source]),
                        label: None,
                        keep_series: false,
                    })
                    .await;
            }
            _ => self.side.pass(20).await,
        }
    }
}

fn local_route(octet: u8, sequence: u32, sticky: bool) -> EvpnRibRoute {
    let own = Ipv4Addr::new(10, 255, 0, 1);
    let mut route = make_evpn_macip(own, [2, 0, 0, 0, 0, octet], Some(sequence), sticky);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route
}

/// A new RIB with the input that `history` left.
async fn replay(history: &History) -> Side {
    let mut side = Side::new(1_024, [64; 9], history.side.paged).await;
    for (at, old) in history.side.clients.iter().enumerate() {
        side.clients[at].policy = old.policy;
        side.clients[at].interest = old.interest.clone();
    }
    for route in history.local.values().cloned() {
        side.send(RibUpdate::InjectEvpn {
            route,
            origin: crate::update::LocalEvpnOrigin::Api,
            reply: oneshot::channel().0,
        })
        .await;
    }
    for (at, source) in history.sources.iter().enumerate() {
        if at == 2 {
            side.client_up(SOURCE_CLIENT).await;
        } else {
            let up = registering_peer_up(peer_v4(SOURCES[at]), 1);
            side.send(up).await;
        }
        let rows = source.live.values().cloned().collect();
        side.routes(at, 1, rows, &[], false).await;
    }
    side
}

async fn check(seed: u64, paged: bool) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let page = 1 + rng.next(4);
    let rooms = std::array::from_fn(|_| [1, 3, 64][rng.next(3)]);
    let vpn = std::array::from_fn(|_| rng.next(3) == 0);
    let mut history = History {
        side: Side::new(page, rooms, paged).await,
        rng,
        sources: std::array::from_fn(|_| Source {
            state: State::Down,
            session: 0,
            live: BTreeMap::new(),
        }),
        vpn,
        unicast: true,
        local: BTreeMap::new(),
        pool: attribute_pool(),
        holds: [HELD.map(|(family, _)| family).to_vec(), vec![]],
    };
    for at in 0..SOURCE_CLIENT {
        history.side.client_up(at).await;
    }
    for source in 0..3 {
        history.source_up(source).await;
        history.announce(source, 30).await;
    }
    // Some or all holds end before anything else happens.
    while paged && history.rng.next(8) != 0 {
        history.hold().await;
    }
    for _ in 0..80 {
        history.step().await;
        match history.rng.next(4) {
            0 => {
                history.side.barrier().await;
                history.side.clients.iter_mut().for_each(Client::read);
            }
            1 => {
                for _ in 0..history.rng.next(8) {
                    tokio::task::yield_now().await;
                }
            }
            _ => {}
        }
    }
    while paged && history.holds.iter().any(|holds| !holds.is_empty()) {
        history.hold().await;
    }
    for source in 0..3 {
        if history.sources[source].state == State::Away {
            history.end_restart(source).await;
        }
    }
    if history.side.clients[SOURCE_CLIENT].rx.is_none() {
        history.source_up(2).await;
    }
    let expected = replay(&history).await;
    let context = format!("seed {seed}");
    let ended = history.side.finish(&context).await;
    let expected = expected.finish(&context).await;
    assert_eq!(ended.best, expected.best, "{context} best routes");
    let kinds = if paged { PAGED_KINDS } else { KINDS };
    for (at, (left, right)) in ended.wires.iter().zip(&expected.wires).enumerate() {
        assert_eq!(left, right, "{context} client {at} {:?}", kinds[at]);
    }
    assert_eq!(ended.refused, expected.refused, "{context} refused");
    assert_eq!(ended.gauges, expected.gauges, "{context} gauges");
}

/// A long run chooses the histories itself: `DEPARTURE_FIRST=1000
/// DEPARTURE_SEEDS=300`.
#[tokio::test(start_paused = true)]
async fn departures_amid_other_input_end_as_a_new_rib() {
    let first = setting("DEPARTURE_FIRST", 0);
    let seeds = setting("DEPARTURE_SEEDS", 6);
    MIDWAY.set(0);
    for seed in first..first + seeds {
        check(seed, false).await;
    }
    let midway = MIDWAY.get();
    println!("{midway} turns inside a departure changed EVPN or VPN input");
    assert!(midway > 0, "no input came between two pages");
}

/// `DEPARTURE_FIRST` and `DEPARTURE_SEEDS` choose these too.
#[tokio::test(start_paused = true)]
async fn departures_amid_paged_first_tables_end_as_a_new_rib() {
    let _guard = PageSizeGuard::set(4, 16);
    let first = setting("DEPARTURE_FIRST", 0);
    let seeds = setting("DEPARTURE_SEEDS", 6);
    OPEN.set([0; 4]);
    for seed in first..first + seeds {
        check(seed, true).await;
    }
    let open = OPEN.get();
    println!("{open:?} turns inside a departure with a first table open");
    assert!(
        first != 0 || open.iter().all(|&turns| turns > 0),
        "{open:?}"
    );
}

type Logs = Vec<BTreeMap<String, Vec<(String, Option<PeerId>)>>>;

/// One settled table, one departure, and perhaps other UPDATEs meanwhile.
/// Returns what each client gets from the departure on, the source that left,
/// and whether nothing else happened.
async fn departure_log(seed: u64, page: usize) -> (Logs, PeerId, bool, End) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let vpn = std::array::from_fn(|_| rng.next(3) != 0);
    let mut history = History {
        side: Side::new(page, [4_096; 9], false).await,
        rng,
        sources: std::array::from_fn(|_| Source {
            state: State::Down,
            session: 0,
            live: BTreeMap::new(),
        }),
        vpn,
        unicast: true,
        local: BTreeMap::new(),
        pool: attribute_pool(),
        holds: [HELD.map(|(family, _)| family).to_vec(), vec![]],
    };
    for at in 0..SOURCE_CLIENT {
        history.side.client_up(at).await;
    }
    for at in [4, 5] {
        for target in [100, 200, 300] {
            if history.rng.next(3) != 0 {
                history.side.interest(at, target, true).await;
            }
        }
    }
    for source in 0..3 {
        history.source_up(source).await;
        history.unicast = history.rng.next(2) == 0;
        history.announce(source, 60).await;
    }
    for _ in 0..history.rng.next(6) {
        history.inject().await;
    }
    let gone = history.rng.next(3);
    let alone = history.rng.next(2) == 0;
    let expiry = alone && gone != 2 && history.rng.next(2) == 0;
    if expiry {
        history.restart(gone).await;
    }
    history.side.pass(100).await;
    history.side.barrier().await;
    history.side.pass(1).await;
    for client in &mut history.side.clients {
        client.log.clear();
    }
    history.unicast = false;
    if expiry {
        tokio::time::sleep(Duration::from_secs(120)).await;
        history.sources[gone].state = State::Down;
        history.sources[gone].live.clear();
    } else {
        history.source_down(gone).await;
    }
    if !alone {
        let second = history.rng.next(6);
        for at in 0..=history.rng.next(12) {
            for _ in 0..history.rng.next(6) {
                tokio::task::yield_now().await;
            }
            let other = (gone + 1 + history.rng.next(2)) % 3;
            if at == second {
                history.source_down(other).await;
            } else {
                history.change(other).await;
            }
        }
    }
    history.side.pass(400).await;
    history.side.barrier().await;
    history.side.pass(1).await;
    let context = format!("seed {seed} page {page}");
    let logs = (history.side.clients.iter())
        .map(|client| {
            let mut keys: BTreeMap<_, Vec<_>> = BTreeMap::new();
            for (key, row, peer) in &client.log {
                keys.entry(key.clone())
                    .or_default()
                    .push((row.clone(), *peer));
            }
            keys
        })
        .collect();
    let end = history.side.finish(&context).await;
    (logs, peer_v4(SOURCES[gone]), alone, end)
}

fn subsequence<T: PartialEq>(part: &[T], whole: &[T]) -> bool {
    let mut whole = whole.iter();
    part.iter().all(|item| whole.any(|other| other == item))
}

/// In pages each client gets, for each key, the rows that one step sends or
/// fewer of them, in the same order, and never a row of the source that left.
#[tokio::test(start_paused = true)]
async fn departure_pages_send_what_one_step_sends() {
    let first = setting("DEPARTURE_FIRST", 0);
    let seeds = setting("DEPARTURE_SEEDS", 20);
    MIDWAY.set(0);
    let (mut rows, mut shorter) = (0, 0);
    for seed in first..first + seeds {
        let page = 1 + usize::try_from(seed % 4).unwrap();
        let (pages, gone, alone, pages_end) = departure_log(seed, page).await;
        let before = MIDWAY.get();
        let (step, _, _, step_end) = departure_log(seed, 1_000_000).await;
        assert_eq!(
            MIDWAY.get(),
            before,
            "seed {seed}: one step took several turns"
        );
        assert_eq!(pages_end.best, step_end.best, "seed {seed}");
        assert_eq!(pages_end.wires, step_end.wires, "seed {seed}");
        assert_eq!(pages_end.gauges, step_end.gauges, "seed {seed}");
        for (at, (pages, step)) in pages.iter().zip(&step).enumerate() {
            let kind = KINDS[at];
            for (key, sent) in pages {
                rows += sent.len();
                let context = format!("seed {seed} client {at} {kind:?} {key}");
                let whole = step.get(key).map_or(&[][..], Vec::as_slice);
                if kind != Kind::AddPath && !whole.iter().any(|(_, peer)| *peer == Some(gone)) {
                    assert!(
                        sent.iter().all(|(_, peer)| *peer != Some(gone)),
                        "{context} got a row of the source that left {sent:#?} {whole:#?}"
                    );
                }
                if alone {
                    assert_eq!(sent, whole, "{context}");
                } else if kind != Kind::AddPath {
                    assert!(subsequence(sent, whole), "{context} {sent:#?} {whole:#?}");
                    shorter += usize::from(sent.len() < whole.len());
                }
            }
            if alone {
                assert_eq!(pages.len(), step.len(), "seed {seed} client {at}");
            }
        }
    }
    println!(
        "{rows} rows, {shorter} keys with fewer, {} midway",
        MIDWAY.get()
    );
    assert!(
        shorter > 0 && MIDWAY.get() > 0,
        "no input came between two pages"
    );
}
