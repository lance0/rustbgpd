//! Random next-hop reloads: the shared clean path against the per-client path,
//! compared as routes decoded from each member's socket.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

use rustbgpd_policy::NextHopAction;
use rustbgpd_rib::update::CohortPreparation;
use rustbgpd_rib::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement, RouteOrigin};

mod address;

const LOCAL_ASN: u32 = 65001;
const LOCALS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(192, 0, 2, 11),
    Ipv4Addr::new(192, 0, 2, 12),
];
const PREFIXES: usize = 14;

/// xorshift64: reproducible from the seed a failure prints.
struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 20) % u64::try_from(limit).unwrap()).unwrap()
    }

    fn one_in(&mut self, limit: usize) -> bool {
        self.below(limit) == 0
    }

    fn prefix(&mut self) -> Prefix {
        prefix(u32::try_from(self.below(PREFIXES)).unwrap())
    }
}

fn local_v6(index: usize) -> Ipv6Addr {
    let host = u16::try_from(0x10 + index).unwrap();
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host)
}

/// Even keys are IPv4, odd keys IPv6.
fn prefix(index: u32) -> Prefix {
    if index.is_multiple_of(2) {
        Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::from(0x0B00_0000 + (index << 8)),
            24,
        ))
    } else {
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            Ipv6Addr::from((0x2001_0db8_u128 << 96) + (u128::from(index) << 64)),
            64,
        ))
    }
}

fn next_hop_for(rng: &mut Rng, prefix: Prefix) -> IpAddr {
    let pick = rng.below(5);
    match prefix {
        Prefix::V4(_) if pick < 3 => IpAddr::V4(LOCALS[pick]),
        Prefix::V4(_) => IpAddr::V4(Ipv4Addr::new(198, 51, 100, u8::try_from(pick).unwrap())),
        Prefix::V6(_) => IpAddr::V6(local_v6(pick)),
    }
}

/// What every member of one cohort has in common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Reflector,
    Internal,
    External,
    RouteServer,
}

impl Kind {
    fn ebgp(self) -> bool {
        matches!(self, Self::External | Self::RouteServer)
    }
}

/// How a member picks IPv6 routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Shared,
    PerClientBest,
    AddPath,
}

#[derive(Clone, Copy, Debug)]
struct MemberShape {
    local: usize,
    /// `None`: no IPv6 address, so next-hop self is refused for IPv6 routes.
    local_v6: Option<usize>,
    extended_next_hop: bool,
    rs_control: bool,
    mode: Mode,
}

#[derive(Clone, Debug)]
enum Op {
    /// `None` is the injected local source.
    Routes(Option<PeerId>, Vec<Route>, Vec<Prefix>),
    Departure(PeerId),
}

/// A route as one member last heard it: path attributes, then the next hops
/// of `MP_REACH_NLRI`.
type WireRoute = (Vec<PathAttribute>, Option<(IpAddr, Option<Ipv6Addr>)>);

struct Client {
    peer: PeerId,
    session: PeerSession,
    socket: TcpStream,
    exports: mpsc::Receiver<OutboundRouteUpdate>,
    view: BTreeMap<Prefix, WireRoute>,
    masked: usize,
}

impl Client {
    /// Apply what the socket carries to the view. Returns the announced
    /// routes and withdrawn prefixes, each at most once when `once`.
    async fn drain(&mut self, once: bool) -> (BTreeMap<Prefix, WireRoute>, BTreeSet<Prefix>) {
        while let Ok(envelope) = self.exports.try_recv() {
            self.masked += usize::from(envelope.announce_rule_exclusion.is_some());
            self.session.test_drain_outbound(envelope).await;
        }
        self.session.enqueue_bulk(&Message::Keepalive).unwrap();
        let mut announced = BTreeMap::new();
        let mut withdrawn = BTreeSet::new();
        loop {
            let message = tokio::time::timeout(
                Duration::from_secs(5),
                read_single_bgp_message(&mut self.socket),
            )
            .await
            .expect("wire read timed out");
            let update = match message {
                Message::Keepalive => return (announced, withdrawn),
                Message::Update(update) => update.parse(true, false, &[]).unwrap(),
                other => panic!("unexpected {other:?}"),
            };
            let mut attributes = update.attributes;
            let mut gone: Vec<_> = update
                .withdrawn
                .iter()
                .map(|row| Prefix::V4(row.prefix))
                .collect();
            let mut here: Vec<_> = update
                .announced
                .iter()
                .map(|row| Prefix::V4(row.prefix))
                .collect();
            let mut mp = None;
            attributes.retain(|attribute| match attribute {
                PathAttribute::MpReachNlri(reach) => {
                    here.extend(reach.announced.iter().map(|row| row.prefix));
                    mp = Some((reach.next_hop, reach.link_local_next_hop));
                    false
                }
                PathAttribute::MpUnreachNlri(unreach) => {
                    gone.extend(unreach.withdrawn.iter().map(|row| row.prefix));
                    false
                }
                _ => true,
            });
            for prefix in gone {
                self.view.remove(&prefix);
                let first = withdrawn.insert(prefix);
                assert!(first || !once, "{prefix} withdrawn twice");
            }
            for prefix in here {
                let route = (attributes.clone(), mp);
                self.view.insert(prefix, route.clone());
                let first = announced.insert(prefix, route).is_none();
                assert!(first || !once, "{prefix} announced twice");
            }
        }
    }
}

struct Lab {
    tx: mpsc::Sender<RibUpdate>,
    manager: tokio::task::JoinHandle<()>,
    clients: Vec<Client>,
    sources: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

fn peer_up(
    peer: PeerId,
    kind: Kind,
    peer_asn: u32,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    export_policy: PolicyChain,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn,
        peer_router_id: router_id(peer),
        outbound_tx,
        export_policy: Some(export_policy),
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        is_ebgp: kind.ebgp(),
        route_reflector_client: kind == Kind::Reflector,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: kind != Kind::RouteServer,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    }
}

fn router_id(peer: PeerId) -> Ipv4Addr {
    match peer.addr() {
        IpAddr::V4(addr) => addr,
        IpAddr::V6(_) => unreachable!("every test peer is IPv4"),
    }
}

fn deny_all() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])
}

fn member(index: usize) -> PeerId {
    PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, u8::try_from(2 + index).unwrap()))
}

impl Lab {
    async fn start(
        kind: Kind,
        shapes: &[MemberShape],
        sources: &[PeerId],
        policy: &PolicyChain,
    ) -> Self {
        let cluster = Ipv4Addr::new(192, 0, 2, 1);
        let (tx, rx) = mpsc::channel(512);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager = tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, query_rx, None, Some(cluster), BgpMetrics::new())
                .run(),
        );
        let mut lab = Self {
            tx,
            manager,
            clients: Vec::new(),
            sources: Vec::new(),
        };
        for (index, shape) in shapes.iter().enumerate() {
            let client = lab.client(kind, index, *shape, policy).await;
            lab.clients.push(client);
        }
        for &source in sources {
            lab.source_up(source).await;
        }
        lab
    }

    async fn client(
        &self,
        kind: Kind,
        index: usize,
        shape: MemberShape,
        policy: &PolicyChain,
    ) -> Client {
        let peer = member(index);
        let asn = if kind.ebgp() {
            65101 + u32::try_from(index).unwrap()
        } else {
            LOCAL_ASN
        };
        let (mut session, _) = make_test_session_with_rib(LOCAL_ASN, asn);
        session.rib_tx = self.tx.clone();
        session.peer_ip = peer.addr();
        session.config.route_reflector_client = kind == Kind::Reflector;
        session.config.route_server_client = kind == Kind::RouteServer;
        session.config.cluster_id = Some(Ipv4Addr::new(192, 0, 2, 1));
        session.config.local_ipv6_nexthop = shape.local_v6.map(local_v6);
        let (stream, socket) = connected_stream_pair().await;
        session.test_install_stream(stream);
        session.test_set_export_local_addr(Some(IpAddr::V4(LOCALS[shape.local])));
        let mut negotiated = negotiated_session(asn, shape.extended_next_hop);
        negotiated
            .negotiated_families
            .push((Afi::Ipv6, Safi::Unicast));
        if shape.mode == Mode::AddPath {
            session.config.peer.add_path_send = true;
            negotiated
                .add_path_families
                .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Send);
        }
        session.negotiated = Some(Arc::new(negotiated));
        session.publish_export_profile();
        if shape.rs_control {
            self.send(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 0,
                rs_control_asn: Some(LOCAL_ASN),
            })
            .await;
        }
        self.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: session.export_encoder.clone(),
        })
        .await;
        let (outbound_tx, exports) = mpsc::channel(512);
        let mut up = peer_up(peer, kind, asn, outbound_tx, policy.clone());
        if let RibUpdate::PeerUp {
            per_client_best,
            add_path_send_families,
            ..
        } = &mut up
        {
            *per_client_best = shape.mode == Mode::PerClientBest;
            if shape.mode == Mode::AddPath {
                add_path_send_families.push(((Afi::Ipv6, Safi::Unicast), 4));
            }
        }
        self.send(up).await;
        Client {
            peer,
            session,
            socket,
            exports,
            view: BTreeMap::new(),
            masked: 0,
        }
    }

    async fn send(&self, update: RibUpdate) {
        self.tx.send(update).await.unwrap();
    }

    async fn source_up(&mut self, source: PeerId) {
        let (outbound_tx, outbound_rx) = mpsc::channel(16);
        let up = peer_up(source, Kind::Reflector, LOCAL_ASN, outbound_tx, deny_all());
        self.send(up).await;
        self.sources.push(outbound_rx);
    }

    async fn apply(&mut self, op: &Op) {
        match op {
            Op::Departure(peer) => {
                self.send(RibUpdate::PeerDown {
                    peer: *peer,
                    session_id: 0,
                })
                .await;
                self.source_up(*peer).await;
            }
            Op::Routes(Some(peer), announced, withdrawn) => {
                self.send(RibUpdate::RoutesReceived {
                    peer: *peer,
                    session_id: 0,
                    announced: announced.clone(),
                    withdrawn: withdrawn.iter().map(|&prefix| (prefix, 0)).collect(),
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await;
            }
            Op::Routes(None, announced, withdrawn) => {
                for route in announced {
                    let (reply, _response) = oneshot::channel();
                    self.send(RibUpdate::InjectRoute {
                        route: route.clone(),
                        reply,
                    })
                    .await;
                }
                for &prefix in withdrawn {
                    let (reply, _response) = oneshot::channel();
                    self.send(RibUpdate::WithdrawInjected {
                        prefix,
                        path_id: 0,
                        allow_missing: true,
                        owner: String::new(),
                        override_owner: true,
                        reply,
                    })
                    .await;
                }
            }
        }
    }

    async fn settle(&self) {
        for _ in 0..2 {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::QueryBestRoutes {
                deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                reply,
            })
            .await;
            response.await.unwrap();
        }
    }

    /// Stage the destination first when there are changes `before` the reload,
    /// so that they repair its inventory. Returns whether the shared path
    /// committed the cohort.
    async fn reload_shared(
        &mut self,
        peers: &[PeerId],
        policy: &PolicyChain,
        before: &[Op],
        during: &[Op],
    ) -> bool {
        let batch = (!before.is_empty()).then_some(std::num::NonZeroU64::MIN);
        if batch.is_some() {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::PrepareExportPolicyDestination {
                preparation: batch,
                peer: peers[0],
                export_policy: Some(policy.clone()),
                reply,
            })
            .await;
            let _ = response.await.unwrap();
        }
        for op in before {
            self.apply(op).await;
        }
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: batch.map(CohortPreparation::Initial),
            replacements: peers
                .iter()
                .map(|&peer| PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(policy.clone()),
                })
                .collect(),
            reply,
        })
        .await;
        for op in during {
            self.apply(op).await;
        }
        let committed = response.await.unwrap().unwrap() == ExportPolicyCohortOutcome::Committed;
        if !committed {
            self.reload_per_client(peers, policy).await;
        }
        if batch.is_some() {
            self.send(RibUpdate::DiscardPreparedExportPolicyDestination {
                peer: peers[0],
                export_policy: Some(policy.clone()),
                prepared_batch: batch,
            })
            .await;
        }
        committed
    }

    async fn reload_per_client(&mut self, peers: &[PeerId], policy: &PolicyChain) {
        for &peer in peers {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer,
                export_policy: Some(policy.clone()),
                reply,
            })
            .await;
            response.await.unwrap().unwrap();
        }
    }

    async fn advertised(&self, peer: PeerId) -> usize {
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::QueryAdvertisedCount { peer, reply })
            .await;
        response.await.unwrap()
    }
}

fn random_policy(rng: &mut Rng, tag: bool) -> PolicyChain {
    let mut entries = Vec::new();
    for _ in 0..rng.below(4) {
        let target = rng.prefix();
        let mut statement = next_hop_statement(NextHopAction::Self_, None, None);
        statement.prefix = Some(target);
        statement.modifications.set_next_hop = match rng.below(4) {
            0 => None,
            1 => Some(NextHopAction::Self_),
            _ => Some(NextHopAction::Specific(next_hop_for(rng, target))),
        };
        if rng.one_in(12) {
            statement.action = PolicyAction::Deny;
        }
        if tag && rng.one_in(6) {
            statement.modifications.communities_add.push(0xFDE8_0101);
        }
        entries.push(statement);
    }
    let mut rest = next_hop_statement(NextHopAction::Self_, None, None);
    if rng.one_in(2) {
        rest.modifications.set_next_hop = None;
    }
    entries.push(rest);
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

fn random_local_change(rng: &mut Rng) -> Op {
    let prefix = rng.prefix();
    if rng.one_in(3) {
        return Op::Routes(None, vec![], vec![prefix]);
    }
    let mut route = make_route(100);
    route.prefix = prefix;
    route.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    route.origin_type = RouteOrigin::Local;
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ];
    route.next_hop = match prefix {
        Prefix::V4(_) => {
            attributes.push(PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED));
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        Prefix::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    route.attributes = AttrSet::new(attributes);
    Op::Routes(None, vec![route], vec![])
}

fn random_change(rng: &mut Rng, kind: Kind, origins: &[PeerId], rows: usize, tags: bool) -> Op {
    let from = rng.below(origins.len() + 1);
    let Some(&peer) = origins.get(from) else {
        return random_local_change(rng);
    };
    let router_id = router_id(peer);
    // A member's own routes carry its class. The two sources are iBGP, except
    // for plain iBGP members, which hear no reflected route.
    let is_member = router_id.octets()[3] < 100;
    let origin_type = if (is_member && kind.ebgp()) || kind == Kind::Internal {
        RouteOrigin::Ebgp
    } else {
        RouteOrigin::Ibgp
    };
    let mut announced: Vec<Route> = Vec::new();
    let mut withdrawn = Vec::new();
    for _ in 0..rows {
        let prefix = rng.prefix();
        if withdrawn.contains(&prefix) || announced.iter().any(|route| route.prefix == prefix) {
            continue;
        }
        if rng.one_in(5) {
            withdrawn.push(prefix);
            continue;
        }
        let mut route = make_route(100);
        route.prefix = prefix;
        route.peer = peer;
        route.peer_router_id = router_id;
        route.origin_type = origin_type;
        route.next_hop = next_hop_for(rng, prefix);
        let path = vec![65009; 1 + rng.below(2)];
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(path)],
            }),
        ];
        if let IpAddr::V4(next_hop) = route.next_hop {
            attributes.push(PathAttribute::NextHop(next_hop));
        }
        attributes.push(PathAttribute::LocalPref(100));
        if tags && rng.one_in(6) {
            // RFC 7947 control form: do not announce to one member's ASN.
            let target = 65101 + u32::try_from(rng.below(3)).unwrap();
            attributes.push(PathAttribute::Communities(vec![target]));
        }
        route.attributes = AttrSet::new(attributes);
        announced.push(route);
    }
    Op::Routes(Some(peer), announced, withdrawn)
}

#[derive(Default, Debug)]
struct Tally {
    committed: usize,
    handed_back: usize,
    committed_under_churn: usize,
    masked: usize,
    all_silent: usize,
    part_silent: usize,
}

/// Compare both labs once their queues are empty. An `exact` step must match
/// in what it announced, not only in where it ended. Returns how many members
/// heard nothing.
async fn compare(shared: &mut Lab, slow: &mut Lab, exact: bool, context: &str) -> usize {
    shared.settle().await;
    slow.settle().await;
    let mut silent = 0;
    for index in 0..shared.clients.len() {
        let left = shared.clients[index].drain(exact).await;
        let right = slow.clients[index].drain(exact).await;
        if exact {
            assert_eq!(left.1, right.1, "{context}: member {index} withdrawals");
            for (prefix, route) in &left.0 {
                assert!(
                    right.0.contains_key(prefix),
                    "{context}: member {index} heard {prefix} {route:?} without need"
                );
            }
        }
        silent += usize::from(left.0.is_empty() && left.1.is_empty());
        let client = &shared.clients[index];
        assert_eq!(
            client.view, slow.clients[index].view,
            "{context}: member {index} final routes"
        );
        assert_eq!(
            shared.advertised(client.peer).await,
            client.view.len(),
            "{context}: member {index} advertised count"
        );
    }
    silent
}

async fn run_seed(seed: u64, tally: &mut Tally) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let kind = [
        Kind::Reflector,
        Kind::Reflector,
        Kind::Internal,
        Kind::External,
        Kind::RouteServer,
    ][rng.below(5)];
    let rs_control = kind == Kind::RouteServer && rng.one_in(2);
    let spread = 1 + rng.below(3);
    let mixed_encoding = rng.one_in(3);
    let without_v6 = kind != Kind::External && seed.is_multiple_of(3);
    let shapes: Vec<_> = (0..2 + rng.below(4))
        .map(|index| MemberShape {
            local: rng.below(spread),
            local_v6: (!without_v6 || index % 2 == 0).then(|| rng.below(spread)),
            extended_next_hop: mixed_encoding && rng.one_in(2),
            rs_control: rs_control && rng.one_in(2),
            mode: Mode::Shared,
        })
        .collect();
    let sources = [200, 201].map(|host| PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, host)));
    let mut origins = sources.to_vec();
    if kind != Kind::Internal {
        origins.extend((0..shapes.len()).map(member));
    }
    let tag = rng.one_in(3);
    let policy = random_policy(&mut rng, tag);
    let mut shared = Lab::start(kind, &shapes, &sources, &policy).await;
    let mut slow = Lab::start(kind, &shapes, &sources, &policy).await;
    for _ in 0..4 {
        let op = random_change(&mut rng, kind, &origins, 8, rs_control);
        shared.apply(&op).await;
        slow.apply(&op).await;
    }
    let context = format!("seed {seed} {kind:?} {shapes:?}");
    compare(&mut shared, &mut slow, false, &context).await;
    for round in 0..4 {
        let policy = random_policy(&mut rng, tag);
        let mut peers: Vec<_> = (0..shapes.len()).map(member).collect();
        if rng.one_in(4) {
            peers.truncate(1 + rng.below(shapes.len()));
        }
        let [before, during] = [2, 2].map(|odds| {
            let mut ops = Vec::new();
            if rng.one_in(odds) {
                for _ in 0..=rng.below(4) {
                    ops.push(if rng.one_in(6) {
                        Op::Departure(sources[rng.below(2)])
                    } else {
                        let rows = 1 + rng.below(4);
                        random_change(&mut rng, kind, &origins, rows, rs_control)
                    });
                }
            }
            ops
        });
        let committed = shared
            .reload_shared(&peers, &policy, &before, &during)
            .await;
        let context = format!(
            "{context} round {round} committed {committed} {policy:?} {before:?} {during:?}"
        );
        for op in &before {
            slow.apply(op).await;
        }
        slow.reload_per_client(&peers, &policy).await;
        for op in &during {
            slow.apply(op).await;
        }
        // The shared path must repeat no unchanged route.
        let quiet = before.is_empty() && during.is_empty();
        let silent = compare(&mut shared, &mut slow, quiet && committed, &context).await;
        tally.committed += usize::from(committed);
        tally.handed_back += usize::from(!committed);
        tally.committed_under_churn += usize::from(committed && !quiet);
        if committed && quiet && peers.len() == shapes.len() {
            tally.all_silent += usize::from(silent == shapes.len());
            tally.part_silent += usize::from(silent > 0 && silent < shapes.len());
        }
        // The next change is staged against the rows the reload recorded.
        let op = random_change(&mut rng, kind, &origins, 5, rs_control);
        shared.apply(&op).await;
        slow.apply(&op).await;
        let context = format!("{context} then {op:?}");
        compare(&mut shared, &mut slow, true, &context).await;
    }
    tally.masked += shared
        .clients
        .iter()
        .map(|client| client.masked)
        .sum::<usize>();
    shared.manager.abort();
    slow.manager.abort();
}

/// Next-hop self withdraws a learned IPv6 route from the member without an
/// IPv6 address only, and a reload that drops the action or supplies an
/// address sends it again.
#[tokio::test]
async fn ipv6_next_hop_self_withholds_only_the_member_without_an_address() {
    let chain = |action| {
        let mut statement = next_hop_statement(NextHopAction::Self_, None, None);
        statement.modifications.set_next_hop = action;
        PolicyChain::new(vec![Policy {
            entries: vec![statement],
            default_action: PolicyAction::Deny,
        }])
    };
    let (keep, to_self) = (chain(None), chain(Some(NextHopAction::Self_)));
    let source = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 200));
    let received = IpAddr::V6(local_v6(9));
    let shape = |local_v6| MemberShape {
        local: 0,
        local_v6,
        extended_next_hop: false,
        rs_control: false,
        mode: Mode::Shared,
    };
    for kind in [Kind::Reflector, Kind::RouteServer] {
        // Three members share a group; only the first has no address.
        let shapes = [shape(None), shape(Some(1)), shape(Some(1))];
        let mut lab = Lab::start(kind, &shapes, &[source], &keep).await;
        let mut route = make_v6_unicast_route(local_v6(9));
        route.prefix = prefix(1);
        route.peer = source;
        route.origin_type = RouteOrigin::Ibgp;
        lab.apply(&Op::Routes(Some(source), vec![route], vec![]))
            .await;
        let own = Some(IpAddr::V6(local_v6(1)));
        let peers = [0, 1, 2].map(member);
        let check = async |lab: &mut Lab, step: &str, expected: [Option<IpAddr>; 3]| {
            lab.settle().await;
            for (index, expected) in expected.into_iter().enumerate() {
                lab.clients[index].drain(true).await;
                let client = &lab.clients[index];
                let hop = client.view.get(&prefix(1)).map(|(_, mp)| mp.unwrap().0);
                assert_eq!(hop, expected, "{kind:?} {step} member {index}");
                assert_eq!(
                    lab.advertised(client.peer).await,
                    usize::from(expected.is_some()),
                    "{kind:?} {step} member {index} advertised"
                );
            }
        };
        check(&mut lab, "keep", [Some(received); 3]).await;
        lab.reload_shared(&peers, &to_self, &[], &[]).await;
        check(&mut lab, "self", [None, own, own]).await;
        lab.reload_shared(&peers, &keep, &[], &[]).await;
        check(&mut lab, "keep again", [Some(received); 3]).await;
        lab.reload_shared(&peers, &to_self, &[], &[]).await;
        check(&mut lab, "self again", [None, own, own]).await;
        // What a live `local_ipv6_nexthop` edit does.
        lab.clients[0].session.config.local_ipv6_nexthop = Some(local_v6(1));
        lab.clients[0].session.publish_export_profile();
        let (reply, response) = oneshot::channel();
        lab.send(RibUpdate::RefreshPeerOutbound {
            peer: member(0),
            reply,
            done: None,
        })
        .await;
        response.await.unwrap().unwrap();
        check(&mut lab, "address", [own; 3]).await;
        lab.manager.abort();
    }
}

/// `RELOAD_SEEDS=first:count` widens the search.
#[tokio::test]
async fn random_next_hop_reloads_match_the_per_client_path() {
    let (first, count) = std::env::var("RELOAD_SEEDS").map_or((1, 30), |range| {
        let (first, count) = range.split_once(':').expect("first:count");
        (first.parse::<u64>().unwrap(), count.parse::<u64>().unwrap())
    });
    let mut tally = Tally::default();
    for seed in first..first + count {
        run_seed(seed, &mut tally).await;
    }
    eprintln!("{tally:?}");
    assert!(tally.committed_under_churn > 0 && tally.masked > 0);
    assert!(tally.all_silent > 0 && tally.part_silent > 0);
}
