//! Clean export-policy next-hop reloads push real RIB envelopes through real
//! session export profiles onto loopback sockets. Each member's decoded wire
//! updates are compared with the per-client slow path.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

use rustbgpd_policy::NextHopAction;
use rustbgpd_rib::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};

const CLUSTER_ID: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const LOCAL_ASN: u32 = 65001;
const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 200);
const RECEIVED: u8 = 4;

fn member_addr(index: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, 2 + index)
}

fn deny_policy() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])
}

fn next_hop_policy(action: Option<NextHopAction>) -> PolicyChain {
    let mut statement = next_hop_statement(NextHopAction::Self_, None, None);
    statement.modifications.set_next_hop = action;
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

fn local_route(prefix: u8) -> Route {
    let mut route = make_route(100);
    route.prefix = Prefix::V4(v4_prefix(prefix));
    route.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    route.origin_type = rustbgpd_rib::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route.next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
    ]);
    route
}

fn received_route(peer: PeerId, router_id: Ipv4Addr, prefix: u8, next_hop: Ipv4Addr) -> Route {
    let mut route = make_route(100);
    route.prefix = Prefix::V4(v4_prefix(prefix));
    route.peer = peer;
    route.peer_router_id = router_id;
    route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
    route.next_hop = IpAddr::V4(next_hop);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65009])],
        }),
        PathAttribute::NextHop(next_hop),
        PathAttribute::LocalPref(100),
    ]);
    route
}

fn next_hop(attributes: &[PathAttribute]) -> Ipv4Addr {
    attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::NextHop(next_hop) => Some(*next_hop),
            _ => None,
        })
        .expect("announced route carries NEXT_HOP")
}

fn replacements(peers: &[PeerId], policy: &PolicyChain) -> Vec<PeerExportPolicyReplacement> {
    peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect()
}

async fn query_group(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> String {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
        .await
        .unwrap();
    response.await.unwrap()
}

async fn settle(tx: &mpsc::Sender<RibUpdate>) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap();
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Delta {
    announce: BTreeMap<Ipv4Prefix, Vec<PathAttribute>>,
    // Compare bytes per NLRI, independent of packing and iteration order.
    wire_attributes: BTreeMap<Ipv4Prefix, Bytes>,
    withdraw: BTreeSet<Ipv4Prefix>,
}

type MemberDelta = (Delta, usize);

#[derive(Clone, Copy)]
enum Reload {
    Clean,
    PerClient,
}

struct Member {
    peer: PeerId,
    session: PeerSession,
    socket: TcpStream,
    exports: mpsc::Receiver<OutboundRouteUpdate>,
}

impl Member {
    async fn register(
        tx: &mpsc::Sender<RibUpdate>,
        peer_ip: Ipv4Addr,
        local: Ipv4Addr,
        policy: PolicyChain,
    ) -> Self {
        let (mut session, _) = make_test_session_with_rib(LOCAL_ASN, LOCAL_ASN);
        session.rib_tx = tx.clone();
        session.peer_ip = IpAddr::V4(peer_ip);
        session.config.route_reflector_client = true;
        session.config.cluster_id = Some(CLUSTER_ID);
        let (client, socket) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.test_set_export_local_addr(Some(IpAddr::V4(local)));
        session.negotiated = Some(Arc::new(negotiated_session(LOCAL_ASN, false)));
        session.publish_export_profile();
        let peer = PeerId::from_ipv4(peer_ip);
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: session.export_encoder.clone(),
        })
        .await
        .unwrap();
        let (outbound_tx, exports) = mpsc::channel(16);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: LOCAL_ASN,
            peer_router_id: peer_ip,
            outbound_tx,
            export_policy: Some(policy),
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        Self {
            peer,
            session,
            socket,
            exports,
        }
    }

    async fn read_delta(&mut self) -> MemberDelta {
        let mut envelopes = 0;
        while let Ok(envelope) = self.exports.try_recv() {
            envelopes += 1;
            self.session.test_drain_outbound(envelope).await;
        }
        self.session.enqueue_bulk(&Message::Keepalive).unwrap();
        let mut delta = Delta::default();
        loop {
            let message = tokio::time::timeout(
                Duration::from_secs(5),
                read_single_bgp_message(&mut self.socket),
            )
            .await
            .expect("wire read timed out");
            match message {
                Message::Keepalive => return (delta, envelopes),
                Message::Update(update) => {
                    let parsed = update.parse(true, false, &[]).unwrap();
                    if parsed.announced.is_empty() && parsed.withdrawn.is_empty() {
                        continue;
                    }
                    for row in parsed.withdrawn {
                        assert_eq!(row.path_id, 0);
                        assert!(
                            delta.withdraw.insert(row.prefix),
                            "duplicate withdrawal of {:?}",
                            row.prefix
                        );
                    }
                    for row in parsed.announced {
                        assert_eq!(row.path_id, 0);
                        let prefix = row.prefix;
                        delta
                            .wire_attributes
                            .insert(prefix, update.path_attributes.clone());
                        assert!(
                            delta
                                .announce
                                .insert(prefix, parsed.attributes.clone())
                                .is_none(),
                            "duplicate or unchanged-row announcement of {prefix:?}"
                        );
                    }
                }
                other => panic!("unexpected message on established stream: {other:?}"),
            }
        }
    }
}

struct Harness {
    tx: mpsc::Sender<RibUpdate>,
    manager: tokio::task::JoinHandle<()>,
    members: Vec<Member>,
    sources: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

impl Harness {
    async fn start(local_addrs: &[Ipv4Addr]) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager = tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, query_rx, None, Some(CLUSTER_ID), BgpMetrics::new())
                .run(),
        );
        let mut members = Vec::new();
        for (index, &local) in local_addrs.iter().enumerate() {
            let addr = member_addr(u8::try_from(index).unwrap());
            members.push(Member::register(&tx, addr, local, next_hop_policy(None)).await);
        }
        let harness = Self {
            tx,
            manager,
            members,
            sources: Vec::new(),
        };
        harness.assert_one_group().await;
        harness
    }

    async fn assert_one_group(&self) {
        let mut shared = None;
        for member in &self.members {
            let group = query_group(&self.tx, member.peer).await;
            assert!(
                group.starts_with("group:"),
                "expected a shared group: {group}"
            );
            match &shared {
                Some(expected) => assert_eq!(expected, &group, "members split across groups"),
                None => shared = Some(group),
            }
        }
    }

    async fn add_source(&mut self, addr: Ipv4Addr) -> PeerId {
        let peer = PeerId::from_ipv4(addr);
        let (outbound_tx, outbound_rx) = mpsc::channel(16);
        self.tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: LOCAL_ASN,
                peer_router_id: addr,
                outbound_tx,
                export_policy: Some(deny_policy()),
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
        self.sources.push(outbound_rx);
        peer
    }

    async fn announce(&self, peer: PeerId, announced: Vec<Route>) {
        self.tx
            .send(RibUpdate::RoutesReceived {
                peer,
                session_id: 0,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
    }

    async fn inject(&self, route: Route) {
        let (reply, response) = oneshot::channel();
        self.tx
            .send(RibUpdate::InjectRoute { route, reply })
            .await
            .unwrap();
        response.await.unwrap().unwrap();
    }

    async fn deltas(&mut self) -> Vec<MemberDelta> {
        let mut deltas = Vec::with_capacity(self.members.len());
        for member in &mut self.members {
            deltas.push(member.read_delta().await);
        }
        deltas
    }

    async fn reload_clean(&mut self, action: Option<NextHopAction>) -> ExportPolicyCohortOutcome {
        let peers: Vec<_> = self.members.iter().map(|member| member.peer).collect();
        let policy = next_hop_policy(action);
        let (reply, response) = oneshot::channel();
        self.tx
            .send(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: replacements(&peers, &policy),
                reply,
            })
            .await
            .unwrap();
        response.await.unwrap().unwrap()
    }

    async fn reload_per_client(&mut self, action: Option<NextHopAction>) {
        let policy = next_hop_policy(action);
        let peers: Vec<_> = self.members.iter().map(|member| member.peer).collect();
        for peer in peers {
            let (reply, response) = oneshot::channel();
            self.tx
                .send(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer,
                    export_policy: Some(policy.clone()),
                    reply,
                })
                .await
                .unwrap();
            response.await.unwrap().unwrap();
        }
    }

    async fn reload_authoritative(&mut self, action: Option<NextHopAction>) {
        let peers: Vec<_> = self.members.iter().map(|member| member.peer).collect();
        let policy = next_hop_policy(action);
        let build = || replacements(&peers, &policy);
        let (reply, response) = oneshot::channel();
        self.tx
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: build(),
                reply,
            })
            .await
            .unwrap();
        let (mut pending, mut cost) = (response.await.unwrap().unwrap(), None);
        while !pending.is_empty() {
            let sent: Vec<_> = build()
                .into_iter()
                .filter(|replacement| pending.contains(&replacement.peer))
                .collect();
            let (reply, response) = oneshot::channel();
            self.tx
                .send(RibUpdate::ApplyPacedExportPolicies {
                    replacements: sent,
                    cost,
                    reply,
                })
                .await
                .unwrap();
            let outcome = response.await.unwrap().unwrap();
            assert!(outcome.applied >= 1, "every paced command makes progress");
            (pending, cost) = (outcome.pending, outcome.cost);
        }
    }

    async fn reload_committed(
        &mut self,
        how: Reload,
        action: Option<NextHopAction>,
    ) -> Vec<MemberDelta> {
        match how {
            Reload::Clean => assert_eq!(
                self.reload_clean(action).await,
                ExportPolicyCohortOutcome::Committed
            ),
            Reload::PerClient => self.reload_per_client(action).await,
        }
        self.deltas().await
    }

    async fn stop(self) {
        self.manager.abort();
        let _ = self.manager.await;
    }
}

fn assert_same_wire(grouped: &[MemberDelta], slow: &[MemberDelta]) {
    assert_eq!(grouped.len(), slow.len());
    for (index, ((grouped, _), (slow, _))) in grouped.iter().zip(slow).enumerate() {
        assert_eq!(grouped, slow, "member {index} wire differs from slow path");
    }
}

fn assert_no_delta(captured: &MemberDelta) {
    assert_eq!(captured.0, Delta::default());
    assert_eq!(captured.1, 0, "no envelope for an empty effective delta");
}

async fn rr_received_run(how: Reload) -> (Vec<MemberDelta>, Vec<MemberDelta>) {
    let local = Ipv4Addr::new(192, 0, 2, 10);
    let mut h = Harness::start(&[local, local]).await;
    let source = h.add_source(SOURCE).await;
    let routes = (1..=RECEIVED)
        .map(|n| received_route(source, SOURCE, n, SOURCE))
        .collect();
    h.announce(source, routes).await;
    h.inject(local_route(0)).await;
    settle(&h.tx).await;
    let initial = h.deltas().await;
    for (delta, _) in &initial {
        assert_eq!(delta.announce.len(), usize::from(RECEIVED) + 1);
        assert!(delta.announce.contains_key(&v4_prefix(0)));
    }
    let forward = h.reload_committed(how, Some(NextHopAction::Self_)).await;
    let reverse = h.reload_committed(how, None).await;
    h.stop().await;
    (forward, reverse)
}

#[tokio::test]
async fn rr_group_action_reload_matches_slow_path_forward_and_reverse() {
    let local = Ipv4Addr::new(192, 0, 2, 10);
    let (grouped_forward, grouped_reverse) = rr_received_run(Reload::Clean).await;
    let (slow_forward, slow_reverse) = rr_received_run(Reload::PerClient).await;
    assert_same_wire(&grouped_forward, &slow_forward);
    assert_same_wire(&grouped_reverse, &slow_reverse);
    let received: Vec<_> = (1..=RECEIVED).map(v4_prefix).collect();
    for (delta, envelopes) in &grouped_forward {
        assert!(*envelopes > 0);
        assert_eq!(delta.announce.keys().copied().collect::<Vec<_>>(), received);
        assert!(delta.withdraw.is_empty());
        assert!(
            delta
                .announce
                .values()
                .all(|attrs| next_hop(attrs) == local),
            "received routes switch to this member's local next hop"
        );
    }
    for (delta, envelopes) in &grouped_reverse {
        assert!(*envelopes > 0);
        assert_eq!(delta.announce.keys().copied().collect::<Vec<_>>(), received);
        assert!(delta.withdraw.is_empty());
        assert!(
            delta
                .announce
                .values()
                .all(|attrs| next_hop(attrs) == SOURCE),
            "reverse restores the received next hop"
        );
    }
}

async fn rr_mostly_silent_run(how: Reload) -> (Vec<MemberDelta>, Vec<MemberDelta>) {
    let local = Ipv4Addr::new(192, 0, 2, 30);
    let mut h = Harness::start(&[local, local]).await;
    let source = h.add_source(SOURCE).await;
    let mut routes = Vec::new();
    for n in 1..=RECEIVED {
        let next_hop = if n == RECEIVED { SOURCE } else { local };
        routes.push(received_route(source, SOURCE, n, next_hop));
    }
    h.announce(source, routes).await;
    h.inject(local_route(0)).await;
    settle(&h.tx).await;
    let initial = h.deltas().await;
    for (delta, _) in &initial {
        assert_eq!(delta.announce.len(), usize::from(RECEIVED) + 1);
        assert!(delta.announce.contains_key(&v4_prefix(0)));
    }
    let forward = h.reload_committed(how, Some(NextHopAction::Self_)).await;
    let reverse = h.reload_committed(how, None).await;
    h.stop().await;
    (forward, reverse)
}

#[tokio::test]
async fn rr_group_mostly_silent_mask_sends_only_changed_rows() {
    let local = Ipv4Addr::new(192, 0, 2, 30);
    let changed = v4_prefix(RECEIVED);
    let (grouped_forward, grouped_reverse) = rr_mostly_silent_run(Reload::Clean).await;
    let (slow_forward, slow_reverse) = rr_mostly_silent_run(Reload::PerClient).await;
    assert_same_wire(&grouped_forward, &slow_forward);
    assert_same_wire(&grouped_reverse, &slow_reverse);
    for (delta, envelopes) in &grouped_forward {
        assert!(*envelopes > 0);
        assert_eq!(
            delta.announce.keys().copied().collect::<Vec<_>>(),
            [changed]
        );
        assert_eq!(next_hop(&delta.announce[&changed]), local);
        assert!(delta.withdraw.is_empty());
    }
    for (delta, envelopes) in &grouped_reverse {
        assert!(*envelopes > 0);
        assert_eq!(
            delta.announce.keys().copied().collect::<Vec<_>>(),
            [changed]
        );
        assert_eq!(next_hop(&delta.announce[&changed]), SOURCE);
        assert!(delta.withdraw.is_empty());
    }
}

async fn rr_own_source_run(how: Reload) -> (Vec<MemberDelta>, Vec<MemberDelta>) {
    let local = Ipv4Addr::new(192, 0, 2, 40);
    let mut h = Harness::start(&[local, local]).await;
    let source_addr = member_addr(0);
    let source = h.members[0].peer;
    let routes = (1..=2)
        .map(|n| received_route(source, source_addr, n, source_addr))
        .collect();
    h.announce(source, routes).await;
    h.inject(local_route(0)).await;
    settle(&h.tx).await;
    let initial = h.deltas().await;
    assert_eq!(
        initial[0].0.announce.keys().copied().collect::<Vec<_>>(),
        [v4_prefix(0)]
    );
    assert_eq!(initial[1].0.announce.len(), 3);
    let forward = h.reload_committed(how, Some(NextHopAction::Self_)).await;
    let reverse = h.reload_committed(how, None).await;
    h.stop().await;
    (forward, reverse)
}

#[tokio::test]
async fn rr_group_own_source_only_needed_rows_gets_no_envelope() {
    let local = Ipv4Addr::new(192, 0, 2, 40);
    let source_addr = member_addr(0);
    let received: Vec<_> = (1..=2).map(v4_prefix).collect();
    let (grouped_forward, grouped_reverse) = rr_own_source_run(Reload::Clean).await;
    let (slow_forward, slow_reverse) = rr_own_source_run(Reload::PerClient).await;
    assert_same_wire(&grouped_forward, &slow_forward);
    assert_same_wire(&grouped_reverse, &slow_reverse);
    assert_no_delta(&grouped_forward[0]);
    assert_no_delta(&grouped_reverse[0]);
    for (delta, envelopes) in [&grouped_forward[1], &grouped_reverse[1]] {
        assert!(*envelopes > 0);
        assert_eq!(delta.announce.keys().copied().collect::<Vec<_>>(), received);
        assert!(delta.withdraw.is_empty());
    }
    assert!(
        grouped_forward[1]
            .0
            .announce
            .values()
            .all(|attrs| next_hop(attrs) == local)
    );
    assert!(
        grouped_reverse[1]
            .0
            .announce
            .values()
            .all(|attrs| next_hop(attrs) == source_addr)
    );
}

async fn rr_distinct_local_run(how: Reload) -> (Vec<MemberDelta>, Vec<MemberDelta>) {
    let local_a = Ipv4Addr::new(192, 0, 2, 50);
    let local_b = Ipv4Addr::new(192, 0, 2, 51);
    let mut h = Harness::start(&[local_a, local_b]).await;
    let source = h.add_source(SOURCE).await;
    h.announce(source, vec![received_route(source, SOURCE, 1, local_a)])
        .await;
    settle(&h.tx).await;
    let initial = h.deltas().await;
    assert!(initial.iter().all(|(delta, _)| delta.announce.len() == 1
        && next_hop(&delta.announce[&v4_prefix(1)]) == local_a));
    let forward = h.reload_committed(how, Some(NextHopAction::Self_)).await;
    let reverse = h.reload_committed(how, None).await;
    h.stop().await;
    (forward, reverse)
}

#[tokio::test]
async fn rr_group_distinct_local_addresses_skip_silent_member() {
    let local_a = Ipv4Addr::new(192, 0, 2, 50);
    let local_b = Ipv4Addr::new(192, 0, 2, 51);
    let prefix = v4_prefix(1);
    let (grouped_forward, grouped_reverse) = rr_distinct_local_run(Reload::Clean).await;
    let (slow_forward, slow_reverse) = rr_distinct_local_run(Reload::PerClient).await;
    assert_same_wire(&grouped_forward, &slow_forward);
    assert_same_wire(&grouped_reverse, &slow_reverse);
    assert_no_delta(&grouped_forward[0]);
    assert_no_delta(&grouped_reverse[0]);
    assert_eq!(
        grouped_forward[1]
            .0
            .announce
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [prefix]
    );
    assert!(grouped_forward[1].1 > 0);
    assert_eq!(next_hop(&grouped_forward[1].0.announce[&prefix]), local_b);
    assert_eq!(
        grouped_reverse[1]
            .0
            .announce
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [prefix]
    );
    assert!(grouped_reverse[1].1 > 0);
    assert_eq!(next_hop(&grouped_reverse[1].0.announce[&prefix]), local_a);
}

async fn rr_conflicting_run(fallback: bool) -> (Vec<MemberDelta>, Vec<MemberDelta>) {
    let local_a = Ipv4Addr::new(192, 0, 2, 60);
    let local_b = Ipv4Addr::new(192, 0, 2, 61);
    let mut h = Harness::start(&[local_a, local_b]).await;
    let source = h.add_source(SOURCE).await;
    h.announce(
        source,
        vec![
            received_route(source, SOURCE, 1, local_a),
            received_route(source, SOURCE, 2, local_b),
        ],
    )
    .await;
    settle(&h.tx).await;
    let initial = h.deltas().await;
    assert!(initial.iter().all(|(delta, _)| delta.announce.len() == 2));
    let mut phases = Vec::new();
    for action in [Some(NextHopAction::Self_), None] {
        let deltas = if fallback {
            assert_eq!(
                h.reload_clean(action.clone()).await,
                ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                    prepared_batch: None
                },
                "conflicting mixed masks must hand back before commit"
            );
            let blocked = h.deltas().await;
            for delta in &blocked {
                assert_no_delta(delta);
            }
            h.reload_authoritative(action).await;
            h.deltas().await
        } else {
            h.reload_committed(Reload::PerClient, action).await
        };
        phases.push(deltas);
    }
    h.stop().await;
    let reverse = phases.pop().unwrap();
    let forward = phases.pop().unwrap();
    (forward, reverse)
}

#[tokio::test]
async fn rr_group_conflicting_mixed_masks_fall_back_before_commit() {
    let local_a = Ipv4Addr::new(192, 0, 2, 60);
    let local_b = Ipv4Addr::new(192, 0, 2, 61);
    let (grouped_forward, grouped_reverse) = rr_conflicting_run(true).await;
    let (slow_forward, slow_reverse) = rr_conflicting_run(false).await;
    assert_same_wire(&grouped_forward, &slow_forward);
    assert_same_wire(&grouped_reverse, &slow_reverse);
    assert_eq!(
        grouped_forward[0]
            .0
            .announce
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [v4_prefix(2)]
    );
    assert_eq!(
        next_hop(&grouped_forward[0].0.announce[&v4_prefix(2)]),
        local_a
    );
    assert_eq!(
        grouped_forward[1]
            .0
            .announce
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [v4_prefix(1)]
    );
    assert_eq!(
        next_hop(&grouped_forward[1].0.announce[&v4_prefix(1)]),
        local_b
    );
    assert_eq!(
        grouped_reverse[0]
            .0
            .announce
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [v4_prefix(2)]
    );
    assert_eq!(
        next_hop(&grouped_reverse[0].0.announce[&v4_prefix(2)]),
        local_b
    );
    assert_eq!(
        grouped_reverse[1]
            .0
            .announce
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [v4_prefix(1)]
    );
    assert_eq!(
        next_hop(&grouped_reverse[1].0.announce[&v4_prefix(1)]),
        local_a
    );
}
