//! Random histories of per-client-best clients with export policies.
//!
//! One real actor builds and sends every table in small pages. Between its
//! turns, routes of every rank come and go, sources and clients flap, a
//! client asks for its table again, its policy changes alone or with the
//! others, a data set that a policy reads changes, a policy fails for some
//! routes, and a selection hold ends. Some clients can't be sent each fifth
//! prefix. A client never gets a route that its first policy denies, nor
//! End-of-RIB before a route that did not change. Once all is quiet, the
//! table of each client's group, with its winners, runners-up, fallback lists
//! and denied paths, the routes the client holds and those that count as
//! refused must equal those of a RIB that gets the final routes and builds
//! each table in one step.
//!
//! `PCB_POLICY_SEEDS=FIRST..END` selects the histories.
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use rustbgpd_policy::datasets::DatasetHandle;
use rustbgpd_policy::{NextHopAction, Policy, PolicyAction, PolicyChain};
use rustbgpd_wire::BgpRole;

use super::*;
use crate::manager::helpers::prefix_family;
use crate::manager::tests::cursor_presize::{prefix_dataset, rpol_chain};
use crate::manager::tests::exportability::refuse_prefixes;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::manager::tests::local_route_export::allowed_dataset_chain;
use crate::manager::tests::retained_policy_rejection_keys;
use crate::manager::tests::update_groups::deny_statement;
use crate::update::PeerExportPolicyReplacement;

const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
/// The clients send routes too, on their own sessions.
const SOURCES: [Ipv4Addr; 5] = [
    SOURCE,
    OTHER,
    THIRD,
    Ipv4Addr::new(198, 51, 100, 1),
    Ipv4Addr::new(198, 51, 100, 2),
];
const FIRST_CLIENT: usize = 3;
const RS_ASN: u32 = 65_000;
const KEYS: u16 = 20;
/// Paths of the one crowded prefix: more than a build ranks in a turn.
const CROWD: u32 = 150;
/// The peer that a selection hold waits for.
const WAITER: PeerId = PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 9));
const TICK: Duration = Duration::from_millis(1010);

type Wire = BTreeMap<Prefix, String>;
type Reply = oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>;

struct Rng(u64);

impl Rng {
    /// splitmix64.
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % bound as u64).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn key(&mut self) -> Prefix {
        prefixes(u16::try_from(self.below(usize::from(KEYS))).unwrap())[self.below(2)]
    }
}

fn client_asn(client: usize) -> u32 {
    64_601 + u32::try_from(client).unwrap()
}

/// The policies, and the data set that one of them reads.
struct Policies {
    chains: [Option<PolicyChain>; POLICIES],
    listed: Arc<DatasetHandle>,
}

const POLICIES: usize = 6;
const READS_LISTED: usize = 2;

impl Policies {
    fn new() -> Self {
        let any = |edit: &dyn Fn(&mut rustbgpd_policy::PolicyStatement)| {
            let mut entry = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            entry.prefix = None;
            edit(&mut entry);
            entry
        };
        let chain = |entries| {
            Some(PolicyChain::new(vec![Policy {
                entries,
                default_action: PolicyAction::Permit,
            }]))
        };
        // The first strips a control tag, so the route a client gets does not
        // show it any more. The second changes the next hop.
        let strip = any(&|entry| {
            entry.action = PolicyAction::Permit;
            entry.modifications.communities_add.push(0xfde9_0007);
            entry.modifications.communities_remove.push(client_asn(0));
        });
        let next_hop = any(&|entry| {
            entry.action = PolicyAction::Permit;
            entry.modifications.set_next_hop = Some(NextHopAction::Specific(IpAddr::V4(OTHER)));
        });
        let (reads_listed, listed) = allowed_dataset_chain(
            "policy p { term t { if route.prefix in allowed { reject } accept } }",
            false,
        );
        listed.refresh(prefix_dataset([]));
        Self {
            chains: [
                None,
                chain(vec![any(&|e| e.match_local_pref_ge = Some(250)), strip]),
                Some(reads_listed),
                chain(vec![any(&|e| e.match_local_pref_le = Some(150)), next_hop]),
                chain(vec![]),
                // Fails for a route whose path has no origin AS.
                Some(rpol_chain(
                    "policy p { term t { if route.local-pref >= 350 { reject } } term u { set med route.origin-as; accept } }",
                    &rustbgpd_policy::datasets::DatasetBindings::new(),
                )),
            ],
            listed,
        }
    }

    fn get(&self, policy: usize) -> Option<PolicyChain> {
        self.chains[policy].as_ref().map(PolicyChain::share)
    }
}

#[derive(Clone, Copy)]
struct Client {
    policy: usize,
    role: Option<BgpRole>,
    session: u64,
    control: bool,
    refuses: bool,
    up: bool,
}

type Paths = BTreeMap<(usize, Prefix, u32), Route>;

struct Receiver {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    wire: Wire,
    ends: HashMap<(Afi, Safi), usize>,
    /// What the client held at the first End-of-RIB of each family.
    first_table: HashMap<(Afi, Safi), BTreeSet<Prefix>>,
    /// The policy it came up with, until an event can change that.
    denied: Option<fn(u32) -> bool>,
}

impl Receiver {
    fn new(capacity: usize) -> (mpsc::Sender<OutboundRouteUpdate>, Self) {
        let (tx, rx) = mpsc::channel(capacity);
        let receiver = Self {
            rx,
            wire: Wire::new(),
            ends: HashMap::new(),
            first_table: HashMap::new(),
            denied: None,
        };
        (tx, receiver)
    }

    fn read(&mut self) {
        while let Ok(update) = self.rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                self.wire.remove(prefix);
            }
            for (i, row) in update.announce.iter().enumerate() {
                if update.announces(i) && update.announce_source_exclusion != Some(row.peer) {
                    let denied = self.denied.is_some_and(|denied| denied(row.local_pref()));
                    assert!(!denied, "the policy denies {row:?}");
                    let next_hop = update.next_hop_override.get(i).cloned().flatten();
                    let row_text = format!(
                        "{:?}",
                        (
                            row.peer,
                            row.next_hop,
                            next_hop,
                            row.path_id,
                            &*row.attributes
                        )
                    );
                    self.wire.insert(row.prefix, row_text);
                }
            }
            for family in update.end_of_rib {
                *self.ends.entry(family).or_default() += 1;
                let held = self.wire.keys().copied();
                let held = held.filter(|prefix| prefix_family(prefix) == family);
                self.first_table
                    .entry(family)
                    .or_insert_with(|| held.collect());
            }
        }
    }
}

fn session_messages(
    index: usize,
    client: Client,
    policies: &Policies,
    out: mpsc::Sender<OutboundRouteUpdate>,
) -> [RibUpdate; 4] {
    let peer = peer_v4(SOURCES[FIRST_CLIENT + index]);
    let mut up = test_peer_up(peer, client.session, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = client_asn(index);
    *per_client_best = true;
    *sendable_families = DUAL.to_vec();
    *export_policy = policies.get(client.policy);
    let control = RibUpdate::SetPeerRsControl {
        peer,
        session_id: client.session,
        rs_control_asn: client.control.then_some(RS_ASN),
    };
    let role = RibUpdate::SetPeerExportContext {
        peer,
        session_id: client.session,
        local_role: client.role,
    };
    let refused = (0..KEYS).filter(|n| client.refuses && n % 5 == 2);
    let encoder = refuse_prefixes(peer, client.session, refused.flat_map(prefixes));
    [control, role, encoder, up]
}

fn withdrawal(peer: PeerId, session: u64, keys: Vec<(Prefix, u32)>) -> RibUpdate {
    let mut update = test_session_routes_received(peer, session, vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    *withdrawn = keys;
    update
}

/// The RIB under test, driven one poll at a time.
struct Run {
    seed: u64,
    actor: Pin<Box<dyn Future<Output = RibManager>>>,
    tx: Option<mpsc::Sender<RibUpdate>>,
    policies: Policies,
    rng: Rng,
    clients: [Client; 2],
    receivers: Vec<Receiver>,
    /// Sessions of the plain sources, none while they are down.
    sessions: [Option<u64>; FIRST_CLIENT],
    paths: Paths,
    listed: Vec<Prefix>,
    /// A policy change whose answer names the clients still to move.
    moving: Option<Reply>,
    settling: Vec<oneshot::Receiver<Result<(), crate::update::RibCommandError>>>,
    log: Vec<String>,
    /// One route in so many has no origin AS, none if zero.
    no_origin: usize,
    /// The families of a selection hold that goes on.
    held: Vec<(Afi, Safi)>,
    /// The prefixes with input since each client came up, or none after an
    /// event that can change its whole table.
    changed: [Option<BTreeSet<Prefix>>; 2],
}

impl Run {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed);
        let held = match rng.below(6) {
            0 => vec![DUAL[0]],
            1 => vec![DUAL[1]],
            2 => DUAL.to_vec(),
            _ => vec![],
        };
        let (mut manager, tx, _) = fixture(0);
        if !held.is_empty() {
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_hours(1),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: WAITER.into(),
                    families: held.clone(),
                }],
            });
            for message in super::super::receive_only_waiter(WAITER, 7, &held) {
                manager.handle_update(message);
            }
        }
        manager.initial_member_replays.min_routes = Some(1);
        register_test_peer(&mut manager, peer_v4(THIRD), 0);
        let mut run = Self {
            seed,
            no_origin: [0, 12, 60][rng.below(3)],
            held,
            changed: [const { Some(BTreeSet::new()) }; 2],
            policies: Policies::new(),
            clients: std::array::from_fn(|_| Client {
                policy: rng.below(POLICIES),
                role: [None, None, Some(BgpRole::RouteServer), Some(BgpRole::Peer)][rng.below(4)],
                session: 0,
                control: rng.one_in(2),
                refuses: rng.one_in(2),
                up: false,
            }),
            receivers: (0..2).map(|_| Receiver::new(1).1).collect(),
            sessions: [Some(0); FIRST_CLIENT],
            paths: Paths::new(),
            listed: Vec::new(),
            moving: None,
            settling: Vec::new(),
            log: Vec::new(),
            actor: Box::pin(std::future::pending()),
            tx: Some(tx),
            rng,
        };
        // Most tables exist before the first client joins.
        for source in 0..FIRST_CLIENT {
            for n in 0..KEYS {
                for prefix in prefixes(n) {
                    if !run.rng.one_in(4) {
                        run.set(source, prefix, 0);
                    }
                }
            }
        }
        if run.rng.one_in(3) {
            run.crowd();
        }
        for (source, address) in SOURCES[..FIRST_CLIENT].iter().enumerate() {
            let rows = run.of_source(source);
            manager.handle_update(test_routes_received(peer_v4(*address), rows));
            drain_route_chunks(&mut manager);
        }
        run.actor = Box::pin(manager.run_actor());
        run
    }

    fn of_source(&self, source: usize) -> Vec<Route> {
        let rows = self.paths.iter().filter(|((of, _, _), _)| *of == source);
        rows.map(|(_, route)| route.clone()).collect()
    }

    /// Give `source` a new path in the model and return it.
    fn set(&mut self, source: usize, prefix: Prefix, path_id: u32) -> Route {
        // Distinct per source: the ranking has no ties.
        let pref = 60 * (1 + u32::try_from(self.rng.below(6)).unwrap());
        let mut row = route(
            prefix,
            SOURCES[source],
            pref + u32::try_from(source).unwrap(),
        );
        row.path_id = path_id;
        if self.no_origin != 0 && self.rng.one_in(self.no_origin) {
            let plain = super::policy_fallback::route_without_origin_as(prefix, row.local_pref());
            row.attributes = plain.attributes;
        }
        let mut tags = Vec::new();
        for client in 0..2 {
            // `0:ASN` hides the path from that client if it uses control tags.
            if self.rng.one_in(4) {
                tags.push(client_asn(client));
            }
        }
        if !tags.is_empty() {
            AttrSet::edit(&mut row.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(tags));
            });
        }
        self.paths.insert((source, prefix, path_id), row.clone());
        row
    }

    /// Many paths of one prefix, of which some policies deny nearly all.
    fn crowd(&mut self) -> Vec<Route> {
        let source = self.rng.below(FIRST_CLIENT);
        let pref = [100, 200, 300][self.rng.below(3)];
        let prefix = prefixes(0)[0];
        (0..CROWD)
            .map(|id| {
                let mut row = self.set(source, prefix, id);
                row = {
                    let source_pref = pref + u32::try_from(source).unwrap();
                    let mut plain = route(prefix, SOURCES[source], source_pref);
                    plain.path_id = id;
                    plain.attributes = if id % 50 == 0 {
                        row.attributes
                    } else {
                        plain.attributes
                    };
                    plain
                };
                self.paths.insert((source, prefix, id), row.clone());
                row
            })
            .collect()
    }

    async fn poll(&mut self) {
        let ready = poll_fn(|cx| Poll::Ready(self.actor.as_mut().poll(cx).is_ready())).await;
        assert!(!ready, "the actor ended");
        // A new poll of this task gives the actor its budget back.
        tokio::task::yield_now().await;
        // A client that left meanwhile has an error for an answer.
        self.settling.retain_mut(|reply| {
            matches!(reply.try_recv(), Err(oneshot::error::TryRecvError::Empty))
        });
        let answer = self.moving.as_mut().and_then(|reply| reply.try_recv().ok());
        if let Some(answer) = answer {
            self.moving = None;
            // As the peer manager does, move the handed-back clients singly.
            for peer in answer.unwrap() {
                let index = (0..2).find(|&i| peer == peer_v4(SOURCES[FIRST_CLIENT + i]));
                self.change_policy_of(index.expect("a client")).await;
            }
        }
    }

    fn note_change(&mut self, message: &RibUpdate) {
        for index in 0..2 {
            let own = peer_v4(SOURCES[FIRST_CLIENT + index]);
            match message {
                RibUpdate::RoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } => {
                    if let Some(changed) = &mut self.changed[index] {
                        changed.extend(announced.iter().map(|route| route.prefix));
                        changed.extend(withdrawn.iter().map(|(prefix, _)| *prefix));
                    }
                }
                RibUpdate::SetPeerRsControl { .. }
                | RibUpdate::SetPeerExportContext { .. }
                | RibUpdate::PeerUp { .. }
                | RibUpdate::RefreshPeerOutbound { .. } => {}
                RibUpdate::ReplacePeerExportPolicy { peer, .. } if *peer != own => {}
                _ => {
                    self.changed[index] = None;
                    self.receivers[index].denied = None;
                }
            }
        }
    }

    async fn send(&mut self, message: RibUpdate) {
        self.note_change(&message);
        let mut message = Some(message);
        for _ in 0..100_000 {
            let tx = self.tx.as_ref().expect("input open");
            match tx.try_send(message.take().unwrap()) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(back)) => message = Some(back),
                Err(error) => panic!("{error}"),
            }
            // Not `poll`: an answer it takes could send a message itself.
            let ready = poll_fn(|cx| Poll::Ready(self.actor.as_mut().poll(cx).is_ready())).await;
            assert!(!ready, "the actor ended");
            tokio::task::yield_now().await;
            for receiver in &mut self.receivers {
                receiver.read();
            }
        }
        panic!("the actor stopped reading");
    }

    async fn change_policy_of(&mut self, index: usize) {
        if !self.clients[index].up {
            return;
        }
        let (reply, response) = oneshot::channel();
        self.settling.push(response);
        let message = RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: peer_v4(SOURCES[FIRST_CLIENT + index]),
            export_policy: self.policies.get(self.clients[index].policy),
            reply,
        };
        Box::pin(self.send(message)).await;
    }

    async fn client_up(&mut self, index: usize) {
        let capacity = [2, 8, 64][self.rng.below(3)];
        let (out, receiver) = Receiver::new(capacity);
        self.receivers[index] = receiver;
        self.receivers[index].denied = match self.clients[index].policy {
            1 => Some(|pref| pref >= 250),
            3 => Some(|pref| pref <= 150),
            5 => Some(|pref| pref >= 350),
            _ => None,
        };
        self.changed[index] = Some(BTreeSet::new());
        self.clients[index].session += 1;
        self.clients[index].up = true;
        for message in session_messages(index, self.clients[index], &self.policies, out) {
            self.send(message).await;
        }
    }

    async fn client_down(&mut self, index: usize) {
        self.clients[index].up = false;
        self.paths
            .retain(|(source, _, _), _| *source != FIRST_CLIENT + index);
        self.send(RibUpdate::PeerDown {
            peer: peer_v4(SOURCES[FIRST_CLIENT + index]),
            session_id: self.clients[index].session,
        })
        .await;
    }

    fn live(&self, source: usize) -> Option<u64> {
        if source < FIRST_CLIENT {
            self.sessions[source]
        } else {
            let client = self.clients[source - FIRST_CLIENT];
            client.up.then_some(client.session)
        }
    }

    async fn end_hold(&mut self) {
        self.log.push("end of hold".into());
        for (afi, safi) in std::mem::take(&mut self.held) {
            self.send(RibUpdate::EndOfRib {
                peer: WAITER,
                session_id: 7,
                afi,
                safi,
            })
            .await;
        }
    }

    #[expect(clippy::too_many_lines, reason = "one arm per kind of event")]
    async fn event(&mut self) {
        if !self.held.is_empty() && self.rng.one_in(10) {
            self.end_hold().await;
            return;
        }
        let roll = self.rng.below(100);
        self.log.push(format!("{roll}"));
        match roll {
            0..=44 => {
                let source = self.rng.below(SOURCES.len());
                let Some(session) = self.live(source) else {
                    return;
                };
                let peer = peer_v4(SOURCES[source]);
                let mut announced = Vec::new();
                let mut withdrawn = Vec::new();
                for _ in 0..=self.rng.below(6) {
                    let (prefix, path_id) = (self.rng.key(), [0, 0, 7][self.rng.below(3)]);
                    if self.rng.one_in(3) {
                        self.paths.remove(&(source, prefix, path_id));
                        announced.retain(|r: &Route| (r.prefix, r.path_id) != (prefix, path_id));
                        withdrawn.push((prefix, path_id));
                    } else {
                        announced.retain(|r: &Route| (r.prefix, r.path_id) != (prefix, path_id));
                        withdrawn.retain(|key| *key != (prefix, path_id));
                        announced.push(self.set(source, prefix, path_id));
                    }
                }
                self.send(withdrawal(peer, session, withdrawn)).await;
                self.send(test_session_routes_received(peer, session, announced))
                    .await;
            }
            // One path of the crowd, or all of it.
            45..=52 => {
                let crowd: Vec<_> = self
                    .paths
                    .keys()
                    .filter(|(source, _, id)| *source < FIRST_CLIENT && *id > 7)
                    .copied()
                    .collect();
                if crowd.is_empty() || self.rng.one_in(3) {
                    let rows = self.crowd();
                    let source = SOURCES.iter().position(|s| peer_v4(*s) == rows[0].peer);
                    if let Some(session) = self.live(source.unwrap()) {
                        self.send(test_session_routes_received(rows[0].peer, session, rows))
                            .await;
                    } else {
                        self.paths.retain(|(s, _, _), _| Some(*s) != source);
                    }
                    return;
                }
                let (source, prefix, id) = crowd[self.rng.below(crowd.len())];
                let session = self.live(source).expect("its routes left with it");
                let all = self.rng.one_in(4);
                let keys: Vec<_> = crowd
                    .into_iter()
                    .filter(|key| key.0 == source && (all || key.2 == id))
                    .collect();
                for key in &keys {
                    self.paths.remove(key);
                }
                let keys = keys.into_iter().map(|key| (prefix, key.2)).collect();
                self.send(withdrawal(peer_v4(SOURCES[source]), session, keys))
                    .await;
            }
            // A source leaves, or returns with a new table.
            53..=60 => {
                let source = self.rng.below(FIRST_CLIENT);
                let peer = peer_v4(SOURCES[source]);
                if let Some(session_id) = self.sessions[source].take() {
                    self.paths.retain(|(s, _, _), _| *s != source);
                    self.send(RibUpdate::PeerDown { peer, session_id }).await;
                } else {
                    let session = u64::try_from(self.log.len()).unwrap();
                    self.sessions[source] = Some(session);
                    self.send(super::super::registering_peer_up(peer, session))
                        .await;
                    let rows = (0..KEYS)
                        .map(|n| self.set(source, prefixes(n)[self.log.len() % 2], 0))
                        .collect();
                    self.send(test_session_routes_received(peer, session, rows))
                        .await;
                }
            }
            61..=74 => {
                let index = self.rng.below(2);
                if self.clients[index].up {
                    self.client_down(index).await;
                    if self.rng.one_in(3) {
                        return;
                    }
                }
                self.client_up(index).await;
            }
            75..=80 => {
                let index = self.rng.below(2);
                if self.clients[index].up {
                    let (reply, _) = oneshot::channel();
                    self.send(RibUpdate::RefreshPeerOutbound {
                        peer: peer_v4(SOURCES[FIRST_CLIENT + index]),
                        reply,
                        done: None,
                    })
                    .await;
                }
            }
            // The peer manager makes one policy change at a time.
            _ if self.moving.is_some() || !self.settling.is_empty() => {}
            81..=87 => {
                let index = self.rng.below(2);
                self.clients[index].policy = self.rng.below(POLICIES);
                self.change_policy_of(index).await;
            }
            88..=93 => {
                let policy = self.rng.below(POLICIES);
                let mut replacements = Vec::new();
                for index in 0..2 {
                    self.clients[index].policy = policy;
                    if self.clients[index].up {
                        replacements.push(PeerExportPolicyReplacement {
                            original_registration: None,
                            peer: peer_v4(SOURCES[FIRST_CLIENT + index]),
                            export_policy: self.policies.get(policy),
                        });
                    }
                }
                if !replacements.is_empty() {
                    let (reply, response) = oneshot::channel();
                    self.moving = Some(response);
                    self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                    })
                    .await;
                }
            }
            _ => {
                self.listed = (0..self.rng.below(8)).map(|_| self.rng.key()).collect();
                self.policies
                    .listed
                    .refresh(prefix_dataset(self.listed.iter().copied()));
                let peers: Vec<_> = (0..2)
                    .filter(|&i| self.clients[i].up && self.clients[i].policy == READS_LISTED)
                    .map(|i| peer_v4(SOURCES[FIRST_CLIENT + i]))
                    .collect();
                if !peers.is_empty() {
                    let (reply, response) = oneshot::channel();
                    self.settling.push(response);
                    self.send(RibUpdate::ReevaluatePeerExportPolicies {
                        peers,
                        swaps: None,
                        reply,
                    })
                    .await;
                }
            }
        }
    }

    async fn play(&mut self) {
        self.client_up(0).await;
        for _ in 0..24 {
            for _ in 0..self.rng.below(12) {
                self.poll().await;
            }
            self.event().await;
            for index in 0..2 {
                if self.rng.one_in(3) {
                    self.receivers[index].read();
                }
            }
        }
        for index in 0..2 {
            if !self.clients[index].up {
                self.client_up(index).await;
            }
        }
        self.end_hold().await;
        for _ in 0..12 {
            for _ in 0..200 {
                self.poll().await;
                for receiver in &mut self.receivers {
                    receiver.read();
                }
            }
            tokio::time::advance(TICK).await;
        }
        let waiting = (self.moving.is_some(), self.settling.len());
        assert_eq!(waiting, (false, 0), "seed {} {:?}", self.seed, self.log);
    }

    /// The tables of the same clients in a RIB that gets the final routes and
    /// takes no pages.
    fn check(mut self, mut manager: RibManager) {
        let seed = self.seed;
        assert!(manager.pending_initial_registrations.is_empty(), "{seed}");
        assert!(manager.first_group_build.is_none(), "{seed}");
        assert!(manager.dirty_peers.is_empty(), "{seed}");
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        let (mut fresh, _tx, _) = fixture(0);
        fresh.first_group_build_min_routes = usize::MAX;
        register_test_peer(&mut fresh, peer_v4(THIRD), 0);
        let policies = Policies::new();
        policies
            .listed
            .refresh(prefix_dataset(self.listed.iter().copied()));
        for (source, address) in SOURCES[..FIRST_CLIENT].iter().enumerate() {
            let rows = self.of_source(source);
            fresh.handle_update(test_routes_received(peer_v4(*address), rows));
            drain_route_chunks(&mut fresh);
        }
        let mut wanted = Vec::new();
        for index in 0..2 {
            let (out, receiver) = Receiver::new(4096);
            wanted.push(receiver);
            for message in session_messages(index, self.clients[index], &policies, out) {
                fresh.handle_update(message);
            }
            for _ in 0..64 {
                fresh.advance_pending_initial_registration();
            }
            let source = FIRST_CLIENT + index;
            let peer = peer_v4(SOURCES[source]);
            let rows = self.of_source(source);
            let update = test_session_routes_received(peer, self.clients[index].session, rows);
            fresh.handle_update(update);
            drain_route_chunks(&mut fresh);
        }
        drain_resync_ticks(&mut fresh);
        while fresh.advance_denial_scans() {}
        for (index, want) in wanted.iter_mut().enumerate() {
            let peer = peer_v4(SOURCES[FIRST_CLIENT + index]);
            let name = format!("seed {seed} client {index} {:?}", self.log);
            let group = |manager: &RibManager| manager.grouped_member_of(peer).expect("grouped");
            let (got, one_step) = (group(&manager), group(&fresh));
            let got = &manager.group_ribs[&got];
            let one_step = &fresh.group_ribs[&one_step];
            let (rows, expected) = (got.rows_for_test(), one_step.rows_for_test());
            for prefix in rows.keys().chain(expected.keys()) {
                let (row, expected) = (rows.get(prefix), expected.get(prefix));
                assert_eq!(row, expected, "{name}: {prefix}");
            }
            got.assert_denial_counts();
            if self.clients[index].control {
                assert_eq!(got.rs_index_rows(), got.fresh_rs_index_rows(), "{name}");
            }
            assert_eq!(
                got.advertised_count_for(peer),
                one_step.advertised_count_for(peer),
                "{name}"
            );
            assert!(!manager.owes_denials(peer), "{name}");
            assert_eq!(
                retained_policy_rejection_keys(&manager, peer),
                retained_policy_rejection_keys(&fresh, peer),
                "{name}: denied paths that were reported"
            );
            let refused = |manager: &RibManager| manager.peer_unexportable.get(&peer).cloned();
            assert_eq!(refused(&manager), refused(&fresh), "{name}: refused routes");
            want.read();
            self.receivers[index].read();
            let wire = &self.receivers[index].wire;
            for prefix in wire.keys().chain(want.wire.keys()) {
                assert_eq!(wire.get(prefix), want.wire.get(prefix), "{name}: {prefix}");
            }
            let ends: HashMap<_, _> = DUAL.into_iter().map(|family| (family, 1)).collect();
            assert_eq!(self.receivers[index].ends, ends, "{name}: End-of-RIB");
            if let Some(changed) = &self.changed[index] {
                let first = &self.receivers[index].first_table;
                for prefix in wire.keys().filter(|prefix| !changed.contains(prefix)) {
                    let sent = first[&prefix_family(prefix)].contains(prefix);
                    assert!(sent, "{name}: End-of-RIB before {prefix}");
                }
            }
        }
        manager.pending_initial_registrations.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum During {
    DataSet,
    OwnPolicy,
    PrefixLimit,
    SelectionRelease,
}

// Each event arrives behind the first page of the build. The client gets the
// table that the event leaves behind, with one End-of-RIB per family.
#[test]
fn a_build_with_a_policy_continues_or_names_why_it_stops() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    const ROUTES: u16 = 1_200;
    const LIMIT: u32 = 700;
    let job = "per_client_best_build";
    for (event, fallbacks) in [
        (During::DataSet, vec![(job, "policy_evaluation", 1.0)]),
        (During::OwnPolicy, vec![(job, "group_changed", 1.0)]),
        (During::PrefixLimit, vec![]),
        (During::SelectionRelease, vec![]),
    ] {
        let (mut manager, _tx, _) = fixture(0);
        let waiter = receiver(9);
        if event == During::SelectionRelease {
            // Only IPv6 is held. With both held there is no table to build.
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(30),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![DUAL[1]],
                }],
            });
            for message in super::super::receive_only_waiter(waiter, 7, &[DUAL[1]]) {
                manager.handle_update(message);
            }
        }
        let rows = (0..ROUTES).flat_map(prefixes);
        let rows = rows.map(|prefix| route(prefix, SOURCE, 100)).collect();
        manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
        drain_route_chunks(&mut manager);
        let policies = Policies::new();
        let (out, mut receiver) = Receiver::new(4096);
        let client = Client {
            policy: READS_LISTED,
            role: None,
            session: 1,
            control: false,
            refuses: false,
            up: true,
        };
        for message in session_messages(0, client, &policies, out) {
            manager.handle_update(message);
        }
        let peer = peer_v4(SOURCES[FIRST_CLIENT]);
        for _ in 0..4 {
            manager.advance_pending_initial_registration();
        }
        assert!(manager.first_group_build.is_some(), "{event:?}");
        let gone = prefixes(3)[0];
        let mut wanted = 2 * usize::from(ROUTES);
        match event {
            During::DataSet => {
                policies.listed.refresh(prefix_dataset([gone]));
                wanted -= 1;
            }
            During::OwnPolicy => {
                let (reply, _answer) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer,
                    // It denies every route of this table.
                    export_policy: policies.get(3),
                    reply,
                });
                wanted = 0;
            }
            During::PrefixLimit => {
                let limits = limit_config(&[(peer, Some(LIMIT), None)], &[]);
                prepare(&mut manager, 1, limits).unwrap();
                apply(&mut manager, 1, true).unwrap();
                wanted = usize::from(ROUTES) + LIMIT as usize;
            }
            During::SelectionRelease => {
                manager.handle_update(RibUpdate::EndOfRib {
                    peer: waiter,
                    session_id: 7,
                    afi: DUAL[1].0,
                    safi: DUAL[1].1,
                });
                drain_unicast_release(&mut manager);
            }
        }
        finish(&mut manager);
        drain_resync_ticks(&mut manager);
        receiver.read();
        assert_eq!(receiver.wire.len(), wanted, "{event:?}");
        if event == During::DataSet {
            assert!(!receiver.wire.contains_key(&gone));
        }
        let ends: HashMap<_, _> = DUAL.into_iter().map(|family| (family, 1)).collect();
        assert_eq!(receiver.ends, ends, "{event:?}");
        assert_paced_fallbacks(&manager.metrics, &fallbacks);
        let group = manager.grouped_member_of(peer).unwrap();
        manager.group_ribs[&group].assert_denial_counts();
    }
}

// A data set that changes before every turn costs one build, then the client
// gets its table in one step.
#[test]
fn a_data_set_that_never_rests_costs_one_fallback() {
    let (mut manager, _tx, _) = fixture(300);
    let policies = Policies::new();
    let (out, mut receiver) = Receiver::new(4096);
    let client = Client {
        policy: READS_LISTED,
        role: None,
        session: 1,
        control: false,
        refuses: false,
        up: true,
    };
    for message in session_messages(0, client, &policies, out) {
        manager.handle_update(message);
    }
    let peer = peer_v4(SOURCES[FIRST_CLIENT]);
    let mut turns = 0;
    while manager.grouped_member_of(peer).is_none() {
        turns += 1;
        assert!(turns < 200, "the client is never served");
        let listed = prefixes(turns % 300)[0];
        policies.listed.refresh(prefix_dataset([listed]));
        manager.advance_pending_initial_registration();
    }
    finish(&mut manager);
    receiver.read();
    assert_eq!(receiver.wire.len(), 599);
    let job = "per_client_best_build";
    assert_paced_fallbacks(&manager.metrics, &[(job, "policy_evaluation", 1.0)]);
}

#[test]
fn paged_tables_with_a_policy_match_the_one_step_build() {
    let range = std::env::var("PCB_POLICY_SEEDS").unwrap_or_else(|_| "0..60".to_owned());
    let (first, end) = range.split_once("..").expect("FIRST..END");
    let seeds = first.parse::<u64>().unwrap()..end.parse::<u64>().unwrap();
    let before = super::policy_work::snapshot();
    for seed in seeds.clone() {
        // The reference uses whole pages, on the same thread.
        crate::loc_rib::TEST_PAGE_ROWS.set(8);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut run = Run::new(seed);
            run.play().await;
            drop(run.tx.take());
            let actor = std::mem::replace(&mut run.actor, Box::pin(std::future::pending()));
            let manager = actor.await;
            run.check(manager);
        });
    }
    let after = super::policy_work::snapshot();
    let work = |stage: &str| {
        after.get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
    };
    let mut seen = Vec::new();
    for stage in [
        "first_pcb_gathered",
        "pcb_committed_prefixes",
        "pcb_forced_ranks",
        "first_group_repairs",
        "group_denials_written",
        "group_denials_removed",
        "paged_initial_replays",
        "grouped_resync_reconciles",
        "initial_replay_reconciles",
    ] {
        seen.push((stage, work(stage)));
    }
    eprintln!("{} histories: {seen:?}", seeds.count());
}
