//! An export-policy reload of a client outside the update groups goes out in
//! pages: a peer-context policy, Add-Path send, or an RFC 9107 vantage.
//!
//! The tests set the poll budget to zero, so that a poll is one step, except
//! where [`join_pages`] lets it read several pages.

mod private_resend;

use super::add_path_first_table::records;
use super::orr_and_held_first_table::{
    CLUSTER_ID, ORR_FEED, PageSizeGuard, Reader, Rng, V4, V6, eor, flipped_square_topology,
    ibgp_route, install_limits, join_pages, orr_nh_x, orr_nh_y, orr_vantage_b, received,
    register_rr_source, rr_client_peer_up, setting, v4_prefix, v6_prefix, waiter_up,
};
use super::update_groups::deny_statement;
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::orr::fixtures::square_topology;
use crate::outbound_credit::JOINED_ROWS;
use crate::update::{PeerExportPolicyReplacement, RouteExportDisposition};
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry, SetStore};
use rustbgpd_policy::{NeighborSetMatch, Policy, PolicyAction, PolicyChain, RouteModifications};
use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};

const SOURCES: [Ipv4Addr; 3] = [
    Ipv4Addr::new(10, 255, 1, 1),
    Ipv4Addr::new(10, 255, 1, 2),
    Ipv4Addr::new(10, 255, 1, 3),
];
const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
/// The restarting neighbors that a selection hold of IPv6 waits for.
const RESTARTING: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 255, 2, 1), Ipv4Addr::new(10, 255, 2, 2)];
/// The prefixes that policies name.
const NAMED: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    OwnPolicy,
    AddPath,
    Orr,
}

const KINDS: [Kind; 3] = [Kind::OwnPolicy, Kind::AddPath, Kind::Orr];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Permit,
    Deny,
    /// Denies the named prefixes whose number this divides.
    DenyEach(usize),
    /// Changes every row.
    Med(u32),
    /// Permits what the dataset lists.
    Listed,
    /// Reads nothing of the client, so an own-policy client joins a group.
    Shared(usize),
}

fn policy(rule: Rule, address: Ipv4Addr, listed: &Arc<DatasetHandle>) -> PolicyChain {
    if rule == Rule::Listed {
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::clone(listed));
        let text = format!(
            "dataset prefix-set listed\npolicy p {{ term o {{ if peer.address != {address} \
             {{ reject }} }} term t {{ if route.prefix in listed {{ accept }} reject }} }}"
        );
        let compiled = rustbgpd_policy::rpol::RpolFile::parse(&text)
            .unwrap()
            .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
            .unwrap()
            .unwrap();
        return PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
            "p".to_owned(),
            Arc::new(compiled),
        )]);
    }
    let any = || deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    let mut entries = Vec::new();
    if !matches!(rule, Rule::Shared(_)) {
        // Matches no route, but makes the policy one of this client's own.
        let mut own = deny_statement(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
        own.match_neighbor_set = Some(
            NeighborSetMatch {
                addresses: vec![IpAddr::V4(address)],
                ..Default::default()
            }
            .into(),
        );
        entries.push(own);
    }
    if let Rule::DenyEach(step) | Rule::Shared(step) = rule {
        for index in (0..NAMED).step_by(step) {
            for prefix in [v4_prefix(index), v6_prefix(index)] {
                let mut deny = any();
                deny.prefix = Some(prefix);
                entries.push(deny);
            }
        }
    }
    if let Rule::Med(med) = rule {
        let mut set = any();
        (set.prefix, set.action) = (None, PolicyAction::Permit);
        set.modifications = RouteModifications {
            set_med: Some(med),
            ..Default::default()
        };
        entries.push(set);
    }
    let default_action = if rule == Rule::Deny {
        PolicyAction::Deny
    } else {
        PolicyAction::Permit
    };
    PolicyChain::new(vec![Policy {
        entries,
        default_action,
    }])
}

/// Whether `rule` permits `prefix`, with every `listed`th named prefix in the
/// dataset.
fn permits(rule: Rule, listed: usize, prefix: &Prefix) -> bool {
    let named = (0..NAMED).find(|&index| [v4_prefix(index), v6_prefix(index)].contains(prefix));
    match rule {
        Rule::Permit | Rule::Med(_) => true,
        Rule::Deny => false,
        Rule::DenyEach(step) | Rule::Shared(step) => {
            named.is_none_or(|index| !index.is_multiple_of(step))
        }
        Rule::Listed => named.is_some_and(|index| index.is_multiple_of(listed)),
    }
}

fn listed(step: usize) -> DatasetData {
    let entries = (0..NAMED)
        .step_by(step)
        .flat_map(|index| [v4_prefix(index), v6_prefix(index)])
        .map(|prefix| PrefixSetEntry {
            prefix,
            ge: None,
            le: None,
        });
    DatasetData::Prefix(PrefixSet::new(entries.collect::<Vec<_>>()))
}

fn topology(square: bool) -> RibUpdate {
    RibUpdate::BgpLsRoutesReceived {
        session_id: 1,
        peer: peer_v4(ORR_FEED),
        announced: if square {
            square_topology(ORR_FEED)
        } else {
            flipped_square_topology(ORR_FEED)
        },
        withdrawn: Vec::new(),
    }
}

struct Client {
    address: Ipv4Addr,
    session: u64,
    rule: Rule,
    /// What an undo of the last reload restores.
    prior: Rule,
    output: mpsc::Receiver<OutboundRouteUpdate>,
    wire: Reader,
    /// Updates with unicast rows, and EVPN routes, since last cleared.
    updates: usize,
    evpn: usize,
    stopped: bool,
    /// Prefixes that changed since the session came up.
    touched: BTreeSet<Prefix>,
    /// Whether the next read is the first after a stop.
    behind: bool,
    /// What it held at the last forced resend and was not sent since.
    resend: BTreeSet<Prefix>,
}

/// What a client was sent, its denied paths, and the paths that its role
/// blocks. Without path IDs: a path keeps the ID that it was first sent with.
#[derive(Debug, PartialEq, Eq)]
struct Sent {
    rows: BTreeMap<Prefix, Vec<String>>,
    denied: BTreeSet<(Prefix, PeerId, u32)>,
    blocked: BTreeMap<Prefix, usize>,
}

struct World {
    manager: RibManager,
    kind: Kind,
    /// Whether reloads may go out in pages.
    paged: bool,
    families: Vec<(Afi, Safi)>,
    channel: usize,
    /// Whether sessions can send an outbound route filter.
    filters: bool,
    listed: Arc<DatasetHandle>,
    listed_step: usize,
    /// How many paths of a prefix an Add-Path client is sent.
    paths: u32,
    /// Whether clients come back within the grace of a restarted daemon, which
    /// holds their End-of-RIB.
    grace: bool,
    clients: Vec<Client>,
    source_sessions: [u64; 3],
    transaction: u64,
    /// The live session of each restarting neighbor, and the last one of any.
    restarting: [Option<u64>; 2],
    last_restart: u64,
}

impl World {
    /// `clients` that were sent the table in one turn each.
    fn new(kind: Kind, clients: u8, paged: bool, families: &[(Afi, Safi)], routes: usize) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(CLUSTER_ID),
            metrics.clone(),
        );
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        register_rr_source(&mut manager, ORR_FEED, 1);
        manager.handle_update(topology(true));
        for source in SOURCES {
            register_rr_source(&mut manager, source, 1);
        }
        let mut world = Self {
            manager,
            kind,
            paged,
            families: families.to_vec(),
            channel: 4096,
            filters: false,
            listed: Arc::new(DatasetHandle::new("listed", DatasetKind::Prefix, listed(2))),
            listed_step: 2,
            paths: 2,
            grace: false,
            clients: Vec::new(),
            source_sessions: [1; 3],
            transaction: 0,
            restarting: [None; 2],
            last_restart: 0,
        };
        for source in 0..2 {
            for start in (0..routes).step_by(4096) {
                world.announce(source, start..(start + 4096).min(routes), 100);
            }
        }
        for number in 0..clients {
            world.clients.push(Client {
                address: Ipv4Addr::new(10, 210, 0, number + 1),
                session: 0,
                rule: Rule::Permit,
                prior: Rule::Permit,
                output: mpsc::channel(1).1,
                wire: Reader::default(),
                updates: 0,
                evpn: 0,
                stopped: false,
                touched: BTreeSet::new(),
                behind: false,
                resend: BTreeSet::new(),
            });
            world.connect(usize::from(number));
        }
        world.manager.flush_poll_budget = Duration::ZERO;
        world.settle();
        if paged {
            world.manager.initial_member_replays.min_routes = Some(1);
        }
        world
    }

    fn peer(&self, client: usize) -> PeerId {
        peer_v4(self.clients[client].address)
    }

    fn connect(&mut self, client: usize) {
        let peer = self.peer(client);
        let (tx, output) = mpsc::channel(self.channel);
        let add_path = if self.kind == Kind::AddPath {
            let unicast = self.families.iter().filter(|f| f.1 == Safi::Unicast);
            unicast.map(|&family| (family, self.paths)).collect()
        } else {
            Vec::new()
        };
        let state = &mut self.clients[client];
        state.session += 1;
        state.touched.clear();
        state.resend.clear();
        (state.output, state.wire, state.stopped) = (output, Reader::default(), false);
        let mut up = rr_client_peer_up(
            state.address,
            state.session,
            tx,
            self.families.clone(),
            (self.kind == Kind::Orr).then(orr_vantage_b),
            add_path,
            Some(policy(state.rule, state.address, &self.listed)),
        );
        // An EBGP customer: its role blocks routes that carry OTC.
        if self.kind != Kind::Orr
            && let RibUpdate::PeerUp {
                is_ebgp,
                route_reflector_client,
                peer_asn,
                ..
            } = &mut up
        {
            (*is_ebgp, *route_reflector_client, *peer_asn) = (true, false, 65_200);
        }
        if self.filters
            && let RibUpdate::PeerUp {
                negotiated_orf_recv,
                ..
            } = &mut up
        {
            negotiated_orf_recv.push(V4);
        }
        if self.grace {
            self.manager
                .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                    peer,
                    session_id: state.session,
                    peer_restart_state: false,
                    peer_gr_helper: true,
                    peer_restart_time: 120,
                    peer_gr_families: Vec::new(),
                    peer_enhanced_refresh: true,
                    peer_llgr_families: Vec::new(),
                    local_llgr_stale_time: 0,
                });
        }
        self.manager.handle_update(RibUpdate::SetPeerExportContext {
            peer,
            session_id: state.session,
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
        });
        self.manager.handle_update(up);
        assert!(!self.manager.pending_initial_registrations.contains(&peer));
        if self.filters {
            self.filter(client, 0);
        }
        self.read();
    }

    fn configure(&mut self, with: impl FnOnce(RibManager) -> RibManager) {
        let (rx, metrics) = (mpsc::channel(1).1, BgpMetrics::new());
        let empty = RibManager::new(rx, dummy_query_rx(), None, None, metrics);
        self.manager = with(std::mem::replace(&mut self.manager, empty));
    }

    /// IPv6 is held once a restarting neighbor connects. IPv4 stays live.
    fn allow_hold(&mut self) {
        let waiters = RESTARTING.map(|address| SelectionDeferralWaiterConfig {
            peer: peer_v4(address).into(),
            families: vec![V6],
        });
        self.configure(|manager| {
            manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: waiters.into(),
            })
        });
    }

    /// Whether IPv6 is held, may be again, or is being released.
    fn may_hold(&self) -> bool {
        let selection = self.manager.selection_deferral.as_ref();
        selection.is_some_and(|selection| selection.may_hold_family(V6))
    }

    fn held(&self) -> bool {
        self.manager.selection_deferred(V6)
    }

    fn amid_reload(&self) -> bool {
        let mut clients = 0..self.clients.len();
        clients.any(|client| self.manager.loc_rib.private_reload_open(self.peer(client)))
    }

    /// A restarting neighbor connects, also amid the release that a lost
    /// collision began: IPv6 is held until its End-of-RIB.
    fn hold(&mut self, neighbor: usize) {
        self.last_restart += 1;
        let session = self.last_restart;
        waiter_up(&mut self.manager, RESTARTING[neighbor], session, V6);
        if let Some(session_id) = self.restarting[neighbor].replace(session) {
            self.manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(RESTARTING[neighbor]),
                session_id,
            });
        }
    }

    /// A second session of a restarting neighbor is lost. The first one is
    /// asked for its routes again, and the release begins before they are in.
    fn collide(&mut self, neighbor: usize) {
        if self.restarting[neighbor].is_none() {
            return;
        }
        self.last_restart += 1;
        let session_id = self.last_restart;
        waiter_up(&mut self.manager, RESTARTING[neighbor], session_id, V6);
        self.manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(RESTARTING[neighbor]),
            session_id,
        });
    }

    /// The restarting neighbors sent all their routes.
    fn end_hold(&mut self) {
        for (address, session) in RESTARTING.into_iter().zip(self.restarting) {
            let Some(session_id) = session else { continue };
            let (peer, (afi, safi)) = (peer_v4(address), V6);
            for update in [
                eor(address, session_id, V6),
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
                self.manager.handle_update(update);
            }
        }
    }

    /// The actor takes no command while a page of a release is on its way.
    fn finish_delivery(&mut self) {
        while self.manager.release_delivery_pending() {
            self.manager.advance_unicast_release();
            self.read();
        }
    }

    /// As if the daemon had just restarted: every client comes back and waits
    /// for its End-of-RIB until the grace ends.
    fn start_grace(&mut self) {
        let clients = 0..self.clients.len();
        let peers: Vec<_> = clients.clone().map(|client| self.peer(client)).collect();
        for client in clients.clone() {
            self.disconnect(client);
        }
        self.configure(|manager| manager.with_eor_grace(super::eor_grace::grace(&peers)));
        self.grace = true;
        for client in clients {
            self.connect(client);
        }
        self.settle();
    }

    fn end_grace(&mut self) {
        while let Some(deadline) = self.manager.next_eor_grace_deadline() {
            self.manager.expire_eor_grace(deadline);
        }
        self.read();
    }

    fn disconnect(&mut self, client: usize) {
        self.manager.handle_update(RibUpdate::PeerDown {
            peer: self.peer(client),
            session_id: self.clients[client].session,
        });
    }

    fn announce(&mut self, source: usize, indices: impl IntoIterator<Item = usize>, rank: u32) {
        let address = SOURCES[source];
        let next_hop = if source == 0 { orr_nh_x() } else { orr_nh_y() };
        let dual = self.families.contains(&V6);
        let mut routes = Vec::new();
        for index in indices {
            let v6 = dual.then(|| v6_prefix(index));
            for prefix in [Some(v4_prefix(index)), v6].into_iter().flatten() {
                let mut route = ibgp_route(prefix, address, next_hop, rank, Vec::new());
                if (index + source).is_multiple_of(5) {
                    AttrSet::edit(&mut route.attributes, |attributes| {
                        attributes.push(PathAttribute::OnlyToCustomer(64_512));
                    });
                }
                for client in &mut self.clients {
                    client.touched.insert(prefix);
                }
                routes.push(route);
            }
        }
        let session = self.source_sessions[source];
        self.manager
            .handle_update(received(address, session, routes, Vec::new()));
        drain_route_chunks(&mut self.manager);
    }

    fn withdraw(&mut self, source: usize, indices: impl IntoIterator<Item = usize>) {
        let gone: Vec<_> = indices
            .into_iter()
            .flat_map(|index| [(v4_prefix(index), 0), (v6_prefix(index), 0)])
            .collect();
        for client in &mut self.clients {
            client
                .touched
                .extend(gone.iter().map(|(prefix, _)| *prefix));
        }
        let session = self.source_sessions[source];
        self.manager
            .handle_update(received(SOURCES[source], session, Vec::new(), gone));
        drain_route_chunks(&mut self.manager);
    }

    /// Reload `clients` as the peer manager does: one command after the
    /// other, until no client is left.
    fn reload(&mut self, clients: &[usize], rule: Rule) {
        for &client in clients {
            let state = &mut self.clients[client];
            (state.prior, state.rule) = (state.rule, rule);
        }
        self.walk(clients, false, |_| ());
    }

    fn undo(&mut self, clients: &[usize]) {
        for &client in clients {
            self.clients[client].rule = self.clients[client].prior;
        }
        self.walk(clients, true, |_| ());
    }

    fn walk(&mut self, clients: &[usize], restore: bool, mut after: impl FnMut(&mut Self)) {
        let mut left = clients.to_vec();
        let mut cost = None;
        while !left.is_empty() {
            let replacements = left
                .iter()
                .map(|&client| {
                    let state = &self.clients[client];
                    PeerExportPolicyReplacement {
                        original_registration: None,
                        peer: peer_v4(state.address),
                        export_policy: Some(policy(state.rule, state.address, &self.listed)),
                    }
                })
                .collect();
            let (reply, mut result) = oneshot::channel();
            self.manager.handle_update(if restore {
                RibUpdate::RestorePacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            } else {
                RibUpdate::ApplyPacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            });
            let outcome = result.try_recv().unwrap().unwrap();
            assert!(outcome.pending.len() < left.len());
            cost = outcome.cost;
            left.retain(|&client| outcome.pending.contains(&self.peer(client)));
            self.read();
            after(self);
        }
    }

    /// The single-client change of a neighbor edit.
    fn edit(&mut self, client: usize, rule: Rule) {
        let state = &mut self.clients[client];
        (state.prior, state.rule) = (state.rule, rule);
        let (reply, mut result) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer: peer_v4(state.address),
                expected_registration: None,
                export_policy: Some(policy(rule, state.address, &self.listed)),
                reply,
            });
        result.try_recv().unwrap().unwrap();
        self.read();
    }

    /// List every `step`th named prefix. `whole` names no dataset, so that every
    /// route is evaluated again.
    fn refresh_dataset(&mut self, step: usize, whole: bool) {
        let prior = self.listed.pin();
        self.listed_step = step;
        self.listed.refresh(listed(step));
        let swap = crate::update::DatasetSwap {
            handle: Arc::clone(&self.listed),
            prior,
        };
        let mut peers = Vec::new();
        for client in &mut self.clients {
            if client.rule == Rule::Listed {
                peers.push(peer_v4(client.address));
                // End-of-RIB does not wait for a route that this permits.
                let named = (0..NAMED).flat_map(|index| [v4_prefix(index), v6_prefix(index)]);
                client.touched.extend(named);
            }
        }
        let (reply, mut result) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                peers,
                swaps: (!whole).then(|| vec![swap]),
                reply,
            });
        result.try_recv().unwrap().unwrap();
    }

    /// The client's Address-Prefix ORF (RFC 5292) denies four prefixes.
    fn filter(&mut self, client: usize, index: usize) {
        let entry = |action, match_, sequence, prefix, max_len| AddressPrefixOrf {
            action,
            match_,
            sequence,
            min_len: 0,
            max_len,
            prefix,
        };
        let Prefix::V4(v4) = v4_prefix(index) else {
            unreachable!()
        };
        let four = Ipv4Prefix::new(Ipv4Addr::from(u32::from(v4.addr) & !3), 30);
        let all = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
        let (reply, mut result) = oneshot::channel();
        self.manager.handle_update(RibUpdate::PeerOrfUpdate {
            peer: self.peer(client),
            session_id: self.clients[client].session,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            when: WhenToRefresh::Immediate,
            groups: vec![vec![
                entry(OrfAction::RemoveAll, OrfMatch::Permit, 0, None, 0),
                entry(
                    OrfAction::Add,
                    OrfMatch::Deny,
                    1,
                    Some(Prefix::V4(four)),
                    32,
                ),
                entry(
                    OrfAction::Add,
                    OrfMatch::Permit,
                    2,
                    Some(Prefix::V4(all)),
                    32,
                ),
            ]],
            reply,
        });
        result.try_recv().unwrap().unwrap();
    }

    /// Send everything again, as `gshut` or `refresh-out` does.
    fn resend(&mut self, client: usize, operator: bool) -> oneshot::Receiver<()> {
        let peer = self.peer(client);
        let (reply, mut accepted) = oneshot::channel();
        let (done, completion) = oneshot::channel();
        self.manager.handle_update(if operator {
            RibUpdate::OperatorRefreshOutbound { peer, reply }
        } else {
            RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: Some(done),
            }
        });
        accepted.try_recv().unwrap().unwrap();
        completion
    }

    fn open(&self, client: usize) -> bool {
        self.manager.loc_rib.first_table_open(self.peer(client))
    }

    /// Read what the clients were sent. An End-of-RIB comes after every route
    /// that was there since the session came up and that the policy permits.
    fn read(&mut self) {
        let may_withhold = self.filters || !self.manager.outbound_prefix_limits.is_empty();
        for client in 0..self.clients.len() {
            if self.clients[client].stopped {
                self.clients[client].behind = true;
                continue;
            }
            let peer = self.peer(client);
            let behind = std::mem::take(&mut self.clients[client].behind);
            let state = &mut self.clients[client];
            let (rule, step) = (state.rule, self.listed_step);
            while let Ok(update) = state.output.try_recv() {
                assert!(
                    behind
                        || !self.manager.selection_deferred(V6)
                        || !(update.announce.iter()).any(|r| matches!(r.prefix, Prefix::V6(_))),
                    "an IPv6 route to {peer} amid the hold"
                );
                state.updates += usize::from(
                    !update.announce.is_empty() || update.unicast_withdrawals().next().is_some(),
                );
                state.evpn += update.evpn_announce.len();
                for route in update.announce.iter() {
                    state.resend.remove(&route.prefix);
                }
                let (manager, touched) = (&self.manager, &state.touched);
                state.wire.take(&update, &|family, wire| {
                    assert!(
                        behind || !manager.selection_convergence_held(family),
                        "End-of-RIB to {peer} amid the hold"
                    );
                    if behind || may_withhold || family.1 != Safi::Unicast {
                        return;
                    }
                    let held = wire.paths(&[family]);
                    let due = manager.loc_rib.iter().map(|route| route.prefix);
                    let due = due.filter(|prefix| {
                        matches!(prefix, Prefix::V6(_)) == (family == V6)
                            && !touched.contains(prefix)
                            && permits(rule, step, prefix)
                            && !manager.ribs.values().any(|rib| {
                                rib.iter_prefix(prefix).any(|route| {
                                    let mut attributes = route.attributes.iter();
                                    attributes
                                        .any(|a| matches!(a, PathAttribute::OnlyToCustomer(_)))
                                })
                            })
                    });
                    let missing: Vec<_> = due.filter(|p| !held.contains_key(p)).collect();
                    assert!(
                        missing.is_empty(),
                        "End-of-RIB to {peer} before {} routes under {rule:?}, such as {:?}",
                        missing.len(),
                        missing.first()
                    );
                });
            }
        }
    }

    fn step(&mut self) {
        self.read();
        self.manager.settle_orr_rebuild();
        if self.manager.source_departure.is_some() {
            self.manager.advance_source_departure();
        }
        if self.manager.unicast_release_runnable() {
            self.manager.advance_unicast_release();
        }
        if self.pending() {
            let _ = self.manager.resync_dirty_peers(true);
        }
        self.read();
        self.assert_status_is_true();
    }

    fn pending(&self) -> bool {
        self.manager.resync_tick_pending()
            || (0..self.clients.len()).any(|c| self.manager.eor_retry_pending(self.peer(c)))
    }

    /// Step until nothing is left to do. Returns the number of steps.
    fn settle(&mut self) -> usize {
        for client in &mut self.clients {
            client.stopped = false;
        }
        for steps in 0..20_000 {
            if self.manager.source_departure.is_none()
                && !self.pending()
                && !self.manager.unicast_release_runnable()
            {
                self.read();
                assert!((0..self.clients.len()).all(|client| !self.open(client)));
                // A change of policy stays pending until IPv6 follows it.
                assert!(self.held() || self.manager.outbound_convergence().pending_peers == 0);
                return steps;
            }
            self.step();
        }
        panic!("the reloads do not finish");
    }

    /// Status calls a client converged only when it holds nothing that an
    /// earlier policy let through.
    fn assert_status_is_true(&self) {
        let mut pending = 0;
        for client in 0..self.clients.len() {
            let state = &self.clients[client];
            let peer = self.peer(client);
            let status = self.manager.neighbor_rib_snapshot(peer).outbound_resync;
            assert_eq!(status.pending, status.dirty_secs.is_some());
            if status.pending {
                pending += 1;
                continue;
            }
            assert!(!self.manager.loc_rib.private_reload_open(peer));
            if state.stopped || state.behind {
                continue;
            }
            for (prefix, rows) in state.wire.paths(&[V4, V6]) {
                let current = permits(state.rule, self.listed_step, &prefix)
                    && match state.rule {
                        Rule::Med(med) => {
                            rows.iter().all(|row| row.contains(&format!("Med({med})")))
                        }
                        _ => true,
                    };
                assert!(
                    current,
                    "client {client} has converged to {:?} with {prefix:?}: {rows:?}",
                    state.rule
                );
            }
        }
        assert_eq!(self.manager.outbound_convergence().pending_peers, pending);
    }

    /// The counters of each client's installed policy.
    fn evaluations(&self) -> Vec<Arc<rustbgpd_policy::PolicyHitCounters>> {
        (0..self.clients.len())
            .filter_map(|client| self.manager.export_policy_for(self.peer(client)))
            .map(|chain| Arc::clone(chain.hit_counters()))
            .collect()
    }

    fn sent(&self, client: usize) -> Sent {
        let kept = records(&self.manager, self.peer(client), &[]);
        let mut blocked = BTreeMap::new();
        for (prefix, _) in kept.otc_blocked {
            *blocked.entry(prefix).or_default() += 1;
        }
        Sent {
            rows: self.clients[client].wire.paths(&[V4, V6]),
            denied: kept.denied,
            blocked,
        }
    }

    /// `other` had the same events.
    fn assert_same(&self, other: &Self, context: &str) {
        for client in 0..self.clients.len() {
            let (pages, turn) = (self.sent(client), other.sent(client));
            for prefix in pages.rows.keys().chain(turn.rows.keys()) {
                assert_eq!(
                    pages.rows.get(prefix),
                    turn.rows.get(prefix),
                    "{context}, client {client}: {prefix:?}, pages | one turn"
                );
            }
            assert_eq!(pages.denied, turn.denied, "{context}, client {client}");
            assert_eq!(pages.blocked, turn.blocked, "{context}, client {client}");
        }
    }
}

/// Reload every client and undo it. Returns the most policy evaluations in
/// one step, and in one command for each client that it applied.
fn most_evaluations(kind: Kind, routes: usize, clients: u8) -> u64 {
    let mut world = World::new(kind, clients, true, &[V4], routes);
    let all: Vec<_> = (0..usize::from(clients)).collect();
    let mut most = 0;
    for (rule, restore) in [(Rule::DenyEach(3), false), (Rule::Permit, true)] {
        for client in &mut world.clients {
            client.rule = rule;
        }
        let mut before = world.evaluations().iter().map(|c| c.evals()).collect();
        let mut counters = world.evaluations();
        let mut measure = |world: &mut World| {
            // A new policy has new counters.
            for (client, new) in world.evaluations().into_iter().enumerate() {
                let before: &mut Vec<u64> = &mut before;
                if !Arc::ptr_eq(&new, &counters[client]) {
                    (before[client], counters[client]) = (0, new);
                }
                let now = counters[client].evals();
                most = most.max(now - before[client]);
                before[client] = now;
            }
        };
        world.walk(&all, restore, &mut measure);
        while world.pending() {
            world.step();
            measure(&mut world);
        }
        world.settle();
    }
    most
}

/// No step and no command evaluates more than one page for a client, however
/// large the table and however many clients reload.
#[test]
fn a_reload_evaluates_one_page_per_step() {
    let mut found = Vec::new();
    for kind in KINDS {
        for (pages, clients) in [(4, 1), (16, 1), (4, 4)] {
            let routes = pages * REGISTRATION_PAGE_SIZE;
            let most = most_evaluations(kind, routes, clients);
            found.push((kind, routes, clients, most));
        }
    }
    // A client with Add-Path is sent two paths of each prefix.
    let page = 2 * u64::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    assert!(
        found.iter().all(|&(.., most)| most > 0 && most <= page),
        "(kind, routes, clients, most evaluations in a step), at most {page}: {found:?}"
    );
}

/// The pages send what one turn sends, no row twice, and an edit without
/// effect sends nothing.
#[test]
fn a_reload_sends_the_difference_only() {
    const ROUTES: usize = 3000;
    let _guard = PageSizeGuard::set(256, 1024);
    for kind in KINDS {
        let mut arms = [true, false].map(|paged| World::new(kind, 2, paged, &[V4, V6], ROUTES));
        for rule in [
            Rule::DenyEach(3),
            Rule::Med(7),
            Rule::Deny,
            Rule::Permit,
            Rule::DenyEach(1000),
        ] {
            for world in &mut arms {
                world.reload(&[0, 1], rule);
                assert_eq!(world.open(0), world.paged, "{kind:?} {rule:?}");
                world.settle();
                let repeats = world.clients.iter().map(|c| c.wire.repeats.len());
                assert_eq!(repeats.sum::<usize>(), 0, "{kind:?} {rule:?}");
            }
            arms[0].assert_same(&arms[1], &format!("{kind:?} {rule:?}"));
        }
        let world = &mut arms[0];
        // The change of one client takes the same way.
        for rule in [Rule::DenyEach(2), Rule::DenyEach(1000)] {
            world.edit(0, rule);
            assert!(world.open(0), "{kind:?} {rule:?}");
            world.settle();
        }
        world.clients[0].updates = 0;
        // Both deny the first prefix alone.
        world.edit(0, Rule::DenyEach(NAMED));
        world.edit(0, Rule::DenyEach(1000));
        // Permit all but one, with one more statement that matches nothing.
        world.edit(0, Rule::Shared(1000));
        world.settle();
        assert_eq!(world.clients[0].updates, 0, "{kind:?}");
    }
}

/// An undo restores a client in line, and starts one between its pages over.
#[test]
fn an_undo_halfway_restores_every_row() {
    let _guard = PageSizeGuard::set(64, 256);
    for kind in KINDS {
        let mut world = World::new(kind, 3, true, &[V4], 600);
        let before: Vec<_> = (0..3).map(|client| world.sent(client)).collect();
        world.reload(&[0, 1, 2], Rule::Med(9));
        for _ in 0..3 {
            world.step();
        }
        assert!((0..3).all(|client| world.open(client)));
        assert!(world.sent(0) != before[0] && world.sent(2) == before[2]);
        world.undo(&[0, 1, 2]);
        world.settle();
        for (client, before) in before.iter().enumerate() {
            assert!(world.sent(client) == *before, "{kind:?} client {client}");
        }
        assert_paced_fallbacks(
            &world.manager.metrics,
            &[("reload_build", "already_dirty", 1.0)],
        );
    }
}

/// An outbound refresh amid a reload sends every row that the client keeps
/// again, also those that the pages compared before it.
#[test]
fn an_outbound_refresh_amid_a_reload_sends_every_row() {
    let _guard = PageSizeGuard::set(16, 64);
    for kind in KINDS {
        for steps in [0, 3] {
            let mut world = World::new(kind, 1, true, &[V4], 200);
            world.reload(&[0], Rule::DenyEach(3));
            for _ in 0..steps {
                world.step();
            }
            let (reply, _result) = oneshot::channel();
            world.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer: world.peer(0),
                reply,
                done: None,
            });
            assert!(world.open(0), "{kind:?} after {steps} steps");
            world.settle();
            let again: BTreeSet<_> = world.clients[0].wire.repeats.iter().copied().collect();
            let held: BTreeSet<_> = world.sent(0).rows.into_keys().collect();
            assert_eq!(again, held, "{kind:?} after {steps} steps");
        }
    }
}

/// Reloads that arrive behind each page start the scan over eight times. The
/// next one goes out in one turn.
#[test]
fn a_ninth_restart_ends_in_one_turn() {
    let _guard = PageSizeGuard::set(64, 256);
    let mut arms = [true, false].map(|paged| World::new(Kind::OwnPolicy, 1, paged, &[V4], 600));
    for world in &mut arms {
        world.reload(&[0], Rule::Med(0));
        for med in 1..=9 {
            assert_eq!(world.open(0), world.paged, "restart {med}");
            world.step();
            world.reload(&[0], Rule::Med(med));
        }
        assert!(!world.open(0));
        world.settle();
    }
    assert_paced_fallbacks(
        &arms[0].manager.metrics,
        &[
            ("reload_build", "already_dirty", 8.0),
            ("reload_build", "lag", 1.0),
        ],
    );
    arms[0].assert_same(&arms[1], "nine restarts");
}

/// Clients in line get changes from the log within two rounds of steps, and
/// take no steps while the log has nothing for them.
#[test]
fn clients_in_line_get_changes_and_cost_no_steps() {
    const ROUTES: usize = 4000;
    const PAGE: usize = 100;
    const CLIENTS: usize = 4;
    let _guard = PageSizeGuard::set(PAGE, 4 * PAGE);
    for kind in KINDS {
        let mut world = World::new(kind, 4, true, &[V4], ROUTES);
        world.reload(&[0, 1, 2, 3], Rule::Med(5));
        world.step();
        // Neither carries OTC from its first source.
        let (gone, new) = (v4_prefix(ROUTES - 1), v4_prefix(ROUTES + 1));
        world.withdraw(0, [ROUTES - 1]);
        world.withdraw(1, [ROUTES - 1]);
        world.announce(0, [ROUTES + 1], 100);
        for _ in 0..2 * CLIENTS {
            world.step();
        }
        for client in 0..CLIENTS {
            let rows = world.sent(client).rows;
            let current = !rows.contains_key(&gone) && rows.contains_key(&new);
            assert_eq!(current, client != 0, "{kind:?} client {client}");
            assert!(world.open(client));
        }
        let steps = world.settle();
        let mut alone = World::new(kind, 1, true, &[V4], ROUTES);
        alone.reload(&[0], Rule::Med(5));
        let each = alone.settle();
        assert!(
            steps <= CLIENTS * each,
            "{kind:?}: {steps} steps, {each} alone"
        );
        assert_paced_fallbacks(&world.manager.metrics, &[]);
    }
}

/// A client that does not read holds back none of those behind it.
#[test]
fn a_stopped_reader_does_not_hold_the_next_client() {
    let _guard = PageSizeGuard::set(100, 400);
    for kind in KINDS {
        let mut world = World::new(kind, 3, true, &[V4], 1000);
        world.channel = 1;
        world.disconnect(0);
        world.connect(0);
        world.settle();
        world.clients[0].stopped = true;
        world.reload(&[0, 1, 2], Rule::Med(6));
        for _ in 0..200 {
            world.step();
        }
        assert_eq!([0, 1, 2].map(|c| world.open(c)), [true, false, false]);
        world.settle();
        let rows = [0, 1, 2].map(|client| world.sent(client).rows);
        assert!(rows[0] == rows[1] && rows[1] == rows[2], "{kind:?}");
    }
}

/// The old policy denied everything, so the client was sent nothing. A route
/// that leaves before the first page takes its denial along.
#[test]
fn a_denied_route_that_leaves_before_the_first_page_leaves_no_denial() {
    let _guard = PageSizeGuard::set(16, 64);
    for kind in KINDS {
        let mut world = World::new(kind, 1, true, &[V4], 200);
        world.reload(&[0], Rule::Deny);
        world.settle();
        assert!(world.sent(0).rows.is_empty() && !world.sent(0).denied.is_empty());
        world.reload(&[0], Rule::Permit);
        assert!(world.open(0));
        for source in 0..2 {
            world.withdraw(source, [7, 199]);
        }
        world.settle();
        assert!(world.sent(0).rows.len() > 100);
        assert_eq!(world.sent(0).denied, BTreeSet::new(), "{kind:?}");
    }
}

/// Until its pages are read, a client can still hold an injected route that
/// the new policy denies, so the route is pending.
#[test]
fn an_injected_route_is_pending_until_the_pages_are_read() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 200);
    let prefix = v4_prefix(1);
    let mut route = ibgp_route(prefix, SOURCES[0], orr_nh_x(), 200, Vec::new());
    (route.peer, route.origin_type) = (LOCAL_PEER, crate::route::RouteOrigin::Local);
    let (reply, mut result) = oneshot::channel();
    world
        .manager
        .handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
    world.settle();
    let export = |world: &mut World| {
        let (reply, mut page) = oneshot::channel();
        world
            .manager
            .handle_update(RibUpdate::QueryLocalRouteExport {
                keys: vec![Some((prefix, 0))],
                managed: None,
                resume: None,
                page_size: 100,
                reply,
            });
        let page = page.try_recv().unwrap().unwrap();
        let mut rows = page.routes.into_iter().flat_map(|route| route.peers);
        let row = rows.find(|row| row.peer == world.peer(0).addr()).unwrap();
        (row.disposition, row.reason)
    };
    assert_eq!(export(&mut world).0, RouteExportDisposition::Committed);
    world.reload(&[0], Rule::DenyEach(1));
    assert!(world.sent(0).rows.contains_key(&prefix));
    let (disposition, reason) = export(&mut world);
    assert_eq!(disposition, RouteExportDisposition::Pending);
    assert_eq!(reason, "outbound_resync");
    world.settle();
    assert!(!world.sent(0).rows.contains_key(&prefix));
    let (disposition, reason) = export(&mut world);
    assert_eq!(disposition, RouteExportDisposition::Withheld);
    assert_eq!(reason, "export_policy");
}

/// The other families of a client go out in the command's turn.
#[test]
fn a_mixed_client_pages_unicast_only() {
    let _guard = PageSizeGuard::set(16, 64);
    for kind in KINDS {
        let mut arms = [true, false].map(|paged| World::new(kind, 1, paged, &[V4, V6, EVPN], 100));
        for world in &mut arms {
            let mut update = received(SOURCES[0], 1, Vec::new(), Vec::new());
            if let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update {
                evpn_announced.push(make_evpn_imet(SOURCES[0], 7));
            }
            world.manager.handle_update(update);
            drain_route_chunks(&mut world.manager);
            world.settle();
            (world.clients[0].evpn, world.clients[0].updates) = (0, 0);
            world.reload(&[0], Rule::Med(3));
            let client = &world.clients[0];
            assert_eq!(client.evpn, 1, "{kind:?}");
            assert_eq!(client.updates == 0, world.paged, "{kind:?}");
            assert_eq!(world.open(0), world.paged);
            world.settle();
            assert_eq!(world.clients[0].evpn, 1, "{kind:?}");
        }
        arms[0].assert_same(&arms[1], &format!("{kind:?}"));
    }
}

/// Conditional advertisements keep a client out of the update groups, also
/// under a policy that it could share. Its reload takes the pages once, and
/// so does one that starts before the client has its first page.
#[test]
fn a_conditional_client_reloads_in_pages() {
    let _guard = PageSizeGuard::set(16, 64);
    let mut arms = [true, false].map(|paged| World::new(Kind::OwnPolicy, 1, paged, &[V4], 200));
    for world in &mut arms {
        let peer = world.peer(0);
        let (reply, _result) = oneshot::channel();
        world
            .manager
            .handle_update(RibUpdate::InstallConditionalAdvertisements {
                set: super::own_policy_first_table::cond_set(peer),
                prior_gates: BTreeMap::new(),
                swapping_datasets: Vec::new(),
                reply,
            });
        world.settle();
        for rule in [Rule::Shared(3), Rule::Shared(4), Rule::Permit] {
            world.reload(&[0], rule);
            assert!(world.manager.grouped_member_of(peer).is_none());
            assert_eq!(world.open(0), world.paged, "{rule:?}");
            world.settle();
        }
        world.disconnect(0);
        world.connect(0);
        assert_eq!(world.open(0), world.paged);
        world.reload(&[0], Rule::Shared(2));
        // The pages of the first table carry the new policy.
        assert_eq!(world.open(0), world.paged);
        assert!(!world.manager.loc_rib.private_reload_open(peer));
        world.settle();
        assert!(!world.open(0));
        assert_paced_fallbacks(&world.manager.metrics, &[]);
    }
    arms[0].assert_same(&arms[1], "conditional");
}

/// A reload that cannot go out in pages, or not to the end, says why.
#[test]
fn a_reload_in_one_turn_is_counted() {
    let _guard = PageSizeGuard::set(16, 64);
    // A prefix limit.
    let mut world = World::new(Kind::AddPath, 1, true, &[V4], 200);
    let peer = world.peer(0);
    install_limits(&mut world.manager, 1, peer, 500, 0);
    world.reload(&[0], Rule::DenyEach(3));
    assert!(!world.open(0));
    world.settle();
    assert_paced_fallbacks(
        &world.manager.metrics,
        &[("reload_build", "ineligible_shape", 1.0)],
    );
    // A move into a group between the pages.
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 200);
    world.reload(&[0], Rule::DenyEach(3));
    world.step();
    world.reload(&[0], Rule::Shared(4));
    assert!(!world.open(0) && world.manager.grouped_member_of(world.peer(0)).is_some());
    world.settle();
    let fallbacks = paced_fallbacks(&world.manager.metrics);
    let moved = ("reload_build".to_string(), "group_changed".to_string(), 1.0);
    assert!(fallbacks.contains(&moved), "{fallbacks:?}");
    // Growth that keeps moving the table under the scan.
    let mut world = World::new(Kind::Orr, 1, true, &[V4], 200);
    world.reload(&[0], Rule::DenyEach(3));
    let peer = world.peer(0);
    let most = super::super::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
    world.manager.loc_rib.set_first_table_rewinds(peer, most);
    world.step();
    assert!(!world.open(0));
    world.settle();
    assert_paced_fallbacks(&world.manager.metrics, &[("reload_build", "lag", 1.0)]);
}

/// A route removed before its bucket is visited is now only in the log.
/// The policy denies it too. A clean status must not precede its withdrawal.
#[test]
fn private_reload_stays_pending_for_routes_missing_from_the_scan() {
    let _guard = PageSizeGuard::set(1024, 4096);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 16_384);
    let peer = world.peer(0);
    world.reload(&[0], Rule::Deny);
    assert!(world.open(0));
    // Admit at most 32 keys per step, including the cursor step immediately
    // after discovery. The writer still reads every envelope in order.
    let spent = crate::OutboundCharge::new(
        &world.manager.outbound_credit_handle(peer),
        world.manager.outbound_row_credit() - 64,
    );
    world.withdraw(0, 0..4096);
    world.withdraw(1, 0..4096);
    assert!(world.open(0));
    for _ in 0..2048 {
        world.step();
        if world.manager.outbound_convergence().pending_peers == 0 {
            break;
        }
    }
    assert_eq!(world.manager.outbound_convergence().pending_peers, 0);
    let state = world.manager.neighbor_rib_snapshot(peer).outbound_resync;
    assert!(!state.pending);
    assert_eq!(
        world.sent(0).rows.len(),
        0,
        "reported converged before all denied routes were withdrawn"
    );
    drop(spent);
    world.settle();
    assert_eq!(world.sent(0).rows.len(), 0);
}

/// The policy changes while the first table of a client is open. Its pages carry
/// the new policy, and what the old one let through is pending until it left.
#[test]
fn a_change_amid_a_first_table_stays_pending_until_every_denied_route_left() {
    let _guard = PageSizeGuard::set(64, 256);
    for kind in KINDS {
        let mut world = World::new(kind, 1, true, &[V4], 1200);
        world.disconnect(0);
        world.connect(0);
        while world.sent(0).rows.len() < 600 {
            world.step();
        }
        assert!(world.open(0));
        world.reload(&[0], Rule::Deny);
        let peer = world.peer(0);
        let _spent = crate::OutboundCharge::new(
            &world.manager.outbound_credit_handle(peer),
            world.manager.outbound_row_credit() - 8,
        );
        for source in 0..2 {
            world.withdraw(source, 0..1200);
        }
        assert_eq!(world.manager.outbound_convergence().pending_peers, 1);
        // Each step compares the status with what the client holds.
        while world.pending() {
            world.step();
        }
        assert!(world.sent(0).rows.is_empty());
    }
}

/// Routes change faster than the client reads. Its End-of-RIB follows what was
/// logged by the end of its table, however often a dataset changes meanwhile.
#[test]
fn dataset_updates_do_not_hold_back_end_of_rib() {
    let _guard = PageSizeGuard::set(64, 256);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 1000);
    world.disconnect(0);
    world.clients[0].rule = Rule::Listed;
    world.connect(0);
    world.manager.outbound_row_credit_override = Some(16);
    let mut turns = 0;
    while !world.clients[0].wire.markers.contains_key(&V4) {
        assert!(turns < 1000, "no End-of-RIB after {turns} turns");
        let (round, from) = (turns / 56, turns % 56 * 16);
        world.announce(0, 100 + from..116 + from, [100, 101][round % 2]);
        if turns % 50 == 0 {
            world.refresh_dataset(1 + turns / 50 % 3, false);
        }
        world.step();
        turns += 1;
    }
    world.settle();
    assert_eq!(world.clients[0].wire.markers[&V4], 1);
}

/// One prefix can have more paths than the pages of a step may join. It goes out
/// in the pieces of any other large update.
#[test]
fn a_page_beyond_the_join_limit_is_split() {
    const PATHS: u32 = 1500;
    let _guard = PageSizeGuard::set(64, 256);
    let mut world = World::new(Kind::AddPath, 1, true, &[V4], 1000);
    world.manager.outbound_row_credit_override = Some(2048);
    world.paths = u32::MAX;
    let routes = (1..=PATHS).map(|path_id| {
        let mut route = ibgp_route(v4_prefix(0), SOURCES[0], orr_nh_x(), 100, Vec::new());
        route.path_id = path_id;
        route
    });
    world
        .manager
        .handle_update(received(SOURCES[0], 1, routes.collect(), Vec::new()));
    drain_route_chunks(&mut world.manager);
    world.disconnect(0);
    world.connect(0);
    world.settle();
    world.clients[0].stopped = true;
    world.reload(&[0], Rule::Med(5));
    assert!(world.open(0));
    let mut sizes: Vec<usize> = Vec::new();
    for _ in 0..100 {
        sizes.extend(queued(&mut world, 0).iter().map(size));
        world.step();
    }
    assert!(!world.open(0));
    assert!(sizes.iter().sum::<usize>() >= PATHS as usize, "{sizes:?}");
    assert!(
        sizes
            .iter()
            .all(|&size| size <= crate::outbound_credit::CHUNK_ROWS),
        "{sizes:?}"
    );
}

/// A client that stops reading between its pages falls off the change log.
#[test]
fn a_stopped_reader_falls_off_the_change_log() {
    let _guard = PageSizeGuard::set(256, 1024);
    let mut arms = [true, false].map(|paged| World::new(Kind::AddPath, 1, paged, &[V4], 1000));
    for world in &mut arms {
        world.reload(&[0], Rule::DenyEach(3));
        world.step();
        let peer = world.peer(0);
        let _spent = crate::OutboundCharge::new(
            &world.manager.outbound_credit_handle(peer),
            world.manager.outbound_row_credit(),
        );
        for round in 10..50 {
            world.announce(2, round * 1000..(round + 1) * 1000, 100);
            world.withdraw(2, round * 1000..(round + 1) * 1000);
        }
        assert!(!world.open(0));
    }
    assert_paced_fallbacks(
        &arms[0].manager.metrics,
        &[("owed_rows", "owed_row_cap", 1.0)],
    );
    for world in &mut arms {
        world.settle();
    }
    arms[0].assert_same(&arms[1], "off the log");
}

/// A policy change is as old as a resync that is still owed, not as one that
/// ended.
#[tokio::test(start_paused = true)]
async fn a_policy_change_does_not_take_the_age_of_an_ended_resync() {
    let _guard = PageSizeGuard::set(256, 1024);
    let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 1000);
    let peer = world.peer(0);
    let ended = crate::manager::DirtyEpisode::start();
    world.manager.dirty_since.insert(peer, ended);
    tokio::time::advance(Duration::from_secs(7)).await;
    world.reload(&[0], Rule::DenyEach(3));
    assert!(world.manager.loc_rib.private_reload_open(peer));
    let status = world.manager.neighbor_rib_snapshot(peer).outbound_resync;
    assert_eq!(status.dirty_secs, Some(0));
    world.settle();

    world.disconnect(0);
    world.connect(0);
    assert!(world.open(0));
    assert!(world.manager.mark_outbound_dirty(peer));
    let owed = world.manager.dirty_since[&peer].since;
    tokio::time::advance(Duration::from_secs(7)).await;
    world.manager.unsettle(peer);
    assert_eq!(world.manager.private_reload_since(peer), Some(owed));
}

/// A full resync that replaces a reload keeps its age.
#[tokio::test(start_paused = true)]
async fn a_resync_in_place_of_a_reload_is_as_old_as_the_reload() {
    let _guard = PageSizeGuard::set(256, 1024);
    let mut ages = Vec::new();
    for way in ["off the log", "refused", "joins a group"] {
        let mut world = World::new(Kind::OwnPolicy, 1, true, &[V4], 1000);
        world.reload(&[0], Rule::DenyEach(3));
        world.step();
        assert!(world.open(0));
        tokio::time::advance(Duration::from_secs(7)).await;
        let peer = world.peer(0);
        // The client does not read, so what it needs cannot go out at once.
        let _spent = crate::OutboundCharge::new(
            &world.manager.outbound_credit_handle(peer),
            world.manager.outbound_row_credit(),
        );
        match way {
            "off the log" => {
                for round in 10..50 {
                    world.announce(2, round * 1000..(round + 1) * 1000, 100);
                    world.withdraw(2, round * 1000..(round + 1) * 1000);
                }
            }
            "refused" => {
                let failure =
                    crate::manager::distribution::OutboundCommitFailure::WriterUnavailable;
                world.manager.owing_fallback(peer, failure);
            }
            _ => {
                let writer = world.manager.outbound_peers[&peer].clone();
                while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
                let (reply, _result) = oneshot::channel();
                world
                    .manager
                    .handle_update(RibUpdate::ReplacePeerExportPolicy {
                        peer,
                        expected_registration: None,
                        export_policy: None,
                        reply,
                    });
                assert!(world.manager.grouped_member_of(peer).is_some());
            }
        }
        assert!(world.manager.dirty_peers.contains(&peer), "{way}");
        assert_eq!(world.manager.private_reload_since(peer), None, "{way}");
        let status = world.manager.neighbor_rib_snapshot(peer).outbound_resync;
        ages.push(status.dirty_secs);
    }
    assert_eq!(ages, [Some(7); 3]);
}

/// A helper was sent no rows under the old policy. Its new table waits
/// behind a second client, but the delta log already drains.
#[tokio::test(start_paused = true)]
async fn grace_marker_waits_for_private_reload_not_just_log_sweep() {
    let _guard = PageSizeGuard::set(32, 128);
    let mut w = World::new(Kind::OwnPolicy, 2, true, &[V4], 256);
    let peer = w.peer(1);
    w.disconnect(1);
    w.clients[1].rule = Rule::Deny;
    w.manager = w.manager.with_eor_grace(super::eor_grace::grace(&[peer]));
    w.manager
        .handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: w.clients[1].session + 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: vec![],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
    w.connect(1);
    w.settle();
    assert!(w.manager.eor_pending(peer).contains(&V4));
    w.reload(&[0, 1], Rule::Med(42));
    assert!(w.open(1));
    let deadline = w.manager.next_eor_grace_deadline().unwrap();
    w.manager.expire_eor_grace(deadline);
    assert!(w.manager.eor_pending(peer).contains(&V4));
    assert_eq!(w.manager.next_first_table(), Some(w.peer(0)));
    let n = crate::outbound_credit::CHUNK_ROWS;
    w.announce(0, 256..256 + 2 * n, 100);
    assert!(w.manager.owing_peer_step(peer));
    w.read();
    w.announce(0, [256 + 2 * n], 100);
    for _ in 0..8 {
        w.manager.owing_peer_step(peer);
        w.read();
    }
    assert!(w.open(1));
    assert!(!w.sent(1).rows.contains_key(&v4_prefix(1)));
    assert!(!w.clients[1].wire.markers.contains_key(&V4));
    w.settle();
    assert!(w.sent(1).rows.contains_key(&v4_prefix(1)));
    assert_eq!(w.clients[1].wire.markers[&V4], 1);
}

/// What `client` was sent and has not read.
fn queued(world: &mut World, client: usize) -> Vec<OutboundRouteUpdate> {
    let client = &mut world.clients[client];
    let sent: Vec<_> = std::iter::from_fn(|| client.output.try_recv().ok()).collect();
    for update in &sent {
        client.wire.take(update, &|_, _| ());
    }
    sent
}

/// The rows that an update is charged for.
fn size(update: &OutboundRouteUpdate) -> usize {
    update.announce.len() + update.withdraw.len() + update.otc_blocked.len()
}

/// One step reads every page of a reload, and of a first table. They are one
/// update, up to a limit, and End-of-RIB follows the last.
#[test]
fn the_pages_of_a_step_are_one_update() {
    let _guard = PageSizeGuard::set(64, 256);
    for kind in KINDS {
        for (routes, limit) in [(1500, 1 << 20), (1500, 2000), (18_000, 1 << 20)] {
            let mut world = World::new(kind, 1, true, &[V4], routes);
            world.clients[0].stopped = true;
            let most = JOINED_ROWS.min(limit / 2);
            join_pages(&mut world.manager, limit);
            for first in [false, true] {
                // The first table of an own policy goes out in one turn.
                if first && kind == Kind::OwnPolicy {
                    continue;
                }
                if first {
                    world.disconnect(0);
                    world.connect(0);
                    world.clients[0].stopped = true;
                } else {
                    world.reload(&[0], Rule::Med(3));
                }
                let mut rows = Vec::new();
                let mut marked = false;
                while world.pending() {
                    let _ = world.manager.resync_dirty_peers(true);
                    for update in queued(&mut world, 0) {
                        assert!(!marked, "{kind:?}: an update behind End-of-RIB");
                        marked |= !update.end_of_rib.is_empty();
                        rows.extend((size(&update) != 0).then(|| size(&update)));
                    }
                }
                let context = format!("{kind:?}, {routes} routes, first {first}: {rows:?}");
                assert_eq!(marked, first, "{context}");
                assert!(
                    !world.open(0) && rows.iter().all(|&rows| rows <= most),
                    "{context}"
                );
                // A page more would not have fit, or the credit was spent.
                let total: usize = rows.iter().sum();
                assert!(total > routes / 2, "{context}");
                assert!(
                    rows.len() <= total.div_ceil(most - 256) + total / limit,
                    "{context}"
                );
                assert_eq!(world.clients[0].wire.repeats.len(), 0, "{context}");
            }
        }
    }
}

/// The writer fills up, runs out of credit or goes away amid the pages of a
/// step. What it took is one update, charged row for row. The other rows stay
/// owed, and go out once.
#[test]
fn a_writer_that_stops_amid_joined_pages_loses_no_row() {
    const ROUTES: usize = 1500;
    let _guard = PageSizeGuard::set(64, 256);
    for kind in KINDS {
        for (channel, credit) in [(1, 1 << 20), (2, 400), (3, 400), (4096, 300)] {
            for first in [false, true] {
                // The first table of an own policy goes out in one turn.
                if first && kind == Kind::OwnPolicy {
                    continue;
                }
                let context =
                    format!("{kind:?}, channel {channel}, credit {credit}, first {first}");
                let mut world = World::new(kind, 1, true, &[V4], ROUTES);
                let whole = world.sent(0).rows;
                let peer = world.peer(0);
                world.channel = channel;
                world.disconnect(0);
                world.connect(0);
                world.settle();
                assert_eq!(world.sent(0).rows, whole);
                join_pages(&mut world.manager, credit);
                if first {
                    world.disconnect(0);
                    world.connect(0);
                } else {
                    world.reload(&[0], Rule::Med(3));
                }
                world.clients[0].stopped = true;
                let mut steps = 0;
                while world.pending() {
                    let _ = world.manager.resync_dirty_peers(true);
                    // Full: another step sends nothing.
                    let _ = world.manager.resync_dirty_peers(true);
                    let charged = world.manager.outbound_credit_rows(peer);
                    let sent = queued(&mut world, 0);
                    let rows = sent.iter().map(size);
                    assert_eq!(rows.sum::<usize>(), charged, "{context}");
                    assert!(charged < credit + 2 * 256, "{context}: {charged}");
                    drop(sent);
                    assert_eq!(world.manager.outbound_credit_rows(peer), 0, "{context}");
                    steps += 1;
                    assert!(steps < 200, "{context}");
                }
                assert!(steps > 1, "{context}");
                assert_eq!(world.clients[0].wire.repeats.len(), 0, "{context}");
                let sent = world.sent(0).rows;
                assert!(sent.keys().eq(whole.keys()), "{context}");
                assert_eq!(sent == whole, first, "{context}");
                // The session ends amid the pages.
                world.reload(&[0], Rule::Med(4));
                world.clients[0].output = mpsc::channel(1).1;
                let _ = world.manager.resync_dirty_peers(true);
                assert_eq!(world.manager.outbound_credit_rows(peer), 0, "{context}");
                world.disconnect(0);
                world.clients[0].rule = Rule::Permit;
                world.connect(0);
                world.settle();
                assert_eq!(world.sent(0).rows, whole, "{context}");
            }
        }
    }
}

/// Takes every free slot of the channel when a page is staged behind one that
/// is held, after the step found room.
struct FillAmidPages {
    encoder: Arc<dyn crate::update::ExactExportEncoder>,
    sender: mpsc::Sender<OutboundRouteUpdate>,
    taken: std::sync::Mutex<Option<Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>>>,
}

impl crate::update::ExactExportEncoder for FillAmidPages {
    fn owner_id(&self) -> u64 {
        self.encoder.owner_id()
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        let mut taken = self.taken.lock().unwrap();
        if taken.is_none() && self.sender.capacity() < self.sender.max_capacity() {
            let free = std::iter::from_fn(|| self.sender.clone().try_reserve_owned().ok());
            *taken = Some(free.collect());
        }
        self.encoder.snapshot()
    }
}

/// The send of the second page is refused. The first goes out alone, and the
/// second stays owed.
#[test]
fn a_refused_page_goes_out_later() {
    let _guard = PageSizeGuard::set(64, 256);
    for kind in KINDS {
        let mut world = World::new(kind, 1, true, &[V4], 1500);
        let peer = world.peer(0);
        let encoder = Arc::new(FillAmidPages {
            encoder: Arc::clone(&world.manager.peer_export_encoders[&peer]),
            sender: world.manager.outbound_peers[&peer].clone(),
            taken: std::sync::Mutex::new(None),
        });
        world
            .manager
            .peer_export_encoders
            .insert(peer, Arc::clone(&encoder) as _);
        join_pages(&mut world.manager, 1 << 20);
        world.reload(&[0], Rule::Med(3));
        world.clients[0].stopped = true;
        let _ = world.manager.resync_dirty_peers(true);
        assert!(!encoder.taken.lock().unwrap().as_ref().unwrap().is_empty());
        let charged = world.manager.outbound_credit_rows(peer);
        let sent = queued(&mut world, 0);
        assert_eq!(sent.len(), 1, "{kind:?}");
        assert_eq!(size(&sent[0]), charged, "{kind:?}");
        assert!((1..=128).contains(&charged), "{kind:?}: {charged}");
        drop(sent);
        *encoder.taken.lock().unwrap() = Some(Vec::new());
        world.settle();
        let mut turn = World::new(kind, 1, false, &[V4], 1500);
        turn.reload(&[0], Rule::Med(3));
        turn.settle();
        world.assert_same(&turn, &format!("{kind:?}"));
        assert_eq!(world.clients[0].wire.repeats.len(), 0, "{kind:?}");
    }
}

const EVENTS: [&str; 16] = [
    "announce",
    "withdraw",
    "reload",
    "edit",
    "undo",
    "route refresh",
    "outbound refresh",
    "reconnect",
    "topology",
    "source departure",
    "reload hold",
    "dataset",
    "slow",
    "prefix limit",
    "stop reading",
    "outbound route filter",
];

/// What came amid the pages of a reload that a selection hold met.
const AMID_HOLD: [&str; 5] = [
    "the hold begins again",
    "a reload in the hold",
    "an undo in the hold",
    "End-of-RIB ends the hold",
    "the timer ends the hold",
];

/// The hold begins, begins again or ends on both arms, or a reload in it is
/// undone, most often amid the pages of one.
fn hold_event(arms: &mut [World; 2], holds: &mut Rng, met: &mut BTreeMap<&'static str, usize>) {
    let all: Vec<_> = (0..arms[0].clients.len()).collect();
    let (event, neighbor) = (holds.next(10), holds.next(2));
    let n = holds.next(9);
    if !arms[0].amid_reload() && holds.next(4) != 0 {
        let rule = [
            Rule::Med(u32::try_from(n).unwrap()),
            Rule::DenyEach(1 + n % 4),
        ][n % 2];
        // One that was connected before the hold reloads in one turn.
        let again = arms[0].held() && holds.next(4) != 0;
        for world in &mut *arms {
            for client in all.iter().copied().filter(|_| again) {
                world.disconnect(client);
                world.connect(client);
            }
            // Not to the end: a policy reload hold can keep a table back.
            (0..if again { 60 } else { 0 }).for_each(|_| world.step());
            world.reload(&all, rule);
        }
        *met.entry(AMID_HOLD[1]).or_default() +=
            usize::from(arms[0].held() && arms[0].amid_reload());
    }
    // A lost collision begins a release, and the next session holds it again.
    let events = if matches!(event, 0..=3) { 2 } else { 1 };
    for at in 0..events {
        let steps = [0, 1, 1, 4][holds.next(4)];
        for world in &mut *arms {
            (0..steps).for_each(|_| world.step());
            world.finish_delivery();
        }
        let (amid, was) = (arms[0].amid_reload(), arms[0].held());
        for world in &mut *arms {
            match event {
                0..=3 if at == 0 => world.collide(neighbor),
                0..=4 => world.hold(neighbor),
                5..=7 => world.undo(&all),
                8 => world.end_hold(),
                _ => world.manager.expire_selection_deferral(),
            }
            world.read();
            world.assert_status_is_true();
        }
        let what = match (event, was, arms[0].held()) {
            (0..=4, false, true) => 0,
            (5..=7, true, true) => 2,
            (8, true, false) => 3,
            (9, true, false) => 4,
            _ => continue,
        };
        *met.entry(AMID_HOLD[what]).or_default() += usize::from(amid);
    }
}

const RESENDS: [&str; 5] = [
    "a resend amid the pages",
    "a resend of a client behind",
    "a lost log amid a reload",
    "a lost log amid old rows",
    "a lost log",
];

/// Clients are sent everything again, or lose the change log on both arms.
fn resend_event(
    arms: &mut [World; 2],
    asked: &mut Rng,
    waits: &mut Vec<oneshot::Receiver<()>>,
    met: &mut BTreeMap<&'static str, usize>,
) {
    let client = asked.next(arms[0].clients.len());
    let (event, count) = (asked.next(6), 1 + asked.next(2));
    for _ in 0..asked.next(3) {
        arms.iter_mut().for_each(World::step);
    }
    let peer = arms[0].peer(client);
    let amid = arms[0].open(client);
    let sweeps = arms[0].manager.reads_old_rows(peer);
    let behind = arms[0].manager.dirty_peers.contains(&peer);
    for world in arms {
        world.finish_delivery();
        match event {
            0 | 1 => {
                for _ in 0..count {
                    let state = &mut world.clients[client];
                    state.resend = state.wire.paths(&[V4, V6]).into_keys().collect();
                    waits.push(world.resend(client, event == 0));
                }
                for (at, seen) in [amid, behind].into_iter().enumerate() {
                    *met.entry(RESENDS[at]).or_default() += usize::from(seen && world.paged);
                }
            }
            2 | 3 if world.manager.lose_change_log(peer) && world.paged => {
                for (at, seen) in [amid, sweeps, true].into_iter().enumerate() {
                    *met.entry(RESENDS[2 + at]).or_default() += usize::from(seen);
                }
            }
            _ => {}
        }
        world.read();
        world.assert_status_is_true();
    }
}

/// One random history on both arms. `met` counts the events that came amid
/// the pages of a reload. `beside_hold`: selection of IPv6 is held for
/// restarting neighbors, which connect, collide and send End-of-RIB in between.
/// `resends`: clients are also sent everything again and lose the change log.
#[expect(
    clippy::too_many_lines,
    reason = "one random history with every event, on both arms"
)]
fn history(seed: u64, beside_hold: bool, resends: bool, met: &mut BTreeMap<&'static str, usize>) {
    let kind = KINDS[usize::try_from(seed % 3).unwrap()];
    let mut rng = Rng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
    let number = [1, 2, 3, 4][rng.next(4)];
    let clients = usize::from(number);
    let families: &[_] = if rng.next(2) == 0 && !beside_hold {
        &[V4]
    } else {
        &[V4, V6]
    };
    let mut arms = [true, false].map(|paged| World::new(kind, number, paged, families, 20));
    // Takes effect when a client connects again.
    arms[0].channel = [1, 2, 4096][rng.next(3)];
    // Every other seed reads several pages in a step.
    if seed % 2 == 1 {
        join_pages(&mut arms[0].manager, 4 + rng.next(5) * 6);
    }
    let filters = rng.next(4) == 0;
    for world in arms.iter_mut().filter(|_| filters) {
        world.filters = true;
        for client in 0..clients {
            world.disconnect(client);
            world.connect(client);
        }
        world.settle();
    }
    // Drawn apart from the rest, which keeps the histories of known seeds.
    let mut more = Rng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    if seed % 4 == 2 {
        // Room for a few rows, so that the change log goes out in parts too.
        arms[0].manager.outbound_row_credit_override = Some(2 + more.next(6));
    }
    if seed % 4 == 1 {
        for world in &mut arms {
            for client in &mut world.clients {
                client.rule = Rule::DenyEach(1 + seed.to_le_bytes()[0] as usize % 3);
            }
            world.start_grace();
        }
    }
    let mut holds = Rng::new(seed.wrapping_mul(0x5851_f42d_4c95_7f2d));
    if beside_hold {
        for world in &mut arms {
            world.allow_hold();
            world.hold(0);
        }
    }
    let (mut square, mut step, mut held) = (true, 2, false);
    let mut rest = 5;
    let mut slow = vec![false; clients];
    let mut asked = Rng::new(seed.wrapping_mul(0xd6e8_feb8_6659_fd93));
    let mut waits = Vec::new();
    for _ in 0..24 {
        for _ in 0..rng.next(4) {
            arms.iter_mut().for_each(World::step);
        }
        arms.iter_mut().for_each(World::finish_delivery);
        // A few more events behind the hold are enough.
        rest -= usize::from(beside_hold && !arms.iter().any(World::may_hold));
        if rest == 0 {
            break;
        }
        if beside_hold && holds.next(2) == 0 {
            hold_event(&mut arms, &mut holds, met);
        }
        if resends {
            resend_event(&mut arms, &mut asked, &mut waits, met);
        }
        let client = rng.next(clients);
        let some: Vec<_> = (0..clients).filter(|_| rng.next(3) != 0).collect();
        let rule = match rng.next(8) {
            0 => Rule::Permit,
            1 => Rule::Deny,
            2 | 3 => Rule::DenyEach(1 + rng.next(4)),
            4 => Rule::Med(u32::try_from(rng.next(3)).unwrap()),
            5 => Rule::Listed,
            6 => Rule::Shared(2 + rng.next(3)),
            _ => Rule::DenyEach(5),
        };
        let source = rng.next(3);
        let count = [1, 1, 3, 12][rng.next(4)];
        let indices: Vec<_> = (0..count).map(|_| rng.next(30)).collect();
        let rank = [90, 100, 110][rng.next(3)];
        let limit = [0, 3, 12, 400][rng.next(4)];
        let whole = rng.next(2) == 0;
        let event = [
            0, 0, 0, 1, 1, 2, 2, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14, 15, 15, 15,
        ][rng.next(if filters { 25 } else { 22 })];
        let end_grace = more.next(8) == 0;
        let amid = arms[0].amid_reload();
        *met.entry(EVENTS[event]).or_default() += usize::from(amid);
        for world in &mut arms {
            let peer = world.peer(client);
            match event {
                0 => world.announce(source, indices.clone(), rank),
                1 if seed % 4 == 2 => {
                    (0..3).for_each(|source| world.withdraw(source, indices.clone()));
                }
                1 => world.withdraw(source, indices.clone()),
                2 => world.reload(&some, rule),
                3 => world.edit(client, rule),
                4 => world.undo(&some),
                5 => world.manager.handle_update(RibUpdate::RouteRefreshRequest {
                    peer,
                    session_id: world.clients[client].session,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }),
                6 => {
                    let (reply, _result) = oneshot::channel();
                    world.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                        peer,
                        reply,
                        done: None,
                    });
                }
                7 => {
                    // A session can also replace one that has not ended.
                    if whole {
                        world.disconnect(client);
                    }
                    world.connect(client);
                }
                8 => world.manager.handle_update(topology(!square)),
                9 => {
                    world.manager.handle_update(RibUpdate::PeerDown {
                        peer: peer_v4(SOURCES[source]),
                        session_id: world.source_sessions[source],
                    });
                    world.step();
                    while seed % 4 == 3 && world.manager.source_departure.is_some() {
                        world.step();
                    }
                    drain_source_departure(&mut world.manager);
                    world.source_sessions[source] += 1;
                    let session = world.source_sessions[source];
                    register_rr_source(&mut world.manager, SOURCES[source], session);
                    drain_route_chunks(&mut world.manager);
                    world.announce(source, indices.clone(), rank);
                }
                10 => {
                    let peers = some.iter().filter(|_| !held);
                    let peers = peers.filter_map(|&c| world.peer(c).endpoint()).collect();
                    let (reply, _result) = oneshot::channel();
                    world
                        .manager
                        .handle_update(RibUpdate::SetExportReloadHolds { peers, reply });
                }
                11 => world.refresh_dataset(1 + step % 4, whole),
                12 => world.manager.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: world.clients[client].session,
                    slow: !slow[client],
                }),
                13 => {
                    world.transaction += 1;
                    let transaction = world.transaction;
                    install_limits(&mut world.manager, transaction, peer, limit, limit);
                }
                14 => world.clients[client].stopped ^= world.paged,
                _ => world.filter(client, indices[0]),
            }
            world.read();
            world.assert_status_is_true();
            if end_grace {
                world.end_grace();
            }
        }
        match event {
            7 => slow[client] = false,
            8 => square = !square,
            10 => held = !held,
            11 => step = 1 + step % 4,
            12 => slow[client] ^= true,
            _ => {}
        }
    }
    for world in &mut arms {
        let (reply, _result) = oneshot::channel();
        world
            .manager
            .handle_update(RibUpdate::SetExportReloadHolds {
                peers: BTreeSet::new(),
                reply,
            });
        // A limit admits what came first, which the pages may change.
        world.transaction += 1;
        let (transaction, peer) = (world.transaction, world.peer(0));
        install_limits(&mut world.manager, transaction, peer, 0, 0);
        world.end_grace();
        world.settle();
    }
    if beside_hold {
        if arms.iter().all(World::held) {
            let [pages, turn] = &arms;
            for (pages, turn) in pages.clients.iter().zip(&turn.clients) {
                assert_eq!(
                    pages.wire.paths(&[V4]),
                    turn.wire.paths(&[V4]),
                    "seed {seed} {kind:?}, {} in the hold",
                    pages.address
                );
            }
        }
        for world in &mut arms {
            if seed % 2 == 0 {
                world.end_hold();
            }
            world.manager.expire_selection_deferral();
            world.settle();
        }
    }
    arms[0].assert_same(&arms[1], &format!("seed {seed} {kind:?}"));
    for (client, state) in arms[0].clients.iter().enumerate() {
        let held = state.wire.paths(&[V4, V6]);
        let old: Vec<_> = (state.resend.iter().filter(|p| held.contains_key(p))).collect();
        assert!(
            !resends || old.is_empty(),
            "seed {seed} {kind:?}, client {client}: {old:?}"
        );
    }
    for mut done in waits {
        let ended = Err(oneshot::error::TryRecvError::Closed);
        assert_eq!(done.try_recv(), ended, "seed {seed}: a slot is still held");
    }
    if beside_hold {
        for client in 0..clients {
            let wire = &arms[0].clients[client].wire;
            let markers = [V4, V6].map(|family| wire.markers.get(&family).copied());
            assert_eq!(markers, [Some(1); 2], "seed {seed}, client {client}");
            // A new session has none of what came before.
            if !filters {
                arms[1].disconnect(client);
                arms[1].connect(client);
            }
        }
        arms[1].settle();
        for client in 0..clients {
            // The routes only: a group does not record its denials by client.
            let [pages, new] = [0, 1].map(|arm| arms[arm].sent(client).rows);
            assert_eq!(pages, new, "seed {seed} {kind:?}, new session {client}");
        }
    }
}

/// Whatever happens before, between and behind its pages, each client ends
/// with what one-turn reloads send it.
#[test]
fn random_histories_match_one_turn_reloads() {
    let _guard = PageSizeGuard::set(3, 12);
    let mut met = BTreeMap::new();
    // In 1760 a route leaves that was denied to a client before its first page.
    // In 2337 a grace period ends between the pages of a reload.
    for seed in (0..600).chain([1760, 2337]) {
        history(seed, false, false, &mut met);
    }
    for event in EVENTS {
        assert!(met[event] >= 20, "too few amid a reload: {met:?}");
    }
}

/// The same with forced resends and lost change logs in between. A long run
/// chooses the histories: `RESEND_FIRST=1000 RESEND_SEEDS=3000`.
#[test]
fn random_histories_with_resends_match_one_turn_resends() {
    let _guard = PageSizeGuard::set(3, 12);
    let mut met = BTreeMap::new();
    let first = setting("RESEND_FIRST", 0);
    let seeds = setting("RESEND_SEEDS", 200);
    (first..first + seeds).for_each(|seed| history(seed, seed % 5 == 4, true, &mut met));
    eprintln!("{met:?}");
    for event in RESENDS {
        let count = met.get(event).copied().unwrap_or(0);
        assert!(count >= 20 || seeds < 200, "too few: {met:?}");
    }
}

/// The same while IPv6 is held for a restarted neighbor and IPv4 is not. A
/// long run chooses the histories: `HOLD_FIRST=1000 HOLD_SEEDS=3000`.
#[test]
fn random_histories_beside_a_hold_match_one_turn_reloads() {
    let _guard = PageSizeGuard::set(3, 12);
    let mut met = BTreeMap::new();
    let first = setting("HOLD_FIRST", 0);
    let seeds = setting("HOLD_SEEDS", 100);
    (first..first + seeds).for_each(|seed| history(seed, true, false, &mut met));
    for event in AMID_HOLD {
        let count = met.get(event).copied().unwrap_or(0);
        assert!(count >= 20 || seeds < 100, "too few amid a reload: {met:?}");
    }
    eprintln!("{met:?}");
}
