//! Random histories after our own planned restart.
//!
//! Two sources and four clients come back, leave, change and restart
//! themselves while the selection hold, the wait for returning neighbors and
//! the replay grace window hold End-of-RIB. Injected blackholes and `FlowSpec`
//! rules come and go, large tables turn stale in pages, and queues fill up.
//! Each history runs one real actor under a paused clock.
//!
//! A client that is a Graceful Restart helper keeps the rows of an ended
//! session as stale until End-of-RIB. After every step its table must agree
//! with what RFC 4724 and the reference documentation promise:
//!
//! - no End-of-RIB arrives while a neighbor is still waited for or the
//!   client's replay grace window is open, and each family's arrives in the
//!   end;
//! - no End-of-RIB, withdrawal or route refresh takes away a route a live
//!   source announces;
//! - no enhanced refresh begins before the family's first End-of-RIB;
//! - an injected blackhole or rule reaches the client during a hold, and a
//!   deleted one leaves it;
//! - in the end the table equals what the same client gets on a new session,
//!   either after every stale timer or while routes are still retained, and
//!   a route refresh sends it again.
//!
//! `BEHIND_CLIENT_SEEDS=FIRST..END` selects other seeds, as in the parent
//! module. A failure is shrunk by deleting events and printed with its setup.
//!
//! These histories rarely notice when stale losing routes are not re-selected
//! for a client that is sent more than winners. The `restart_entry` test
//! `receivers_that_rank_losers_keep_the_full_entry` checks that directly.
//!
//! Not modeled: RT-Constrain, `VPNv6`, VPN `FlowSpec`, BGP-LS, ORF, ORR,
//! route-server control, leases, prefix limits and replay-complete signals.

use super::*;
use crate::{
    EorGraceConfig, EorGracePeerConfig, SelectionDeferralConfig, SelectionDeferralWaiterConfig,
};
use rustbgpd_wire::COMMUNITY_BLACKHOLE;

const MARKER: Duration = Duration::from_secs(120);
const DEFAULT_SEEDS: u64 = 400;
/// The RIB registers one waiting session per turn. One that waits for longer
/// than this is late.
const REGISTRATION_TICKS: usize = 20;
const FAMS: [Fam; 6] = [
    Fam::V4,
    Fam::V6,
    Fam::Vpn,
    Fam::Labeled,
    Fam::FlowSpec,
    Fam::Evpn,
];

type Session = Option<(u64, mpsc::Receiver<OutboundRouteUpdate>)>;

fn fams(mask: u8) -> Vec<Fam> {
    FAMS.into_iter()
        .enumerate()
        .filter(|(bit, _)| mask & (1 << bit) != 0)
        .map(|(_, fam)| fam)
        .collect()
}

fn wire(mask: u8) -> Vec<(Afi, Safi)> {
    fams(mask).into_iter().map(Fam::afi_safi).collect()
}

/// A local route: blackhole hosts and networks and rules pass a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Loc {
    Host(u8),
    Host6(u8),
    Net(u8),
    Plain(u8),
    Rule(u8),
}

#[expect(clippy::struct_excessive_bools, reason = "independent session options")]
#[derive(Clone, Copy, Debug)]
struct Opts {
    capacity: usize,
    families: u8,
    helper: bool,
    restarting: bool,
    enhanced: bool,
    gr: u8,
    llgr: bool,
    add_path: bool,
    client_best: bool,
    policy: u8,
}

#[derive(Clone, Debug)]
enum Event {
    SourceUp {
        source: usize,
        restarting: bool,
        enhanced: bool,
        gr: u8,
        llgr: bool,
        resend: u8,
        /// Register before the old session ends, as after a collision.
        replace: bool,
    },
    End {
        peer: usize,
        gr: u8,
        keep: bool,
        llgr: bool,
    },
    Delete(usize),
    Eor(usize, Fam),
    Update {
        source: usize,
        fam: Fam,
        announce: (u8, u8),
        pref: u8,
        withdraw: (u8, u8),
    },
    ClientUp(usize, Opts),
    Add(Loc),
    Remove(Loc),
    Refresh(usize),
    /// `rbgp neighbor ADDRESS refresh-out`.
    Command(usize),
    RouteRefresh(usize, Fam),
    Policy(usize, u8),
    Read(usize, u8),
    Wait(u64),
    Quiet,
}

#[derive(Clone, Debug)]
struct Setup {
    ibgp: bool,
    /// Bytes for records of what a client was sent; `None` is the daemon's.
    proof_limit: Option<usize>,
    page: usize,
    paced: Option<usize>,
    /// Roster families by peer; zero is not listed.
    roster: [u8; PEERS],
    grace: [u64; CLIENTS],
    /// Restart time, and stale and long-lived stale time.
    times: (u16, u32),
}

struct Model {
    session: Session,
    opts: Opts,
    /// Each row and whether it is stale since the last session.
    held: BTreeMap<Key, (String, bool)>,
    /// Keys an open RFC 7313 refresh window has not replaced yet.
    unreplaced: BTreeMap<Fam, BTreeSet<Key>>,
    markers: BTreeMap<Fam, usize>,
    ever_add_path: bool,
    /// Policy 2 applied since the last quiet point.
    denied: bool,
    /// The policy changed since the last quiet point.
    changed: bool,
}

struct World {
    config: Config,
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    next: u64,
    clients: Vec<Model>,
    sources: [Session; 2],
    routes: [BTreeMap<(Fam, u8), Body>; 2],
    /// Keys a live source announced before the last quiet point and since.
    solid: [BTreeSet<Key>; 2],
    ever: BTreeSet<(Fam, u8)>,
    locals: BTreeSet<Loc>,
    start: tokio::time::Instant,
    /// Per family: each awaited neighbor, and whether it has a session.
    awaited: BTreeMap<Fam, BTreeMap<usize, bool>>,
    removed: BTreeSet<Loc>,
    /// Deleted blackhole networks whose key a plain route took later.
    followed: BTreeSet<Loc>,
    /// Seconds each client's replay grace window lasts, counted from `start`.
    grace: [u64; CLIENTS],
    times: (u16, u32),
}

impl Model {
    /// Drop the rows of `keys`, which `what` ends, and fail if that leaves
    /// the client without a route that a live source announces.
    fn drop_rows(
        &mut self,
        client: usize,
        what: &str,
        keys: impl IntoIterator<Item = Key>,
        solid: &[BTreeSet<Key>; 2],
    ) -> Result<(), String> {
        for key in keys {
            self.held.remove(&key);
            let bare = (key.0, key.1.clone(), 0);
            let mut held = self.held.keys();
            let other_path = held.any(|k| k.0 == key.0 && k.1 == key.1);
            let denied = (self.denied || self.opts.policy == 2) && key.0 == Fam::V4;
            let live = solid.iter().any(|keys| keys.contains(&bare));
            if live && !other_path && !denied && key.0 != Fam::FlowSpec {
                return Err(format!("{what}: client {client} loses live {key:?}"));
            }
        }
        Ok(())
    }

    /// The families whose refresh `update` begins or ends. Transport drops
    /// the markers toward an RFC 2918 client.
    fn marked(&self, update: &OutboundRouteUpdate, kind: RouteRefreshSubtype) -> Vec<Fam> {
        let marked = update.refresh_markers.iter();
        marked
            .filter(|marker| self.opts.enhanced && marker.2 == kind)
            .map(|&(afi, safi, _)| Fam::of((afi, safi)))
            .collect()
    }
}

fn rule(index: u8) -> crate::route::FlowSpecRoute {
    let mut row = make_flowspec_route(addr(0));
    row.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(v4(index)),
    )];
    row
}

fn key_of(fam: Fam, index: u8) -> Key {
    let peer = addr(CLIENTS);
    let name = match fam {
        Fam::V4 => return unicast_key(Prefix::V4(v4(index)), 0),
        Fam::V6 => return unicast_key(v6(index), 0),
        Fam::Vpn => format!("{:?}", make_vpn_rib_route(peer, index, 100, 100).key()),
        Fam::Labeled => format!("{:?}", make_labeled_rib_route(peer, index, 100, 100).key()),
        Fam::FlowSpec => format!("{:?}", rule(index).selection_key()),
        Fam::Evpn => format!("{:?}", make_evpn_imet(addr(PEERS), u32::from(index)).key()),
        Fam::Rtc => unreachable!(),
    };
    (fam, name, 0)
}

impl Loc {
    fn row(self) -> (Fam, u8, Option<Prefix>) {
        match self {
            Self::Host(i) => {
                let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, i), 32);
                (Fam::V4, i, Some(Prefix::V4(host)))
            }
            Self::Host6(i) => {
                let host = Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, u16::from(i));
                (Fam::V6, i, Some(Prefix::V6(Ipv6Prefix::new(host, 128))))
            }
            Self::Net(i) | Self::Plain(i) => (Fam::V4, i, Some(Prefix::V4(v4(i)))),
            Self::Rule(i) => (Fam::FlowSpec, i, None),
        }
    }

    fn key(self) -> Key {
        let (fam, i, prefix) = self.row();
        prefix.map_or_else(|| key_of(fam, i), |prefix| unicast_key(prefix, 0))
    }

    /// A blackhole network and a plain route share their key.
    fn twin(self) -> Option<Self> {
        match self {
            Self::Net(i) => Some(Self::Plain(i)),
            Self::Plain(i) => Some(Self::Net(i)),
            _ => None,
        }
    }

    /// A received route for the key changes what the RIB may do in a hold.
    fn contested(self, ever: &BTreeSet<(Fam, u8)>) -> bool {
        let (fam, i, _) = self.row();
        !matches!(self, Self::Host(_) | Self::Host6(_)) && ever.contains(&(fam, i))
    }
}

fn llgr_families(mask: u8, stale_time: u32) -> Vec<rustbgpd_wire::LlgrFamily> {
    wire(mask)
        .into_iter()
        .map(|(afi, safi)| rustbgpd_wire::LlgrFamily {
            afi,
            safi,
            forwarding_preserved: true,
            stale_time,
        })
        .collect()
}

/// What a session's OPEN says about Graceful Restart.
#[expect(clippy::struct_excessive_bools, reason = "independent session options")]
struct Gr {
    restarting: bool,
    helper: bool,
    enhanced: bool,
    families: u8,
    llgr: bool,
}

fn context(peer: usize, session_id: u64, gr: &Gr, times: (u16, u32)) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer: id(peer),
        session_id,
        peer_restart_state: gr.restarting,
        peer_gr_helper: gr.helper,
        peer_restart_time: times.0,
        peer_gr_families: preserved(wire(gr.families)),
        peer_enhanced_refresh: gr.enhanced,
        peer_llgr_families: if gr.llgr {
            llgr_families(gr.families, times.1)
        } else {
            vec![]
        },
        local_llgr_stale_time: if gr.llgr { times.1 } else { 0 },
    }
}

impl World {
    /// The documented wait: neighbors without a session count for 30 s, one
    /// with a session until its End-of-RIB, all until the restart window.
    fn clock(&mut self) {
        let elapsed = self.start.elapsed();
        for waiting in self.awaited.values_mut() {
            waiting.retain(|_, up| elapsed < MARKER && (*up || elapsed < Duration::from_secs(30)));
        }
    }

    fn arrives(&mut self, peer: usize, negotiated: u8, gr: &Gr) {
        self.clock();
        let tables = fams(negotiated);
        for (fam, waiting) in &mut self.awaited {
            if !gr.helper || gr.restarting || !tables.contains(fam) {
                waiting.remove(&peer);
            } else if let Some(up) = waiting.get_mut(&peer) {
                *up = true;
            }
        }
    }

    fn leaves(&mut self, peer: usize) {
        for waiting in self.awaited.values_mut() {
            if let Some(up) = waiting.get_mut(&peer) {
                *up = false;
            }
        }
        self.clock();
    }

    async fn send(&self, update: RibUpdate) {
        self.tx.send(update).await.expect("RIB actor alive");
    }

    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> RibUpdate) -> T {
        let (reply, response) = oneshot::channel();
        self.send(command(reply)).await;
        response.await.expect("RIB actor alive")
    }

    #[expect(clippy::too_many_lines, reason = "one linear setup")]
    fn new(setup: &Setup) -> Self {
        let blank = Client {
            capacity: 1,
            rs: false,
            per_client_best: false,
            add_path: 0,
            enhanced: false,
            families: 1,
            withheld: false,
            orr: false,
            policy: 0,
            limit: 0,
            conditional: false,
            role: None,
        };
        let config = Config {
            clients: [blank; CLIENTS],
            sole_client: None,
            sole_again: false,
            ibgp: setup.ibgp,
            non_clients: 0,
            small_pages: false,
            proof_limit: setup.proof_limit,
            paced_from: None,
            filler: false,
            credit: None,
            settle_ms: 0,
            contract: None,
            limited: super::limited::Setup::default(),
        };
        let (tx, rx) = mpsc::channel(512);
        let cluster = setup.ibgp.then_some(Ipv4Addr::new(192, 0, 2, 1));
        let start = tokio::time::Instant::now();
        let waiters: Vec<_> = (0..PEERS)
            .filter(|&peer| setup.roster[peer] != 0)
            .map(|peer| SelectionDeferralWaiterConfig {
                peer: id(peer).into(),
                families: wire(setup.roster[peer]),
            })
            .collect();
        let grace = (0..CLIENTS)
            .filter(|&client| setup.grace[client] != 0)
            .map(|client| EorGracePeerConfig {
                peer: id(client).into(),
                deadline: start + Duration::from_secs(setup.grace[client]),
                families: wire(63),
            })
            .collect();
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: MARKER,
                waiters: waiters.clone(),
            })
            .with_eor_grace(EorGraceConfig {
                peers: grace,
                replay_owners: vec![],
            })
            .with_eor_source_wait(waiters, start, start + MARKER);
        manager.flush_poll_budget = Duration::MAX;
        if let Some(limit) = setup.proof_limit {
            manager.pending_group_admitted.set_test_daemon_limit(limit);
        }
        manager.retention_page_rows = setup.page;
        if let Some(rows) = setup.paced {
            manager.first_group_build_min_routes = rows;
            manager.initial_dump_defer_min_routes = rows;
            manager.initial_member_replays.min_routes = Some(rows);
        }
        let actor = tokio::spawn(manager.run());
        let opts = Opts {
            capacity: 1,
            families: 0,
            helper: false,
            restarting: false,
            enhanced: false,
            gr: 0,
            llgr: false,
            add_path: false,
            client_best: false,
            policy: 0,
        };
        // A row of the daemon's previous life that nobody announces now.
        let gone = |fam| ((fam, "gone".to_string(), 0), ("old".to_string(), true));
        let clients = (0..CLIENTS)
            .map(|_| Model {
                session: None,
                opts,
                held: FAMS.into_iter().map(gone).collect(),
                unreplaced: BTreeMap::new(),
                markers: BTreeMap::new(),
                ever_add_path: false,
                denied: false,
                changed: false,
            })
            .collect();
        Self {
            config,
            tx,
            actor,
            next: 1,
            clients,
            sources: [None, None],
            routes: Default::default(),
            solid: Default::default(),
            ever: BTreeSet::new(),
            locals: BTreeSet::new(),
            start,
            awaited: FAMS
                .into_iter()
                .map(|fam| {
                    let listed = |&peer: &usize| fams(setup.roster[peer]).contains(&fam);
                    (
                        fam,
                        (0..PEERS)
                            .filter(listed)
                            .map(|peer| (peer, false))
                            .collect(),
                    )
                })
                .collect(),
            removed: BTreeSet::new(),
            followed: BTreeSet::new(),
            grace: setup.grace,
            times: setup.times,
        }
    }

    async fn end(&mut self, peer: usize, gr: u8, keep: bool, llgr: bool) {
        let session = if peer < CLIENTS {
            let client = &mut self.clients[peer];
            let session = client.session.take();
            client.unreplaced.clear();
            if session.is_some() {
                if client.opts.helper {
                    client.held.values_mut().for_each(|row| row.1 = true);
                } else {
                    client.held.clear();
                }
            }
            session
        } else {
            self.routes[peer - CLIENTS].clear();
            self.solid[peer - CLIENTS].clear();
            self.sources[peer - CLIENTS].take()
        };
        let Some((session_id, _)) = session else {
            return;
        };
        self.leaves(peer);
        let peer = id(peer);
        self.send(if gr == 0 {
            RibUpdate::PeerDown { peer, session_id }
        } else {
            RibUpdate::PeerGracefulRestart {
                session_id,
                peer,
                restart_time: self.times.0,
                stale_routes_time: u64::from(self.times.0),
                gr_families: wire(gr),
                peer_notification_gr: keep,
                peer_llgr_capable: llgr,
                peer_llgr_families: if llgr {
                    llgr_families(gr, self.times.1)
                } else {
                    vec![]
                },
                llgr_stale_time: if llgr { self.times.1 } else { 0 },
            }
        })
        .await;
    }

    async fn update(&mut self, source: usize, fam: Fam, add: &[(u8, Body)], remove: &[u8]) {
        let Some((session_id, _)) = &self.sources[source] else {
            return;
        };
        let peer = CLIENTS + source;
        let message = update(&self.config, peer, *session_id, fam, add, remove);
        for &index in remove {
            self.routes[source].remove(&(fam, index));
            self.solid[source].remove(&key_of(fam, index));
        }
        for &(index, body) in add {
            self.routes[source].insert((fam, index), body);
            self.ever.insert((fam, index));
        }
        self.send(message).await;
    }

    fn peer_up(&mut self, peer: usize, families: u8, capacity: usize) -> (u64, RibUpdate, Session) {
        let session_id = self.next;
        self.next += 1;
        let (tx, rx) = mpsc::channel(capacity);
        let mut up = lifecycle::test_peer_up(id(peer), session_id, tx);
        if let RibUpdate::PeerUp {
            peer_asn,
            peer_router_id,
            sendable_families,
            is_ebgp,
            route_reflector_client,
            ..
        } = &mut up
        {
            *peer_asn = if self.config.ibgp { RS_ASN } else { asn(peer) };
            *peer_router_id = addr(peer);
            *sendable_families = wire(families);
            *is_ebgp = !self.config.ibgp;
            *route_reflector_client = self.config.ibgp;
        }
        (session_id, up, Some((session_id, rx)))
    }

    async fn client_up(&mut self, client: usize, opts: Opts) {
        self.end(client, 0, false, false).await;
        let (session_id, mut up, session) = self.peer_up(client, opts.families, opts.capacity);
        if let RibUpdate::PeerUp {
            export_policy,
            per_client_best,
            add_path_send_families,
            negotiated_llgr_families,
            ..
        } = &mut up
        {
            *export_policy = policy(opts.policy);
            *per_client_best = opts.client_best && !self.config.ibgp && !opts.add_path;
            if opts.llgr {
                *negotiated_llgr_families = wire(opts.gr);
            }
            if opts.add_path {
                *add_path_send_families = add_path_limits(wire(opts.families & 3), 2);
            }
        }
        let gr = Gr {
            restarting: opts.restarting,
            helper: opts.helper,
            enhanced: opts.enhanced,
            families: opts.gr,
            llgr: opts.llgr,
        };
        for mut update in reconnect_registration(id(client), session_id, up) {
            if matches!(update, RibUpdate::SetPeerGracefulRestartContext { .. }) {
                update = context(client, session_id, &gr, self.times);
            }
            if let RibUpdate::SetPeerWithheldFamilies { families, .. } = &mut update {
                families.clear();
            }
            self.send(update).await;
        }
        self.arrives(client, opts.families, &gr);
        let model = &mut self.clients[client];
        let kept = fams(opts.families);
        if opts.restarting || !opts.helper {
            model.held.clear();
        }
        model.held.retain(|key, _| kept.contains(&key.0));
        model.markers.clear();
        model.ever_add_path |= opts.add_path;
        model.opts = opts;
        model.session = session;
    }

    fn read(&mut self, client: usize, limit: Option<u8>) -> Result<usize, String> {
        self.clock();
        let Self {
            clients,
            solid,
            awaited,
            locals,
            removed,
            start,
            grace,
            ..
        } = self;
        let in_grace = start.elapsed() < Duration::from_secs(grace[client]);
        let model = &mut clients[client];
        let mut read = 0;
        while limit.is_none_or(|limit| read < usize::from(limit)) {
            let session = model.session.as_mut();
            let Some(Ok(update)) = session.map(|(_, rx)| rx.try_recv()) else {
                break;
            };
            read += 1;
            for fam in model.marked(&update, RouteRefreshSubtype::BoRR) {
                if !model.markers.contains_key(&fam) {
                    return Err(format!(
                        "begin: client {client} gets a {fam:?} refresh before End-of-RIB"
                    ));
                }
                let keys = model.held.keys().filter(|key| key.0 == fam);
                let keys = keys.cloned().collect();
                model.unreplaced.insert(fam, keys);
            }
            let (withdrawn, announced) = rows(&update);
            for key in withdrawn {
                let bare = (key.0, key.1.clone(), 0);
                let live = solid.iter().any(|keys| keys.contains(&bare));
                let local = locals
                    .iter()
                    .chain(removed.iter())
                    .any(|loc| loc.key() == bare);
                let calm = !model.changed && !model.opts.add_path && model.opts.policy != 2;
                if live && !local && calm && key.0 != Fam::FlowSpec {
                    return Err(format!(
                        "blip: client {client} is sent a withdrawal of live {key:?}"
                    ));
                }
                model.held.remove(&key);
            }
            for (key, value) in announced {
                if let Some(keys) = model.unreplaced.get_mut(&key.0) {
                    keys.remove(&key);
                }
                model.held.insert(key, (value, false));
            }
            let ended = model.marked(&update, RouteRefreshSubtype::EoRR);
            for fam in &ended {
                let keys = model.unreplaced.remove(fam).unwrap_or_default();
                model.drop_rows(client, "refreshed", keys, solid)?;
            }
            for &family in &update.end_of_rib {
                let fam = Fam::of(family);
                // The refresh marker replaces it on the wire.
                if ended.contains(&fam) {
                    continue;
                }
                *model.markers.entry(fam).or_default() += 1;
                let may_hold = model.opts.helper && !model.opts.restarting;
                if may_hold && (in_grace || !awaited[&fam].is_empty()) {
                    let awaited = &awaited[&fam];
                    return Err(format!(
                        "early: client {client} gets {fam:?} with {awaited:?} awaited, \
                         grace window open: {in_grace}"
                    ));
                }
                let stale = model.held.iter().filter(|(key, row)| key.0 == fam && row.1);
                let purged: Vec<Key> = stale.map(|(key, _)| key.clone()).collect();
                model.drop_rows(client, "purged", purged, solid)?;
            }
        }
        Ok(read)
    }

    /// A client with Enhanced Route Refresh also gets a row in each family
    /// that the RIB did not send. The refresh takes it away.
    async fn command(&mut self, client: usize) {
        let peer = id(client);
        let accepted = self
            .ask(|reply| RibUpdate::OperatorRefreshOutbound { peer, reply })
            .await;
        let model = &mut self.clients[client];
        if accepted.is_ok() && model.opts.enhanced {
            let families = fams(model.opts.families).into_iter();
            let rows = families.map(|fam| ((fam, UNSENT.into(), 0), (String::new(), false)));
            model.held.extend(rows);
        }
    }

    async fn sync(&self) {
        self.ask(|reply| RibUpdate::QueryBestRoutes {
            deadline: full_snapshot_query_deadline(),
            reply,
        })
        .await;
    }

    async fn owed(&self, client: usize, tick: usize) -> bool {
        let owed = self
            .ask(|reply| RibUpdate::TestQueryPeerOutboundOwed {
                peer: id(client),
                reply,
            })
            .await;
        (owed.registering && tick < REGISTRATION_TICKS)
            || owed.resync
            || owed.live_operation
            || !owed.refresh.is_empty()
            || !owed.owed.is_empty()
    }

    async fn quiet(&mut self) -> Result<(), String> {
        let mut calm = 0;
        for tick in 0..200 {
            let mut busy = false;
            for client in 0..CLIENTS {
                busy |= self.read(client, None)? != 0;
            }
            for source in self.sources.iter_mut().flatten() {
                while source.1.try_recv().is_ok() {}
            }
            tokio::time::advance(TICK).await;
            self.sync().await;
            self.sync().await;
            for client in 0..CLIENTS {
                if self.clients[client].session.is_some() {
                    busy |= self.owed(client, tick).await;
                }
            }
            calm = if busy { 0 } else { calm + 1 };
            if calm == 3 {
                self.clients.iter_mut().for_each(|client| {
                    client.denied = false;
                    client.changed = false;
                });
                self.solid = std::array::from_fn(|source| {
                    let live = self.routes[source].keys();
                    live.map(|&(fam, index)| key_of(fam, index)).collect()
                });
                return self.locals_reached();
            }
        }
        Err("liveness: never quiet".into())
    }

    /// Local blackholes and rules pass every hold, added or deleted.
    fn locals_reached(&self) -> Result<(), String> {
        for (index, client) in self.clients.iter().enumerate() {
            if client.session.is_none() {
                continue;
            }
            let families = fams(client.opts.families);
            let has = |key: &Key| {
                let mut held = client.held.iter();
                held.by_ref()
                    .filter(|(k, _)| k.0 == key.0 && k.1 == key.1)
                    .map(|(_, row)| row)
                    .min_by_key(|row| row.1)
            };
            for &loc in &self.locals {
                let key = loc.key();
                let denied = client.opts.policy == 2 && matches!(loc, Loc::Net(_) | Loc::Rule(_));
                if matches!(loc, Loc::Plain(_))
                    || denied
                    || !families.contains(&key.0)
                    || loc.contested(&self.ever)
                {
                    continue;
                }
                if has(&key).is_none_or(|row| row.1) {
                    let row = has(&key);
                    return Err(format!("late: client {index} lacks live {loc:?}: {row:?}"));
                }
            }
            for &loc in &self.removed {
                let replaced = loc.twin().is_some_and(|twin| self.locals.contains(&twin));
                if replaced
                    || matches!(loc, Loc::Plain(_))
                    || loc.contested(&self.ever)
                    || client.ever_add_path
                {
                    continue;
                }
                // A hold can keep back the deletion of the plain route. A stale
                // one is from before a blackhole that the client never had.
                let plain =
                    |row: &(String, bool)| !row.0.contains(&COMMUNITY_BLACKHOLE.to_string());
                if let Some(row) = has(&loc.key())
                    && !((self.followed.contains(&loc) || row.1) && plain(row))
                {
                    return Err(format!(
                        "kept: client {index} keeps deleted {loc:?}: {row:?}"
                    ));
                }
            }
        }
        Ok(())
    }

    async fn add(&mut self, loc: Loc) {
        let (_, index, prefix) = loc.row();
        let plain = matches!(loc, Loc::Plain(_));
        let communities = if plain {
            vec![]
        } else {
            vec![COMMUNITY_BLACKHOLE]
        };
        let attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(900),
            PathAttribute::Communities(communities),
        ]);
        if let Some(prefix) = prefix {
            let mut route = make_route(v4(0), addr(0));
            route.prefix = prefix;
            if matches!(prefix, Prefix::V6(_)) {
                route.next_hop = IpAddr::V6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1));
            }
            set_peer(&mut route, PeerId::LOCAL);
            route.origin_type = crate::route::RouteOrigin::Local;
            route.attributes = attributes;
            self.ask(|reply| RibUpdate::InjectRoute { route, reply })
                .await
                .expect("injected");
        } else {
            let mut route = rule(index);
            route.peer = PeerId::LOCAL;
            route.origin_type = crate::route::RouteOrigin::Local;
            route.peer_router_id = Ipv4Addr::UNSPECIFIED;
            route.attributes = attributes;
            self.ask(|reply| RibUpdate::InjectFlowSpec { route, reply })
                .await
                .expect("injected");
        }
        self.followed.remove(&loc);
        if let Some(twin) = loc.twin() {
            self.locals.remove(&twin);
            if self.removed.contains(&twin) {
                self.followed.insert(twin);
            }
        }
        self.removed.remove(&loc);
        self.locals.insert(loc);
    }

    async fn remove(&mut self, loc: Loc) {
        if !self.locals.remove(&loc) {
            return;
        }
        self.removed.insert(loc);
        let (_, index, prefix) = loc.row();
        let removed = if let Some(prefix) = prefix {
            self.ask(|reply| RibUpdate::WithdrawInjected {
                prefix,
                path_id: 0,
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                reply,
            })
            .await
        } else {
            self.ask(|reply| RibUpdate::WithdrawFlowSpec {
                key: rule(index).selection_key(),
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                reply,
            })
            .await
        };
        removed.expect("removed");
    }

    async fn route_refresh(&self, client: usize, fam: Fam) {
        let (afi, safi) = fam.afi_safi();
        let session = self.clients[client].session.as_ref();
        self.send(RibUpdate::RouteRefreshRequest {
            peer: id(client),
            session_id: session.expect("live").0,
            afi,
            safi,
            queued: Arc::default(),
        })
        .await;
    }

    #[expect(clippy::too_many_lines, reason = "one arm per event")]
    async fn apply(&mut self, event: &Event) -> Result<(), String> {
        if let Event::Refresh(client)
        | Event::Command(client)
        | Event::RouteRefresh(client, _)
        | Event::Policy(client, _) = *event
            && self.clients[client].session.is_none()
        {
            return Ok(());
        }
        match *event {
            Event::SourceUp {
                source,
                restarting,
                enhanced,
                gr,
                llgr,
                resend,
                replace,
            } => {
                let peer = CLIENTS + source;
                let old = if replace {
                    self.routes[source].clear();
                    self.solid[source].clear();
                    self.sources[source].take()
                } else {
                    self.end(peer, 0, false, false).await;
                    None
                };
                let (session_id, mut up, session) = self.peer_up(peer, 63, 4096);
                if let RibUpdate::PeerUp { supersedes, .. } = &mut up {
                    *supersedes = old.and_then(|old| std::num::NonZeroU64::new(old.0));
                }
                let gr = Gr {
                    restarting,
                    helper: true,
                    enhanced,
                    families: gr,
                    llgr,
                };
                self.send(context(peer, session_id, &gr, self.times)).await;
                self.send(up).await;
                self.sources[source] = session;
                self.arrives(peer, 63, &gr);
                for fam in FAMS {
                    let table: Vec<_> = (0..fam.keys())
                        .filter(|index| resend != 0 && index % resend == 0)
                        .filter(|index| self.ever.contains(&(fam, *index)))
                        .map(|index| (index, (1, 0)))
                        .collect();
                    if !table.is_empty() {
                        self.update(source, fam, &table, &[]).await;
                    }
                }
            }
            Event::End {
                peer,
                gr,
                keep,
                llgr,
            } => self.end(peer, gr, keep, llgr).await,
            Event::Delete(peer) => {
                self.end(peer, 0, false, false).await;
                for waiting in self.awaited.values_mut() {
                    waiting.remove(&peer);
                }
                if let Some(grace) = self.grace.get_mut(peer) {
                    *grace = 0;
                }
                self.send(RibUpdate::PeerDeleted {
                    peer: id(peer),
                    label: None,
                    keep_series: false,
                })
                .await;
            }
            Event::Eor(peer, fam) => {
                let session = match peer.checked_sub(CLIENTS) {
                    None => &self.clients[peer].session,
                    Some(source) => &self.sources[source],
                };
                if let Some(session_id) = session.as_ref().map(|session| session.0) {
                    self.awaited.get_mut(&fam).expect("modeled").remove(&peer);
                    let (afi, safi) = fam.afi_safi();
                    self.send(RibUpdate::EndOfRib {
                        peer: id(peer),
                        session_id,
                        afi,
                        safi,
                    })
                    .await;
                }
            }
            Event::Update {
                source,
                fam,
                announce,
                pref,
                withdraw,
            } => {
                let add: Vec<_> = range(announce, fam.keys())
                    .map(|index| (index, (pref, 0)))
                    .collect();
                let remove: Vec<_> = range(withdraw, fam.keys()).collect();
                self.update(source, fam, &add, &remove).await;
            }
            Event::ClientUp(client, opts) => self.client_up(client, opts).await,
            Event::Add(loc) => self.add(loc).await,
            Event::Remove(loc) => self.remove(loc).await,
            Event::Refresh(client) => {
                let _ = self
                    .ask(|reply| RibUpdate::RefreshPeerOutbound {
                        peer: id(client),
                        reply,
                        done: None,
                    })
                    .await;
            }
            Event::Command(client) => self.command(client).await,
            Event::RouteRefresh(client, fam) => {
                if fams(self.clients[client].opts.families).contains(&fam) {
                    self.route_refresh(client, fam).await;
                }
            }
            Event::Policy(client, variant) => {
                self.clients[client].denied |= self.clients[client].opts.policy == 2;
                self.clients[client].changed = true;
                self.clients[client].opts.policy = variant;
                let _ = self
                    .ask(|reply| RibUpdate::ReplacePeerExportPolicy {
                        peer: id(client),
                        expected_registration: None,
                        export_policy: policy(variant),
                        reply,
                    })
                    .await;
            }
            Event::Read(client, limit) => {
                self.read(client, Some(limit))?;
            }
            Event::Wait(seconds) => {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                self.sync().await;
            }
            Event::Quiet => self.quiet().await?,
        }
        Ok(())
    }

    /// The table against the live routes and local ones, by key.
    fn against_model(&self, client: usize) -> Result<(), String> {
        let model = &self.clients[client];
        let families = fams(model.opts.families);
        let counts = |key: &Key| key.0 != Fam::FlowSpec && families.contains(&key.0);
        let mut want: BTreeSet<Key> = self.locals.iter().map(|loc| loc.key()).collect();
        for routes in &self.routes {
            want.extend(routes.keys().map(|&(fam, index)| key_of(fam, index)));
        }
        want.retain(counts);
        let has = model.held.keys().map(|key| (key.0, key.1.clone(), 0));
        let has: BTreeSet<Key> = has.filter(counts).collect();
        if has == want {
            return Ok(());
        }
        let lacks: Vec<_> = want.difference(&has).take(4).collect();
        let extra: Vec<_> = has.difference(&want).take(4).collect();
        Err(format!(
            "model: client {client} lacks {lacks:?}, extra {extra:?}"
        ))
    }

    async fn finish(&mut self) -> Result<(), String> {
        // Long timers: compare while routes are still retained, with every
        // hold over and every promotion done.
        let expired = self.times.1 == 30;
        let rounds = if expired {
            8
        } else {
            self.quiet().await?;
            let hold = Duration::from_secs(130).saturating_sub(self.start.elapsed());
            hold.as_secs() / 40 + 1
        };
        for _ in 0..rounds {
            self.quiet().await?;
            tokio::time::advance(Duration::from_secs(40)).await;
        }
        self.quiet().await?;
        let mut before = Vec::new();
        for client in 0..CLIENTS {
            let model = &self.clients[client];
            if model.session.is_none() {
                continue;
            }
            for fam in fams(model.opts.families) {
                if !model.markers.contains_key(&fam) {
                    return Err(format!("marker: client {client} never gets {fam:?}"));
                }
            }
            if let Some((key, _)) = model.held.iter().find(|(_, row)| row.1) {
                return Err(format!("stale: client {client} keeps {key:?}"));
            }
            if model.opts.policy == 0 && expired {
                self.against_model(client)?;
            }
            before.push((client, model.opts, table(model)));
        }
        // A refresh now sends the same table again.
        for &(client, opts, _) in &before {
            if client % 2 == 0 {
                self.command(client).await;
                continue;
            }
            for fam in fams(opts.families) {
                self.route_refresh(client, fam).await;
            }
        }
        self.quiet().await?;
        for (client, _, held) in &before {
            compare(held, &table(&self.clients[*client]), 0, 0)
                .map_err(|(kind, what)| format!("refresh {kind}: client {client} {what}"))?;
        }
        for client in 0..CLIENTS {
            self.end(client, 0, false, false).await;
            self.clients[client].held.clear();
        }
        self.quiet().await?;
        for &(client, mut opts, _) in &before {
            opts.capacity = 4096;
            opts.restarting = false;
            self.client_up(client, opts).await;
        }
        for _ in 0..3 {
            self.quiet().await?;
        }
        for (client, _, held) in &before {
            compare(held, &table(&self.clients[*client]), 0, 0)
                .map_err(|(kind, what)| format!("{kind}: client {client} {what}"))?;
        }
        Ok(())
    }
}

fn table(model: &Model) -> Table {
    let rows = model.held.iter();
    rows.map(|(key, row)| (key.clone(), row.0.clone()))
        .collect()
}
fn run(setup: &Setup, events: &[Event]) -> Result<(), String> {
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a paused runtime");
        runtime.block_on(async {
            let mut world = World::new(setup);
            for event in events {
                Box::pin(world.apply(event)).await?;
            }
            Box::pin(world.finish()).await?;
            let World { tx, actor, .. } = world;
            drop(tx);
            actor.await.expect("the actor ends cleanly");
            Ok(())
        })
    }));
    checked.unwrap_or_else(|_| Err("panic: see the output".into()))
}

fn random_opts(rng: &mut Rng, base: Opts, client: usize, used: u8) -> Opts {
    let mut opts = base;
    opts.capacity = rng.pick(&[1, 2, 4, 4096, 4096]);
    if rng.one_in(2) {
        opts.families = some(rng, used) | 1;
        opts.helper = !rng.one_in(6);
        opts.restarting = opts.helper && rng.one_in(6);
        opts.enhanced = rng.one_in(2);
        opts.gr = if opts.helper { rng.pick(&[0, used]) } else { 0 };
        opts.llgr = rng.one_in(2);
        opts.add_path = rng.one_in(2);
        opts.client_best = rng.one_in(5);
        opts.policy = rng.pick(&[0, 0, 2, 3, if client == 0 { 0 } else { 5 }]);
    }
    opts
}

fn some(rng: &mut Rng, used: u8) -> u8 {
    if rng.one_in(3) {
        used & rng.byte(64)
    } else {
        used
    }
}

fn random_loc(rng: &mut Rng, used: u8) -> Loc {
    let index = rng.byte(4);
    match rng.below(6) {
        0 | 1 => Loc::Host(index),
        2 if used & 2 != 0 => Loc::Host6(index),
        3 if used & 16 != 0 => Loc::Rule(index),
        4 => Loc::Plain(index),
        _ => Loc::Net(index),
    }
}

fn source_up(rng: &mut Rng, source: usize, used: u8) -> Event {
    Event::SourceUp {
        source,
        restarting: rng.one_in(4),
        enhanced: rng.one_in(2),
        gr: some(rng, used),
        llgr: rng.one_in(3),
        resend: rng.pick(&[0, 1, 1, 2]),
        replace: rng.one_in(3),
    }
}

#[expect(clippy::too_many_lines, reason = "one arm per event")]
fn history(seed: u64) -> (Setup, Vec<Event>) {
    let rng = &mut Rng(seed);
    // A third of the histories stay on clients that flap in a hold, and a
    // third on tables that turn stale in pages, with no hold.
    let focus = rng.below(3);
    let used: u8 = match rng.below(4) {
        _ if focus == 2 => rng.pick(&[1, 1, 3]),
        0 | 1 => 1,
        2 => 1 | (1 << rng.byte(6)),
        _ => 63,
    };
    let cold = focus == 2 || (focus == 0 && rng.one_in(3));
    let setup = Setup {
        times: if focus == 2 {
            // Straight into the long-lived phase, or after five seconds.
            rng.pick(&[(0, 5000), (0, 5000), (5, 5000)])
        } else {
            rng.pick(&[(60, 30), (5, 5000), (5, 5000), (1000, 1000)])
        },
        ibgp: rng.one_in(3),
        proof_limit: rng.pick(&[None, None, Some(0)]),
        page: rng.pick(&[4, 16, if focus == 2 { 4 } else { 1024 }]),
        paced: rng.pick(&[None, Some(1), Some(16)]),
        roster: std::array::from_fn(|peer| {
            if !cold && (peer >= CLIENTS || rng.one_in(5)) {
                some(rng, used)
            } else {
                0
            }
        }),
        grace: std::array::from_fn(|_| rng.pick(&[0, 0, 0, 40])),
    };
    let base = Opts {
        capacity: 4096,
        families: used,
        helper: true,
        restarting: false,
        enhanced: rng.one_in(2),
        gr: rng.pick(&[0, used]),
        llgr: rng.one_in(3),
        add_path: false,
        client_best: false,
        policy: 0,
    };
    let used_fams = fams(used);
    let mut events = Vec::new();
    for client in 0..CLIENTS {
        if !rng.one_in(3) {
            events.push(Event::ClientUp(
                client,
                random_opts(rng, base, client, used),
            ));
        }
    }
    for source in 0..2 {
        if focus == 2 || !rng.one_in(3) {
            events.push(source_up(rng, source, used));
            for &fam in &used_fams {
                events.push(Event::Update {
                    source,
                    fam,
                    announce: (rng.byte(PREFIXES), rng.pick(&[2, 40, 64])),
                    pref: rng.byte(3),
                    withdraw: (0, 0),
                });
            }
        }
    }
    if rng.one_in(2) {
        events.push(Event::Quiet);
    }
    for _ in 0..rng.pick(&[8, 16, 30]) {
        let client = rng.index(CLIENTS);
        let source = rng.index(2);
        if focus == 1 && rng.one_in(5) {
            // A client that has a blackhole flaps while it is deleted.
            let loc = random_loc(rng, used);
            let mut opts = random_opts(rng, base, client, used);
            opts.restarting = false;
            events.extend([
                Event::Add(loc),
                Event::Quiet,
                Event::End {
                    peer: client,
                    gr: 0,
                    keep: false,
                    llgr: false,
                },
                Event::Remove(loc),
                Event::ClientUp(client, opts),
                Event::Quiet,
            ]);
            continue;
        }
        let roll = match focus {
            1 => rng.pick(&[
                4, 9, 15, 20, 20, 21, 22, 23, 24, 25, 26, 28, 29, 30, 34, 34, 35, 37,
            ]),
            2 => rng.pick(&[0, 1, 4, 5, 5, 6, 9, 10, 15, 16, 17, 20, 25, 28, 33, 35, 37]),
            _ => rng.below(40),
        };
        events.push(match roll {
            0..=3 => source_up(rng, source, used),
            4..=7 => Event::End {
                peer: CLIENTS + source,
                gr: if rng.one_in(4) { 0 } else { some(rng, used) },
                keep: rng.one_in(2),
                llgr: focus == 2 || rng.one_in(3),
            },
            8 if rng.one_in(3) => Event::Delete(client),
            8 => Event::Delete(CLIENTS + source),
            9..=13 => Event::Eor(CLIENTS + source, rng.pick(&used_fams)),
            14 => Event::Eor(client, rng.pick(&used_fams)),
            15..=19 => {
                let withdraws = rng.one_in(3);
                let (rows, none) = (random_range(rng), (0, 0));
                Event::Update {
                    source,
                    fam: rng.pick(&used_fams),
                    announce: if withdraws { none } else { rows },
                    pref: rng.byte(3),
                    withdraw: if withdraws { rows } else { none },
                }
            }
            20..=22 => Event::ClientUp(client, random_opts(rng, base, client, used)),
            23..=24 => Event::End {
                peer: client,
                gr: rng.pick(&[0, used]),
                keep: false,
                llgr: false,
            },
            25..=27 => Event::Add(random_loc(rng, used)),
            28..=30 => Event::Remove(random_loc(rng, used)),
            31 if rng.one_in(2) => Event::Command(client),
            31 => Event::Refresh(client),
            32 => Event::RouteRefresh(client, rng.pick(&used_fams)),
            33 => Event::Policy(client, rng.pick(&[0, 2, 3])),
            34 => Event::Read(client, 1),
            35..=36 => Event::Wait(rng.pick(&[1, 5, 10, 31, 61])),
            _ => Event::Quiet,
        });
    }
    (setup, events)
}

/// Delete events, one at a time, while the history still fails that way.
fn shrink(setup: &Setup, mut events: Vec<Event>, reason: &str) -> Vec<Event> {
    let mut index = 0;
    while index < events.len() {
        let mut fewer = events.clone();
        fewer.remove(index);
        if run(setup, &fewer).is_err_and(|error| kind(&error) == kind(reason)) {
            events = fewer;
            index = 0;
        } else {
            index += 1;
        }
    }
    events
}

#[test]
fn restart_histories_keep_what_a_client_may_hold() {
    let seeds = match std::env::var_os("BEHIND_CLIENT_SEEDS") {
        Some(_) => seeds(),
        None => 0..DEFAULT_SEEDS,
    };
    let threads = std::env::var("BEHIND_CLIENT_THREADS").map_or(2, |n| n.parse().unwrap());
    let next = std::sync::atomic::AtomicU64::new(seeds.start);
    let failures = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if seed >= seeds.end {
                        break;
                    }
                    let (setup, events) = history(seed);
                    if let Err(reason) = run(&setup, &events) {
                        failures.lock().unwrap().push((seed, reason));
                    }
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    for (seed, reason) in &failures {
        eprintln!("seed {seed}: {reason}");
    }
    if let Some((seed, reason)) = failures.first() {
        let count = failures.len();
        let (setup, events) = history(*seed);
        let events = shrink(&setup, events, reason);
        let reason = run(&setup, &events).expect_err("the shrunk history fails");
        panic!("{count} fail; seed {seed}: {reason}\n{setup:#?}\n{events:#?}");
    }
}

/// A client that is refreshed during a hold keeps the request for the
/// release. A blackhole it is sent and that is deleted before then still
/// leaves it at once, also when the RIB has no room to record what it holds.
#[test]
fn refresh_in_a_hold_does_not_lose_a_later_withdrawal() {
    let opts = Opts {
        capacity: 4096,
        families: 1,
        helper: true,
        restarting: false,
        enhanced: false,
        gr: 0,
        llgr: false,
        add_path: false,
        client_best: false,
        policy: 0,
    };
    for proof_limit in [None, Some(0)] {
        let setup = Setup {
            ibgp: false,
            proof_limit,
            page: 1024,
            paced: None,
            // The first source never sends its End-of-RIB.
            roster: [0, 0, 0, 0, 1, 0],
            grace: [0; CLIENTS],
            times: (60, 30),
        };
        for blackhole in [Loc::Host(1), Loc::Net(1)] {
            let events = [
                Event::ClientUp(0, opts),
                Event::SourceUp {
                    source: 0,
                    restarting: false,
                    enhanced: true,
                    gr: 1,
                    llgr: false,
                    resend: 0,
                    replace: false,
                },
                Event::Refresh(0),
                Event::Add(blackhole),
                Event::Remove(blackhole),
                Event::Quiet,
            ];
            run(&setup, &events).unwrap();
        }
    }
}

/// A client may still hold a plain route that took the key of a deleted
/// blackhole, but not the blackhole.
#[tokio::test(start_paused = true)]
async fn a_kept_blackhole_is_noticed_after_a_plain_route_at_its_key() {
    let opts = Opts {
        capacity: 4096,
        families: 1,
        helper: true,
        restarting: false,
        enhanced: false,
        gr: 0,
        llgr: false,
        add_path: false,
        client_best: false,
        policy: 0,
    };
    let mut world = World::new(&Setup {
        ibgp: false,
        proof_limit: None,
        page: 1024,
        paced: None,
        roster: [0; PEERS],
        grace: [0; CLIENTS],
        times: (60, 30),
    });
    let (network, plain) = (Loc::Net(1), Loc::Plain(1));
    world.apply(&Event::ClientUp(0, opts)).await.unwrap();
    let mut rows = Vec::new();
    for loc in [network, plain] {
        world.apply(&Event::Add(loc)).await.unwrap();
        world.apply(&Event::Quiet).await.unwrap();
        rows.push(world.clients[0].held[&loc.key()].clone());
        world.apply(&Event::Remove(loc)).await.unwrap();
        world.apply(&Event::Quiet).await.unwrap();
    }
    world.clients[0].held.insert(plain.key(), rows[1].clone());
    world.locals_reached().unwrap();
    world.clients[0].held.insert(network.key(), rows[0].clone());
    let error = world.locals_reached().unwrap_err();
    assert!(error.contains("keeps deleted Net(1)"), "{error}");
    // Without a later plain route, only a stale plain row may stay.
    world.followed.clear();
    for (row, stale, kept) in [(1, true, true), (1, false, false), (0, true, false)] {
        let row = (rows[row].0.clone(), stale);
        world.clients[0].held.insert(network.key(), row);
        assert_eq!(world.locals_reached().is_ok(), kept);
    }
}

/// A client that waits behind another registration is not late yet.
#[test]
fn a_client_that_waits_to_register_is_not_late() {
    let opts = Opts {
        capacity: 1,
        families: 1,
        helper: true,
        restarting: false,
        enhanced: true,
        gr: 1,
        llgr: false,
        add_path: true,
        client_best: false,
        policy: 0,
    };
    let setup = Setup {
        ibgp: true,
        proof_limit: Some(0),
        page: 16,
        paced: Some(1),
        roster: [1, 0, 1, 1, 1, 0],
        grace: [0; CLIENTS],
        times: (5, 5000),
    };
    let source = |source, restarting, resend| Event::SourceUp {
        source,
        restarting,
        enhanced: true,
        gr: 1,
        llgr: false,
        resend,
        replace: false,
    };
    let ended = Event::End {
        peer: CLIENTS + 1,
        gr: 1,
        keep: true,
        llgr: false,
    };
    let events = [
        source(1, true, 0),
        Event::Add(Loc::Host(2)),
        ended,
        Event::Quiet,
        source(0, false, 1),
        Event::ClientUp(0, opts),
    ];
    run(&setup, &events).unwrap();
}

/// A session can end before the RIB hands it a message, while its end is still
/// queued. The record of what the client was sent then rightly differs from
/// its group's table, and a hold can start in between. The RIB does not say
/// what such a client has, and the next session gets the right routes: a
/// blackhole deleted meanwhile leaves the client, one that is still there
/// reaches it.
#[tokio::test(start_paused = true)]
async fn a_hold_starts_beside_a_session_that_ended_unseen() {
    let opts = Opts {
        capacity: 4096,
        families: 5,
        helper: true,
        restarting: false,
        enhanced: false,
        gr: 0,
        llgr: false,
        add_path: false,
        client_best: false,
        policy: 0,
    };
    // The returning source starts a hold for VPNv4, or for IPv4 unicast too.
    // `second`: the ended session is a second one, which was sent nothing.
    for (held, loc, second, removed) in [
        (4, Loc::Plain(3), true, false),
        (4, Loc::Net(1), true, false),
        (4, Loc::Net(1), true, true),
        (4, Loc::Net(1), false, true),
        (5, Loc::Net(1), true, false),
        (5, Loc::Net(1), true, true),
        (5, Loc::Net(1), false, true),
    ] {
        let case = format!("{held} {loc:?} {second} {removed}");
        let mut world = World::new(&Setup {
            ibgp: false,
            proof_limit: None,
            page: 1024,
            paced: None,
            roster: [0, 0, 0, 0, held, 0],
            grace: [0; CLIENTS],
            times: (1000, 1000),
        });
        world.apply(&Event::Add(loc)).await.unwrap();
        world.apply(&Event::ClientUp(0, opts)).await.unwrap();
        world.apply(&Event::Quiet).await.unwrap();
        let sent = world.clients[0].held.contains_key(&loc.key());
        assert!(sent, "{case}: the first session gets it");
        // From here to the first question the RIB does not run.
        if second {
            world.apply(&Event::ClientUp(0, opts)).await.unwrap();
        }
        world.clients[0].session.as_mut().unwrap().1.close();
        if removed {
            world.apply(&Event::Remove(loc)).await.unwrap();
        }
        let source = Event::SourceUp {
            source: 0,
            restarting: false,
            enhanced: false,
            gr: held,
            llgr: false,
            resend: 0,
            replace: false,
        };
        world.apply(&source).await.unwrap();
        let listing = world.ask(|reply| RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: crate::update::RouteQueryScope::Advertised { peer: id(0) },
            filter: None,
            after: None,
            expected_version: None,
            page_size: 16,
            reply,
        });
        let refused = crate::update::RoutePageError::ResyncInProgress;
        assert_eq!(listing.await.unwrap_err(), refused, "{case}");
        let explain = world.ask(|reply| RibUpdate::ExplainAdvertisedRoute {
            peer: id(0),
            prefix: loc.row().2.unwrap(),
            rd: None,
            labeled: false,
            source: None,
            reply,
        });
        let explain = explain.await.unwrap_err();
        assert!(
            matches!(
                explain,
                crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_)
            ),
            "{case}: {explain:?}"
        );
        // The end arrives, then a session that lasts. The hold is still on.
        world.apply(&Event::ClientUp(0, opts)).await.unwrap();
        world.apply(&Event::Quiet).await.unwrap();
        let row = world.clients[0].held.get(&loc.key());
        assert_eq!(row.map(|row| row.1), (!removed).then_some(false), "{case}");
        world.finish().await.unwrap();
    }
}
