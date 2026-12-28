//! Mixed clients reload while the actor takes every other event: changes of
//! both families, refreshes, dataset updates, sources that leave or restart in
//! pages, sessions, new interests, a restart hold and readers that stop.
//!
//! Once a history settles, each client holds what a new session is sent.
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::route::{RtcRibRouteKey, VpnRibRoute, VpnRibRouteKey};
use crate::update::{DatasetSwap, PacedApplyOutcome};
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry, SetStore};
use rustbgpd_wire::RouteRefreshSubtype;
use std::cell::Cell;
use tokio::time::sleep;

const FAMILIES: [(Afi, Safi); 3] = [
    DUAL[0],
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv4, Safi::RtConstrain),
];
const SOURCES: [Ipv4Addr; 2] = [SOURCE, OTHER];
const CLIENTS: u8 = 3;
const PREFIXES: u16 = 12;
const KINDS: [&str; 14] = [
    "unicast change",
    "VPN change",
    "refresh",
    "dataset update",
    "source down or up",
    "source restart",
    "End-of-RIB",
    "refresh by a source",
    "client session",
    "interest",
    "reader",
    "time",
    "another client",
    "reload",
];

thread_local! {
    /// The reload build, a departure, a hold and the build of another first
    /// table, after the last turn.
    static OPEN: Cell<[bool; 4]> = const { Cell::new([false; 4]) };
}

const RELOAD: usize = KINDS.len() - 1;

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u16) -> u16 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        u16::try_from((self.0 >> 9) % u64::from(bound)).unwrap()
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[usize::from(self.below(u16::try_from(from.len()).unwrap()))]
    }
}

fn number(family: (Afi, Safi)) -> usize {
    FAMILIES.iter().position(|&f| f == family).unwrap()
}

/// Family and name of a row.
type Key = (usize, String);

fn vpn_key(key: &VpnRibRouteKey) -> Key {
    (1, format!("{key:?}"))
}

fn rtc_key(key: &RtcRibRouteKey) -> Key {
    (2, format!("{key:?}"))
}

struct Client {
    session: u64,
    up: bool,
    stopped: bool,
    feed: Feed,
    interest: u16,
    read: usize,
    held: BTreeMap<Key, String>,
    ended: BTreeSet<usize>,
    /// Where the last request of a family was sent, the start of its answer,
    /// and the rows of the answer so far.
    asked: [Option<usize>; 2],
    answering: [Option<usize>; 2],
    fresh: BTreeSet<Key>,
}

impl Client {
    fn new(session: u64, interest: u16, feed: Feed) -> Self {
        Self {
            session,
            up: true,
            stopped: false,
            feed,
            interest,
            read: 0,
            held: BTreeMap::new(),
            ended: BTreeSet::new(),
            asked: [None; 2],
            answering: [None; 2],
            fresh: BTreeSet::new(),
        }
    }

    fn take(&mut self) {
        while let Ok(update) = self.feed.try_recv().map(delivered) {
            self.receive(&update);
        }
    }

    fn receive(&mut self, update: &OutboundRouteUpdate) {
        let mark = |kind| {
            let marks = update.refresh_markers.iter().filter(move |m| m.2 == kind);
            marks.map(|m| number((m.0, m.1))).collect::<Vec<_>>()
        };
        for family in mark(RouteRefreshSubtype::BoRR) {
            self.answering[family] = Some(self.read);
            self.fresh.retain(|key| key.0 != family);
        }
        let gone = update.unicast_withdrawals();
        let gone = gone.map(|(prefix, _)| (0, prefix.to_string()));
        let gone = gone
            .chain(update.vpn_withdraw.iter().map(vpn_key))
            .chain(update.rtc_withdraw.iter().map(rtc_key));
        for key in gone {
            self.held.remove(&key);
        }
        let own = |peer| update.announce_source_exclusion == Some(peer);
        let unicast = update.announce.iter().filter(|r| !own(r.peer)).map(|r| {
            let row = format!("{:?}", (r.peer, r.next_hop, &r.attributes));
            ((0, r.prefix.to_string()), row)
        });
        let vpn = update.vpn_announce.iter().filter(|r| !own(r.peer));
        let vpn = vpn.map(|r| {
            let row = (r.peer, r.next_hop, &r.attributes, &r.nlri.labels);
            (vpn_key(&r.key()), format!("{row:?}"))
        });
        let rtc = update.rtc_announce.iter();
        let rtc = rtc.map(|r| {
            (
                rtc_key(&r.key()),
                format!("{:?}", (r.peer, r.next_hop, &r.attributes)),
            )
        });
        for (key, row) in unicast.chain(vpn).chain(rtc) {
            self.fresh.insert(key.clone());
            self.held.insert(key, row);
        }
        for family in mark(RouteRefreshSubtype::EoRR) {
            if self.answering[family].take() >= self.asked[family] {
                self.asked[family] = None;
            }
            let fresh = &self.fresh;
            self.held
                .retain(|key, _| key.0 != family || fresh.contains(key));
        }
        for &family in &update.end_of_rib {
            let family = number(family);
            self.ended.insert(family);
            // The first table answers what was asked before it.
            if family < 2 && self.asked[family] == Some(0) {
                self.asked[family] = None;
            }
        }
        self.read += 1;
    }
}

enum Reloading {
    Batch(oneshot::Receiver<Result<Vec<PeerId>, RibCommandError>>),
    Members(oneshot::Receiver<Result<PacedApplyOutcome, RibCommandError>>),
}

struct World {
    tx: mpsc::Sender<RibUpdate>,
    rtc: bool,
    channel: usize,
    clients: Vec<Client>,
    /// Session of each source, and whether it is up.
    sources: [(u64, bool); 2],
    outputs: Vec<Feed>,
    /// Session of a client that takes no part, with a policy of its own.
    other: u64,
    tag: u32,
    listed: Arc<DatasetHandle>,
    /// Commands without a reply, in the order they were sent.
    reloading: Vec<Reloading>,
    /// Batches that moved every client at once.
    shared: usize,
}

fn listed(step: u16) -> DatasetData {
    let entries = (0..PREFIXES).step_by(step.into()).map(|i| PrefixSetEntry {
        prefix: prefixes(i)[0],
        ge: None,
        le: None,
    });
    DatasetData::Prefix(PrefixSet::new(entries.collect::<Vec<_>>()))
}

/// [`policy`], and a deny of what the dataset lists.
fn listing(tag: u32, listed: &Arc<DatasetHandle>) -> PolicyChain {
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(listed));
    let text = "dataset prefix-set listed\n\
                policy p { term t { if route.prefix in listed { reject } accept } }";
    let compiled = rustbgpd_policy::rpol::RpolFile::parse(text)
        .unwrap()
        .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
        .unwrap()
        .unwrap();
    let list = rustbgpd_policy::NamedPolicy::from_rpol("p".to_owned(), Arc::new(compiled));
    let mut policies = vec![list];
    policies.extend(policy(tag).policies);
    PolicyChain::from_named(policies)
}

fn context(peer: PeerId, session_id: u64, kept: &[(Afi, Safi)]) -> RibUpdate {
    let mut families = preserved(FAMILIES);
    for family in &mut families {
        family.forwarding_preserved = kept.contains(&(family.afi, family.safi));
    }
    RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: families,
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    }
}

fn vpn_row(at: usize, key: u8, lp: u32) -> VpnRibRoute {
    let mut row = make_vpn_rib_route(SOURCES[at], key, 100 + lp, lp);
    let targets = vec![rt(100 + u16::from(key) % 2)];
    AttrSet::edit(&mut row.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunities(targets));
    });
    row
}

fn end(peer: PeerId, session_id: u64, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer,
        session_id,
        afi,
        safi,
    }
}

fn interest_rows(n: u8, session_id: u64, old: u16, new: u16) -> RibUpdate {
    let rows = |mask: u16| {
        let tags = (0..2).filter(move |bit| mask & (1 << bit) != 0);
        tags.map(move |bit| make_rtc_rib_route(MEMBER(n), 100 + bit, 100))
    };
    RibUpdate::RtcRoutesReceived {
        peer: receiver(n),
        session_id,
        announced: rows(new & !old).collect(),
        withdrawn: rows(old & !new).map(|row| row.key()).collect(),
    }
}

fn preference(rng: &mut Rng) -> u32 {
    rng.pick(&[100, 140, 170, 210])
}

impl World {
    fn families(&self) -> &'static [(Afi, Safi)] {
        &FAMILIES[..if self.rtc { 3 } else { 2 }]
    }

    /// The next session of a client.
    fn registration(&mut self, n: u8) -> Vec<RibUpdate> {
        let (out, feed) = mpsc::channel(self.channel);
        let at = usize::from(n - 1);
        let last = self.clients.get(at);
        let (session, interest) = last.map_or((1, 3), |c| (c.session + 1, c.interest));
        let client = Client::new(session, interest, feed);
        if at < self.clients.len() {
            self.clients[at] = client;
        } else {
            self.clients.push(client);
        }
        let mut up = test_peer_up(receiver(n), session, out);
        let RibUpdate::PeerUp {
            is_ebgp,
            route_reflector_client,
            sendable_families,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        (*is_ebgp, *route_reflector_client) = (false, true);
        *sendable_families = self.families().to_vec();
        *export_policy = Some(listing(self.tag, &self.listed));
        let mut messages = vec![context(receiver(n), session, &[]), up];
        if self.rtc {
            messages.push(interest_rows(n, session, 0, interest));
            messages.push(end(receiver(n), session, FAMILIES[2]));
        }
        messages
    }

    fn source_up(&mut self, at: usize, kept: &[(Afi, Safi)]) -> [RibUpdate; 2] {
        let (session, up) = &mut self.sources[at];
        (*session, *up) = (*session + 1, true);
        let (peer, session) = (peer_v4(SOURCES[at]), *session);
        let (out, feed) = mpsc::channel(4096);
        self.outputs.push(feed);
        let mut message = test_peer_up(peer, session, out);
        if let RibUpdate::PeerUp { is_ebgp, .. } = &mut message {
            *is_ebgp = false;
        }
        [context(peer, session, kept), message]
    }

    /// Every `step`th route of both families.
    fn table(&self, at: usize, step: usize, rng: &mut Rng) -> [RibUpdate; 2] {
        let (peer, session_id) = (peer_v4(SOURCES[at]), self.sources[at].0);
        let rows = (0..PREFIXES).step_by(step);
        let rows = rows.map(|i| route(prefixes(i)[0], SOURCES[at], preference(rng)));
        let unicast = test_session_routes_received(peer, session_id, rows.collect());
        let rows = (1..=6).step_by(step);
        let rows = rows.map(|key| vpn_row(at, key, preference(rng)));
        let vpn = RibUpdate::VpnRoutesReceived {
            peer,
            session_id,
            announced: rows.collect(),
            withdrawn: vec![],
        };
        [unicast, vpn]
    }

    async fn send(&self, updates: impl IntoIterator<Item = RibUpdate>) {
        for update in updates {
            assert!(self.tx.send(update).await.is_ok(), "the actor stopped");
        }
    }

    fn replacements(
        &self,
        peers: impl IntoIterator<Item = PeerId>,
    ) -> Vec<PeerExportPolicyReplacement> {
        let replacement = |peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(listing(self.tag, &self.listed)),
        };
        peers.into_iter().map(replacement).collect()
    }

    /// Read, and act as the caller of the reload.
    async fn between(&mut self) {
        use oneshot::error::TryRecvError::Empty;
        for client in &mut self.clients {
            if client.up && !client.stopped {
                client.take();
            }
        }
        for output in &mut self.outputs {
            while output.try_recv().is_ok() {}
        }
        let (left, cost) = match self.reloading.first_mut() {
            None => return,
            Some(Reloading::Batch(reply)) => match reply.try_recv() {
                Err(Empty) => return,
                other => {
                    let left = other.unwrap().unwrap();
                    self.shared += usize::from(left.is_empty());
                    (left, None)
                }
            },
            Some(Reloading::Members(reply)) => match reply.try_recv() {
                Err(Empty) => return,
                other => {
                    let outcome = other.unwrap().unwrap();
                    (outcome.pending, outcome.cost)
                }
            },
        };
        self.reloading.remove(0);
        if left.is_empty() {
            return;
        }
        let (reply, answer) = oneshot::channel();
        self.reloading.push(Reloading::Members(answer));
        let replacements = self.replacements(left);
        self.send([RibUpdate::ApplyPacedExportPolicies {
            replacements,
            cost,
            reply,
        }])
        .await;
    }

    async fn apply(&mut self, kind: usize, rng: &mut Rng) {
        let at = usize::from(rng.below(2));
        let n = 1 + u8::try_from(rng.below(CLIENTS.into())).unwrap();
        match kind {
            0 | 1 | 4..=7 => self.source_event(kind, at, rng).await,
            2 | 8..=10 => self.client_event(kind, n, rng).await,
            3 => {
                let prior = self.listed.pin();
                self.listed.refresh(listed(2 + rng.below(6)));
                let handle = Arc::clone(&self.listed);
                let swap = DatasetSwap { handle, prior };
                self.send([RibUpdate::ReevaluatePeerExportPolicies {
                    peers: (1..=CLIENTS).map(receiver).collect(),
                    swaps: (rng.below(3) != 0).then(|| vec![swap]),
                    reply: oneshot::channel().0,
                }])
                .await;
            }
            // A build goes on, and timers end between two of its pages.
            11 => tokio::time::advance(Duration::from_secs(rng.pick(&[1, 40, 100]))).await,
            12 => {
                let peer = receiver(9);
                let mut messages = vec![];
                if self.other > 0 {
                    messages.push(RibUpdate::PeerDown {
                        peer,
                        session_id: self.other,
                    });
                }
                self.other += 1;
                let (out, feed) = mpsc::channel(4096);
                self.outputs.push(feed);
                let mut up = test_peer_up(peer, self.other, out);
                if let RibUpdate::PeerUp {
                    is_ebgp,
                    route_reflector_client,
                    sendable_families,
                    export_policy,
                    ..
                } = &mut up
                {
                    (*is_ebgp, *route_reflector_client) = (false, true);
                    *sendable_families = FAMILIES[..rng.pick(&[1, 2])].to_vec();
                    let tag = 1_000 + u32::try_from(self.other).unwrap();
                    *export_policy = Some(community_chain(tag));
                }
                messages.push(up);
                self.send(messages).await;
            }
            _ => {
                self.tag = rng.pick(&[OLD, NEW, THIRD]);
                let (reply, answer) = oneshot::channel();
                self.reloading.push(Reloading::Batch(answer));
                let replacements = self.replacements((1..=CLIENTS).map(receiver));
                self.send([RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                }])
                .await;
            }
        }
    }

    async fn source_event(&mut self, kind: usize, at: usize, rng: &mut Rng) {
        let peer = peer_v4(SOURCES[at]);
        let (session_id, up) = self.sources[at];
        if !up {
            if kind == 4 {
                let up = self.source_up(at, &FAMILIES);
                self.send(up).await;
                self.send(self.table(at, 1, rng)).await;
            }
            return;
        }
        let (afi, safi) = FAMILIES[usize::from(rng.below(2))];
        match kind {
            0 => {
                let prefix = prefixes(rng.below(PREFIXES))[0];
                let (mut rows, mut gone) = (vec![], vec![]);
                if rng.below(3) == 0 {
                    gone.push((prefix, 0));
                } else {
                    rows.push(route(prefix, SOURCES[at], preference(rng)));
                }
                let mut update = test_session_routes_received(peer, session_id, rows);
                if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
                    *withdrawn = gone;
                }
                self.send([update]).await;
            }
            1 => {
                let key = u8::try_from(1 + rng.below(6)).unwrap();
                let row = vpn_row(at, key, preference(rng));
                let (announced, withdrawn) = if rng.below(3) == 0 {
                    (vec![], vec![row.key()])
                } else {
                    (vec![row], vec![])
                };
                self.send([RibUpdate::VpnRoutesReceived {
                    peer,
                    session_id,
                    announced,
                    withdrawn,
                }])
                .await;
            }
            4 => {
                self.sources[at].1 = false;
                self.send([RibUpdate::PeerDown { peer, session_id }]).await;
            }
            5 => {
                self.sources[at].1 = false;
                self.send([RibUpdate::PeerGracefulRestart {
                    peer,
                    session_id,
                    restart_time: 60,
                    stale_routes_time: 90,
                    gr_families: FAMILIES[..2].to_vec(),
                    peer_notification_gr: false,
                    peer_llgr_capable: false,
                    peer_llgr_families: vec![],
                    llgr_stale_time: 0,
                }])
                .await;
                if rng.below(4) != 0 {
                    let kept = rng.pick(&[&FAMILIES[..], &FAMILIES[..1], &FAMILIES[1..], &[]]);
                    let up = self.source_up(at, kept);
                    self.send(up).await;
                    self.send(self.table(at, 2, rng)).await;
                }
            }
            6 => {
                let ends = FAMILIES[..2].iter().map(|&f| end(peer, session_id, f));
                self.send(ends).await;
            }
            _ => {
                self.send([RibUpdate::BeginRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                }])
                .await;
                self.send(self.table(at, 2, rng)).await;
                // The window ends with a timer if the source does not end it.
                if rng.below(2) == 0 {
                    self.send([RibUpdate::EndRouteRefresh {
                        peer,
                        session_id,
                        afi,
                        safi,
                    }])
                    .await;
                }
            }
        }
    }

    async fn client_event(&mut self, kind: usize, n: u8, rng: &mut Rng) {
        let peer = receiver(n);
        let client = &mut self.clients[usize::from(n - 1)];
        let session_id = client.session;
        match kind {
            2 if client.up => {
                let family = usize::from(rng.below(2));
                client.asked[family] = Some(client.read + client.feed.len());
                let (afi, safi) = FAMILIES[family];
                self.send([RibUpdate::RouteRefreshRequest {
                    peer,
                    session_id,
                    afi,
                    safi,
                    queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }])
                .await;
            }
            8 => {
                if std::mem::take(&mut client.up) {
                    self.send([RibUpdate::PeerDown { peer, session_id }]).await;
                }
                if rng.below(5) != 0 {
                    let up = self.registration(n);
                    self.send(up).await;
                }
            }
            9 if self.rtc && client.up => {
                let old = std::mem::replace(&mut client.interest, rng.below(4));
                let change = interest_rows(n, session_id, old, client.interest);
                self.send([change]).await;
            }
            10 => client.stopped = !client.stopped,
            _ => {}
        }
    }

    async fn settle(&mut self) {
        for client in &mut self.clients {
            client.stopped = false;
        }
        for wait in [10, 1_000] {
            for _ in 0..400 {
                self.between().await;
                sleep(Duration::from_millis(wait)).await;
            }
        }
        assert!(self.reloading.is_empty(), "a reload never ended");
    }
}

/// How often each kind of event met an open build, and whole moves.
#[derive(Default)]
struct Met {
    build: [usize; KINDS.len()],
    departure: usize,
    hold: usize,
    other: usize,
    pages: usize,
    shared: usize,
}

/// Clients with the first tables, and what a history draws for the manager.
fn start(rng: &mut Rng) -> (World, RibManager) {
    let (tx, rx) = mpsc::channel(256);
    let id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, id, BgpMetrics::new());
    crate::manager::tests::distribution_window::untimed_window(&mut manager);
    let hold = rng.pick(&[&[], &[], &FAMILIES[..1], &FAMILIES[1..2]]);
    if !hold.is_empty() {
        manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer_v4(OTHER).into(),
                families: hold.to_vec(),
            }],
        });
    }
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    manager.first_group_build_min_routes = usize::MAX;
    let mut world = World {
        tx,
        rtc: rng.below(2) == 0,
        channel: 4096,
        clients: vec![],
        sources: [(0, false); 2],
        outputs: vec![],
        tag: OLD,
        listed: Arc::new(DatasetHandle::new("listed", DatasetKind::Prefix, listed(5))),
        reloading: vec![],
        other: 0,
        shared: 0,
    };
    // A source that a hold waits for connects later, so that clients have
    // routes that the hold freezes.
    for at in 0..if hold.is_empty() { 2 } else { 1 } {
        for update in world.source_up(at, &FAMILIES) {
            manager.handle_update(update);
        }
        for update in world.table(at, 1, rng) {
            manager.handle_update(update);
            drain_route_chunks(&mut manager);
        }
    }
    for n in 1..=CLIENTS {
        for update in world.registration(n) {
            manager.handle_update(update);
        }
    }
    world.channel = rng.pick(&[2, 8, 64]);
    manager.initial_member_replays.min_routes = Some(rng.pick(&[1, usize::MAX]));
    manager.first_group_build_min_routes = 1;
    manager.initial_dump_defer_min_routes = rng.pick(&[1, usize::MAX]);
    manager.retention_page_rows = rng.pick(&[1, 3, 1_024]);
    manager.flush_poll_budget = Duration::ZERO;
    manager.actor_turn_check = Some(|m| {
        OPEN.set([
            m.accepted_reload_build(),
            m.source_departure.is_some(),
            m.selection_deferred(FAMILIES[0]) || m.selection_deferred(FAMILIES[1]),
            m.first_group_build.is_some() && !m.accepted_reload_build(),
        ]);
    });
    (world, manager)
}

async fn history(seed: u64, met: &mut Met) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    for _ in 0..4 {
        rng.below(2);
    }
    let (mut world, manager) = start(&mut rng);
    let before = authoritative_reload_build_pages();
    let actor = tokio::spawn(manager.run_actor());
    for _ in 0..200 {
        world.between().await;
        sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..30 {
        let rate = if world.reloading.is_empty() { 3 } else { 9 };
        let kind = if rng.below(rate) == 0 {
            RELOAD
        } else {
            usize::from(rng.below(u16::try_from(RELOAD).unwrap()))
        };
        let [build, departure, hold, other] = OPEN.get();
        met.build[kind] += usize::from(build);
        met.departure += usize::from(kind == RELOAD && departure);
        met.hold += usize::from(kind == RELOAD && hold);
        met.other += usize::from(kind == RELOAD && other);
        world.apply(kind, &mut rng).await;
        for _ in 0..rng.pick(&[0, 1, 1, 2, 3, 8]) {
            world.between().await;
            tokio::task::yield_now().await;
        }
    }
    world.settle().await;
    met.pages += authoritative_reload_build_pages() - before;
    met.shared += world.shared;
    world.tx = mpsc::channel(1).0;
    let mut manager = actor.await.unwrap();
    assert_eq!(manager.outbound_convergence().pending_peers, 0);
    let all: BTreeSet<_> = (0..world.families().len()).collect();
    let mut held = vec![];
    for client in &mut world.clients {
        client.take();
    }
    for (client, n) in world.clients.iter_mut().zip(1..) {
        if client.up {
            assert_eq!(client.ended, all, "seed {seed}: End-of-RIB of client {n}");
            assert_eq!(client.asked, [None; 2], "seed {seed}: refresh of {n}");
            manager.handle_update(RibUpdate::PeerDown {
                peer: receiver(n),
                session_id: client.session,
            });
        }
        held.push(client.up.then(|| std::mem::take(&mut client.held)));
    }
    // The groups are gone, so a new session gets a table that is built anew.
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    manager.first_group_build_min_routes = usize::MAX;
    world.channel = 4096;
    for n in (1..)
        .zip(&held)
        .filter_map(|(n, held)| held.is_some().then_some(n))
    {
        for update in world.registration(n) {
            manager.handle_update(update);
        }
    }
    for _ in 0..64 {
        drain_route_chunks(&mut manager);
        drain_source_departure(&mut manager);
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        manager.resync_dirty_peers_bounded();
    }
    for (n, (held, client)) in (1..).zip(held.into_iter().zip(&mut world.clients)) {
        client.take();
        let anew = held.is_some().then(|| std::mem::take(&mut client.held));
        assert_eq!(held, anew, "seed {seed}: client {n}");
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_reloads_among_other_events_leave_each_client_current() {
    let range = std::env::var("RUSTBGPD_MIXED_RELOAD_EVENTS").ok();
    let seeds = range.as_ref().map_or(0..96, |range| {
        let (first, end) = range.split_once("..").expect("first..end");
        first.parse().unwrap()..end.parse().unwrap()
    });
    let old = TEST_PAGE_ROWS.replace(2);
    let mut met = Met::default();
    for seed in seeds {
        eprintln!("seed {seed}");
        history(seed, &mut met).await;
    }
    TEST_PAGE_ROWS.set(old);
    for (kind, times) in KINDS.iter().zip(met.build) {
        eprintln!("{kind}: {times} during a build");
        assert!(range.is_some() || times > 0, "{kind}");
    }
    let others = [met.departure, met.hold, met.other, met.pages, met.shared];
    eprintln!(
        "reloads in a departure, a hold, another first table; pages, whole moves: {others:?}"
    );
    assert!(range.is_some() || others.iter().all(|&n| n > 0));
}
