//! Seeded random histories of neighbors whose settings change while they run:
//! reloads and config transactions that succeed, fail and are taken back,
//! between operator commands, prefix-limit stops, timed restarts, lost
//! connections and crashed sessions, some of them in the middle of a change.
//! After every step each neighbor must run or stay stopped as `reference`
//! says, with the settings it says.
//!
//! Import policies change by reload only: the planner refuses a transaction
//! that changes a neighbor's own policy chain.
//!
//! The manager, the transaction controller, the RIB and the sessions are the
//! real ones. The clock stands still except where a step moves it.
mod reference;

use super::transactions::{Daemon, run};
use super::walk::{Client, Random};
use super::*;
use reference::{Action, Candidate, Event, Held, Kind, Seconds, Settings, Undo, View, World};
use rustbgpd_api::peer_types::{
    AdminDownReason, ConfigEvent, ConfigPersistAck, ConfigPersistCommitOutcome, PeerInfo,
};
use rustbgpd_api::proto;
use rustbgpd_transport::SessionTaskExitNotice;
use rustbgpd_wire::{Ipv4NlriEntry, RouteRefreshMessage, RouteRefreshSubtype};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::AtomicUsize;

const NEIGHBORS: [(&str, IpAddr); 2] = [
    ("a", IpAddr::V4(Ipv4Addr::new(127, 0, 0, 7))),
    ("b", IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))),
];
/// Configured last and never connected: its edit is the one that fails.
const LAST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 250));
const MAX_ROUTES: u32 = 3;
/// How long an applied transaction waits for its confirmation.
const CONFIRM: Seconds = 97;
/// Real time without progress after which a step counts as stuck.
const STALL: Duration = Duration::from_secs(20);
/// Real time the daemon has to reach the expected state.
const SETTLE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug)]
enum Field {
    Limit(Option<u32>),
    Action(Action),
    Restart(Option<u32>),
    Hold(u16),
    Down(bool),
    Narrow(bool),
    /// Add the neighbor, or remove it.
    Present(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fails {
    /// The last neighbor refuses its edit in place.
    InPlace,
    /// The last neighbor's new session cannot start.
    Session,
    /// The candidate file cannot be written, or cannot be put in place.
    Stage,
    Publish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Confirm,
    Abort,
    Expire,
}

type NeighborEvent = (&'static str, Event);

#[derive(Clone, Debug)]
struct Change {
    kind: Kind,
    edits: Vec<(&'static str, Field)>,
    fails: Option<Fails>,
    /// Apply with a confirmation timer.
    confirm: bool,
    /// Lands while the manager waits for its n-th message to the RIB.
    during: Option<(usize, NeighborEvent)>,
    /// Land between the runtime change and the replacement of the file.
    unsaved: Vec<NeighborEvent>,
}

#[derive(Clone, Debug)]
enum Step {
    Event(NeighborEvent),
    Pass(Seconds),
    Change(Change),
    /// Ends the pending transaction, with an event in the middle.
    End(End, Option<(usize, NeighborEvent)>),
}

fn event(random: &mut Random) -> NeighborEvent {
    let routes = u32::try_from(random.below(MAX_ROUTES as usize + 1)).unwrap();
    let event = match random.below(12) {
        0..=3 => Event::Connect(routes),
        4..=6 => Event::Announce(routes),
        7 | 8 => Event::Enable,
        9 => Event::Disable,
        10 => Event::Close,
        _ => Event::Crash,
    };
    (NEIGHBORS[random.below(NEIGHBORS.len())].0, event)
}

fn field(random: &mut Random) -> Field {
    match random.below(12) {
        0..=3 => Field::Limit([None, Some(1), Some(2), Some(3)][random.below(4)]),
        4 | 5 => Field::Action(
            [
                Action::Shutdown,
                Action::Shutdown,
                Action::Warning,
                Action::Block,
            ][random.below(4)],
        ),
        6 | 7 => Field::Restart([None, Some(10), Some(40)][random.below(3)]),
        8 => Field::Hold([30_000, 60_000][random.below(2)]),
        9 => Field::Down(random.below(2) == 0),
        10 => Field::Narrow(random.below(2) == 0),
        _ => Field::Present(random.below(3) > 0),
    }
}

fn change(random: &mut Random) -> Change {
    let transaction = random.below(2) == 0;
    let name = NEIGHBORS[random.below(NEIGHBORS.len())].0;
    let mut edits: Vec<_> = (0..=random.below(3))
        .map(|_| (name, field(random)))
        .collect();
    if random.below(3) == 0 {
        edits.push((NEIGHBORS[random.below(NEIGHBORS.len())].0, field(random)));
    }
    if transaction {
        // The planner refuses a policy edit of a static neighbor.
        edits.retain(|(_, field)| !matches!(field, Field::Narrow(_)));
    }
    let fails = match random.below(6) {
        0 if transaction => Some(Fails::Stage),
        1 | 2 if transaction => Some(Fails::Publish),
        0 | 1 => Some(Fails::InPlace),
        3 => Some(Fails::Session),
        _ => None,
    };
    let during = (random.below(3) == 0).then(|| (random.below(8), event(random)));
    let unsaved = (0..random.below(4)).map(|_| event(random)).collect();
    Change {
        kind: if transaction {
            Kind::Transaction
        } else {
            Kind::Reload
        },
        edits,
        fails,
        confirm: random.below(2) == 0,
        during,
        unsaved,
    }
}

/// The history of one seed. Each step stands on its own, so a failing
/// history can lose steps and still run.
fn history(seed: u64, steps: usize) -> Vec<Step> {
    let mut random = Random(seed);
    let random = &mut random;
    (0..steps)
        .map(|_| match random.below(20) {
            0..=9 => Step::Event(event(random)),
            10 | 11 => Step::Pass([3, 10, 40, 200, 700][random.below(5)]),
            12..=16 => Step::Change(change(random)),
            _ => {
                let end = [End::Confirm, End::Abort, End::Abort, End::Expire][random.below(4)];
                let during = (random.below(3) == 0).then(|| (random.below(8), event(random)));
                Step::End(end, during)
            }
        })
        .collect()
}

fn edited(from: &Candidate, edits: &[(&'static str, Field)], aggregate: bool) -> Candidate {
    let mut next = from.clone();
    for (name, field) in edits {
        if let Field::Present(present) = field {
            if *present {
                next.entry(name).or_insert(START);
            } else {
                next.remove(name);
            }
            continue;
        }
        let Some(settings) = next.get_mut(name) else {
            continue;
        };
        match *field {
            Field::Limit(limit) => settings.limit = limit,
            Field::Action(action) => settings.action = action,
            Field::Restart(restart) => settings.restart = restart,
            Field::Hold(hold) => settings.hold = hold,
            Field::Down(down) => settings.down = down,
            Field::Narrow(narrow) => settings.narrow = narrow,
            Field::Present(_) => unreachable!(),
        }
        // `max_prefixes` cannot block, and only `shutdown` takes a timer.
        if aggregate && settings.action == Action::Block {
            settings.action = Action::Warning;
        }
        if settings.action != Action::Shutdown {
            settings.restart = None;
        }
    }
    next
}

const START: Settings = Settings {
    limit: Some(2),
    action: Action::Shutdown,
    restart: None,
    hold: 30_000,
    down: false,
    narrow: false,
};

/// The last neighbor's own settings, each changed to make an edit of it.
#[derive(Clone, Copy, Default, Debug)]
struct Last {
    description: bool,
    hold: bool,
}

fn config(candidate: &Candidate, last: Last, aggregate: bool) -> Config {
    let mut toml = format!(
        r#"{BASE}
[policy.definitions.first-only]
default_action = "deny"
[[policy.definitions.first-only.statements]]
action = "permit"
prefix = "10.1.0.0/16"
le = 32
"#
    );
    let limit_key = if aggregate {
        "max_prefixes"
    } else {
        "max_prefixes_ipv4_unicast"
    };
    for (name, settings) in candidate {
        let address = address(name);
        let policy = if settings.narrow {
            "first-only"
        } else {
            "permit-all"
        };
        let action = match settings.action {
            Action::Shutdown => "shutdown",
            Action::Warning => "warning",
            Action::Block => "block",
        };
        write!(
            toml,
            "[[neighbors]]\naddress = \"{address}\"\nremote_asn = {SOURCE_ASN}\n\
             import_policy_chain = [\"{policy}\"]\nmax_prefix_action = \"{action}\"\n\
             hold_time = {}\n",
            settings.hold
        )
        .unwrap();
        if let Some(limit) = settings.limit {
            writeln!(toml, "{limit_key} = {limit}").unwrap();
        }
        if let Some(restart) = settings.restart {
            writeln!(toml, "max_prefix_restart_seconds = {restart}").unwrap();
        }
        if settings.down {
            toml.push_str("admin_down = true\n");
        }
    }
    let hold = if last.hold { 40_000 } else { 50_000 };
    write!(
        toml,
        "[[neighbors]]\naddress = \"{LAST}\"\nremote_asn = {SOURCE_ASN}\n\
         hold_time = {hold}\ndescription = \"last {}\"\n",
        last.description
    )
    .unwrap();
    load_test_config(&toml)
}

fn address(name: &str) -> IpAddr {
    let found = NEIGHBORS.iter().find(|(known, _)| *known == name);
    found.expect("a neighbor of the walk").1
}

/// The client end of a neighbor's connection.
struct Link {
    /// Send the routes again after a change, or close when dropped.
    announce: mpsc::UnboundedSender<()>,
    routes: Arc<AtomicU32>,
    /// The hold time in the daemon's OPEN, 0 until the session is up.
    hold: Arc<AtomicU32>,
    task: tokio::task::JoinHandle<()>,
}

fn route(n: u32) -> Ipv4NlriEntry {
    Ipv4NlriEntry {
        path_id: 0,
        prefix: Ipv4Prefix::new(Ipv4Addr::new(10, u8::try_from(n).unwrap(), 0, 0), 24),
    }
}

fn update(routes: u32) -> Message {
    let announced: Vec<_> = (1..=routes).map(route).collect();
    let withdrawn: Vec<_> = (routes + 1..=MAX_ROUTES).map(route).collect();
    let attributes = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let attributes = if routes == 0 { &[][..] } else { &attributes };
    Message::Update(UpdateMessage::build(
        &announced,
        &withdrawn,
        attributes,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

impl Link {
    fn connect(peers: &mpsc::Sender<PeerManagerCommand>, name: &str, routes: u32) -> Self {
        let (announce, mut announced) = mpsc::unbounded_channel();
        let routes = Arc::new(AtomicU32::new(routes));
        let hold = Arc::new(AtomicU32::new(0));
        let (peers, address) = (peers.clone(), address(name));
        let task = tokio::spawn({
            let (routes, hold) = (Arc::clone(&routes), Arc::clone(&hold));
            async move {
                let mut open = graceful_open(SOURCE_ASN);
                open.hold_time = u16::MAX;
                open.capabilities
                    .retain(|c| !matches!(c, Capability::GracefulRestart { .. }));
                (open.capabilities)
                    .extend([Capability::RouteRefresh, Capability::EnhancedRouteRefresh]);
                let Some((mut client, theirs)) = Client::dial(&peers, address, open).await else {
                    return;
                };
                hold.store(theirs.hold_time.into(), Ordering::SeqCst);
                let current = || update(routes.load(Ordering::SeqCst));
                let mut up = client.send(&current()).await;
                while up {
                    up = tokio::select! {
                        message = client.next() => match message {
                            None => false,
                            Some(Message::RouteRefresh(request))
                                if request.subtype() == RouteRefreshSubtype::Normal =>
                            {
                                let marker = |subtype| {
                                    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
                                    Message::RouteRefresh(RouteRefreshMessage::new_with_subtype(afi, safi, subtype))
                                };
                                client.send(&marker(RouteRefreshSubtype::BoRR)).await
                                    && client.send(&current()).await
                                    && client.send(&marker(RouteRefreshSubtype::EoRR)).await
                            }
                            Some(Message::Keepalive) => client.send(&Message::Keepalive).await,
                            Some(_) => true,
                        },
                        again = announced.recv() => match again {
                            Some(()) => client.send(&current()).await,
                            None => false,
                        },
                    };
                }
            }
        });
        Self {
            announce,
            routes,
            hold,
            task,
        }
    }

    fn up(&self) -> bool {
        !self.task.is_finished()
    }
}

type ManagerCall = Box<dyn FnOnce(&mut PeerManager) + Send>;

/// Stops the messages from the manager and its sessions to the RIB at a
/// chosen one, until the walk lets them pass.
#[derive(Clone, Default)]
struct Tap(Arc<Mutex<Option<(usize, oneshot::Sender<()>, oneshot::Receiver<()>)>>>);

impl Tap {
    fn between(&self, rib: mpsc::Sender<RibUpdate>) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(64);
        let tap = self.0.clone();
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                let reached = {
                    let mut armed = tap.lock().unwrap();
                    match &mut *armed {
                        Some((0, ..)) => armed.take(),
                        Some((left, ..)) => {
                            *left -= 1;
                            None
                        }
                        None => None,
                    }
                };
                if let Some((_, held, release)) = reached {
                    let _ = held.send(());
                    let _ = release.await;
                }
                if rib.send(update).await.is_err() {
                    return;
                }
            }
        });
        tx
    }

    fn arm(&self, messages: usize) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (held, is_held) = oneshot::channel();
        let (release, released) = oneshot::channel();
        *self.0.lock().unwrap() = Some((messages, held, released));
        (is_held, release)
    }

    fn disarm(&self) {
        self.0.lock().unwrap().take();
    }
}

struct Walk {
    daemon: Daemon,
    aggregate: bool,
    tap: Tap,
    calls: Arc<Mutex<VecDeque<ManagerCall>>>,
    links: BTreeMap<&'static str, Link>,
    /// Commands still waiting for their answer.
    asked: Vec<tokio::task::JoinHandle<()>>,
    /// Every state the documents allow for what has happened so far.
    worlds: Vec<World>,
    configured: Candidate,
    last: Last,
    /// The prior configuration and the deadline of a pending transaction.
    pending: Option<(Candidate, Seconds)>,
    now: Seconds,
    /// The configuration file.
    saved: String,
    progress: Arc<AtomicUsize>,
}

type Checked<T = ()> = Result<T, String>;

fn unique(worlds: impl IntoIterator<Item = World>) -> Vec<World> {
    let mut unique: Vec<World> = Vec::new();
    for world in worlds {
        if !unique.contains(&world) {
            unique.push(world);
        }
    }
    assert!(unique.len() < 5_000, "the reference allows too much");
    unique
}

fn then(worlds: &[World], next: impl Fn(World) -> Vec<World>) -> Vec<World> {
    unique(worlds.iter().cloned().flat_map(next))
}

fn document(config: &Config) -> String {
    crate::config::persisted_config_document(config).unwrap()
}

impl Walk {
    async fn new(aggregate: bool, progress: Arc<AtomicUsize>) -> Self {
        let configured: Candidate = NEIGHBORS.iter().map(|(name, _)| (*name, START)).collect();
        let last = Last::default();
        let initial = config(&configured, last, aggregate);
        let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial.clone());
        let tap = Tap::default();
        mgr.rib_tx = tap.between(rib_tx.clone());
        let calls: Arc<Mutex<VecDeque<ManagerCall>>> = Arc::default();
        mgr.test_command_hook = Some(Arc::new({
            let calls = Arc::clone(&calls);
            move |mgr, command| {
                if matches!(command, PeerManagerCommand::Ping { .. }) {
                    let call = calls.lock().unwrap().pop_front();
                    if let Some(call) = call {
                        call(mgr);
                    }
                }
            }
        }));
        for neighbor in initial.neighbors.iter() {
            let resolved = initial.resolve_neighbor(neighbor).unwrap();
            let config = PeerManager::peer_manager_config_from_resolved(resolved, false);
            mgr.add_peer(config, false).await.unwrap();
        }
        let (_, updates) = mpsc::channel(1);
        let daemon = run(Retained {
            mgr,
            rib_tx,
            rib_task,
            observer: Observer {
                updates,
                routes: BTreeSet::new(),
                withdrawn: BTreeSet::new(),
            },
            source_peer: observer_peer(),
        });
        Self {
            daemon,
            aggregate,
            tap,
            calls,
            links: BTreeMap::new(),
            asked: Vec::new(),
            worlds: vec![World::new(&configured, aggregate)],
            configured,
            last,
            pending: None,
            now: 0,
            saved: document(&initial),
            progress,
        }
    }

    fn config(&self, candidate: &Candidate) -> Config {
        config(candidate, self.last, self.aggregate)
    }

    async fn ping(peers: &mpsc::Sender<PeerManagerCommand>) {
        let (reply, done) = oneshot::channel();
        let ping = PeerManagerCommand::Ping { reply };
        peers.send(ping).await.unwrap();
        done.await.unwrap();
    }

    /// Run `call` on the manager, between two of its commands.
    fn call(&mut self, call: impl FnOnce(&mut PeerManager) + Send + 'static) {
        self.calls.lock().unwrap().push_back(Box::new(call));
        let peers = self.daemon.peers.clone();
        let done = tokio::spawn(async move { Self::ping(&peers).await });
        self.asked.push(done);
    }

    /// Begin `event`; the manager may be busy and take it later.
    fn start(&mut self, (name, event): NeighborEvent) {
        let peer = key(address(name));
        let link = self.links.get(name).filter(|link| link.up());
        let peers = self.daemon.peers.clone();
        match event {
            Event::Enable | Event::Disable => {
                self.asked.push(tokio::spawn(async move {
                    let (reply, done) = oneshot::channel();
                    let command = if event == Event::Enable {
                        PeerManagerCommand::EnablePeer { peer, reply }
                    } else {
                        let reason = None;
                        PeerManagerCommand::DisablePeer {
                            peer,
                            reason,
                            reply,
                        }
                    };
                    peers.send(command).await.unwrap();
                    let _ = done.await.unwrap();
                }));
            }
            Event::Connect(routes) if link.is_none() => {
                self.links.insert(name, Link::connect(&peers, name, routes));
            }
            Event::Connect(_) => {}
            Event::Announce(routes) => {
                if let Some(link) = link {
                    link.routes.store(routes, Ordering::SeqCst);
                    let _ = link.announce.send(());
                }
            }
            Event::Close => {
                self.links.remove(name);
            }
            Event::Crash if link.is_some() => self.call(move |mgr| {
                let Some(managed) = mgr.peers.get(&peer) else {
                    return;
                };
                let session = SessionIdentity::primary(managed.session_id());
                let notices = Some(mgr.session_notify_tx.clone());
                let exit = SessionTaskExitNotice::new(notices, session, peer.address);
                tokio::spawn(async move {
                    let _exit = exit;
                    std::panic::resume_unwind(Box::new("injected session panic"));
                });
            }),
            Event::Crash => {}
        }
    }

    /// Whether `event` does what the reference takes it to do: a client that
    /// is still connected does not connect again.
    fn applies(&self, (name, event): NeighborEvent) -> bool {
        let up = self.links.get(name).is_some_and(Link::up);
        match event {
            Event::Connect(_) => !up,
            Event::Announce(_) | Event::Close | Event::Crash => up,
            Event::Enable | Event::Disable => true,
        }
    }

    async fn info(&self, name: &str) -> Option<PeerInfo> {
        let (reply, info) = oneshot::channel();
        let peer = key(address(name));
        let command = PeerManagerCommand::GetPeerState { peer, reply };
        self.daemon.peers.send(command).await.unwrap();
        info.await.unwrap()
    }

    /// What the daemon reports. `None` while a session comes up or goes down.
    async fn views(&self) -> Option<BTreeMap<&'static str, View>> {
        let mut views = BTreeMap::new();
        for (name, _) in NEIGHBORS {
            let link = self.links.get(name).filter(|link| link.up());
            let Some(info) = self.info(name).await else {
                if link.is_some() {
                    return None;
                }
                continue;
            };
            let up = info.state == SessionState::Established;
            if up != link.is_some() {
                return None;
            }
            let hold = info.hold_time.unwrap();
            if let Some(link) = link
                && link.hold.load(Ordering::SeqCst) != u32::from(hold)
            {
                return None;
            }
            let row = |family: &str| {
                let rows = info.inbound_prefix_limits.iter();
                (rows.filter(|row| row.family == family).map(|row| row.limit)).next()
            };
            let limit = if self.aggregate {
                info.max_prefixes
            } else {
                row("ipv4_unicast")
            };
            let held = info.admin_down_reason.map(|reason| match reason {
                AdminDownReason::Operator => Held::Operator,
                AdminDownReason::ConfigAdminDown => Held::Config,
                AdminDownReason::MaxPrefixLatched => Held::Limit,
                AdminDownReason::SessionCrashLatched => Held::Crash,
            });
            if info.enabled != held.is_none() {
                return None;
            }
            let view = View {
                held,
                limit,
                restart: info.max_prefix_restart_seconds,
                hold,
                action: info.max_prefix_action.clone(),
                restart_in: (info.max_prefix_restart_remaining_millis).map(|ms| ms.div_ceil(1_000)),
                accepted: up.then(|| u32::try_from(info.prefix_count_ipv4).unwrap()),
            };
            views.insert(name, view);
        }
        Some(views)
    }

    /// Wait until the daemon is quiet in a state the documents allow.
    async fn settle(&mut self) -> Checked {
        for asked in std::mem::take(&mut self.asked) {
            asked
                .await
                .map_err(|error| format!("a command was lost: {error}"))?;
        }
        let started = std::time::Instant::now();
        let mut agreed = 0;
        loop {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let views = self.views().await;
            let seen =
                (views.iter()).flat_map(|views| self.worlds.iter().filter_map(|w| w.seen(views)));
            let worlds = unique(seen);
            if worlds.is_empty() {
                agreed = 0;
                if started.elapsed() > SETTLE {
                    return Err(format!("reported: {views:#?}\nallowed: {:#?}", self.worlds));
                }
                continue;
            }
            agreed += 1;
            if agreed == 5 {
                self.worlds = worlds;
                self.progress.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
        }
    }

    /// The running configuration and the file are what the last step left.
    async fn check_config(&self) -> Checked {
        let running = crate::reload::runtime_config_snapshot(&self.daemon.peers).await?;
        let expected = document(&self.config(&self.configured));
        let running = document(&running);
        for (which, found) in [("running", &running), ("saved", &self.saved)] {
            if *found != expected {
                let mut lines = found.lines().zip(expected.lines());
                let differs = lines.find(|(found, expected)| found != expected);
                return Err(format!("{which} configuration: {differs:?}"));
            }
        }
        Ok(())
    }

    async fn event(&mut self, event: NeighborEvent) -> Checked {
        if self.applies(event) {
            self.start(event);
            self.worlds = then(&self.worlds, |world| world.event(event.0, event.1));
        }
        self.settle().await
    }

    async fn pass(&mut self, seconds: Seconds) -> Checked {
        let until = self.now + seconds;
        while self.now < until {
            let due = self.worlds.iter().filter_map(World::next_due).min();
            let step = due.map_or(until, |due| due.clamp(self.now + 1, until)) - self.now;
            tokio::time::advance(Duration::from_secs(step)).await;
            self.now += step;
            self.worlds = then(&self.worlds, |world| world.pass(step));
            self.settle().await?;
        }
        Ok(())
    }

    /// Wait for `change`, which does `next` to every world. An event that
    /// lands in the middle can come before or after each part of it.
    async fn during<T>(
        &mut self,
        during: Option<(usize, NeighborEvent)>,
        change: impl Future<Output = T>,
        parts: &[&dyn Fn(World) -> Vec<World>],
    ) -> T {
        let mut armed = during.map(|(messages, event)| (event, self.tap.arm(messages)));
        let mut landed = None;
        tokio::pin!(change);
        let result = loop {
            let held = async {
                match &mut armed {
                    Some((_, (held, _))) => held.await.is_ok(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                reached = held => {
                    let (event, (_, release)) = armed.take().unwrap();
                    if reached && self.applies(event) {
                        self.start(event);
                        landed = Some(event);
                        for _ in 0..50 {
                            tokio::task::yield_now().await;
                        }
                    }
                    let _ = release.send(());
                }
                result = &mut change => break result,
            }
        };
        self.tap.disarm();
        let all = |worlds: Vec<World>, parts: &[&dyn Fn(World) -> Vec<World>]| {
            parts
                .iter()
                .fold(worlds, |worlds, part| then(&worlds, part))
        };
        let before = std::mem::take(&mut self.worlds);
        self.worlds = match landed {
            None => all(before, parts),
            Some((name, event)) => unique((0..=parts.len()).flat_map(|at| {
                let worlds = then(&all(before.clone(), &parts[..at]), |w| w.event(name, event));
                all(worlds, &parts[at..])
            })),
        };
        result
    }

    /// Make the last neighbor's edit, and with it the change, fail.
    fn fail_last(&mut self, fails: Option<Fails>, armed: bool) {
        if armed {
            match fails {
                Some(Fails::InPlace) => self.last.description ^= true,
                Some(Fails::Session) => self.last.hold ^= true,
                _ => {}
            }
        }
        match fails {
            Some(Fails::InPlace) => self.call(move |mgr| {
                mgr.inject_hot_update_refusals.clear();
                mgr.inject_hot_update_refusals
                    .extend(armed.then(|| key(LAST)));
            }),
            Some(Fails::Session) => self.call(move |mgr| {
                mgr.inject_reconfigure_failures.clear();
                (mgr.inject_reconfigure_failures).extend(armed.then(|| (key(LAST), 0)));
            }),
            _ => {}
        }
    }

    async fn change(&mut self, change: &Change) -> Checked {
        if self.pending.is_some() {
            return Ok(());
        }
        let next = edited(&self.configured, &change.edits, self.aggregate);
        let last = self.last;
        self.fail_last(change.fails, true);
        let config = self.config(&next);
        let done = match change.kind {
            Kind::Reload => self.reload(change, &next, config).await,
            Kind::Transaction => self.transaction(change, &next, config).await,
        }?;
        if done {
            self.configured = next;
        } else {
            self.last = last;
        }
        self.fail_last(change.fails, false);
        self.settle().await
    }

    async fn reload(
        &mut self,
        change: &Change,
        next: &Candidate,
        desired: Config,
    ) -> Checked<bool> {
        use crate::reload::{
            HonorRedrive, SighupReloadOutcome, SighupReloadPlan, reload_config_with_tcp_ao,
        };
        let baseline = crate::reload::runtime_config_snapshot(&self.daemon.peers).await?;
        let listeners = baseline.global.telemetry.clone();
        let plan = SighupReloadPlan {
            baseline_runtime: baseline,
            desired: crate::AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
            honor_redrive: HonorRedrive::default(),
            running_cluster_id: None,
        };
        let (peers, internal, rib) = (
            self.daemon.peers.clone(),
            self.daemon.internal.clone(),
            self.daemon.rib_tx.clone(),
        );
        let reload = async {
            let reload = reload_config_with_tcp_ao(
                plan,
                listeners.grpc_tcp.as_ref(),
                listeners.grpc_uds.as_ref(),
                &peers,
                Some(&internal),
                Some(&rib),
                None,
                None,
                None,
                None,
            );
            match Box::pin(reload).await {
                SighupReloadOutcome::Acknowledged(authority) => {
                    let (ack, adopted) = oneshot::channel();
                    let adopt = InternalCommand::ReplaceConfigSnapshot {
                        config: Box::new(authority.runtime),
                        deletions: authority.deletions,
                        ack: Some(ack),
                    };
                    internal.send(adopt).await.unwrap();
                    adopted.await.unwrap().map(|()| true)
                }
                SighupReloadOutcome::CleanNoEffect(_) => Ok(false),
                SighupReloadOutcome::RecoveryFenced { error, .. } => {
                    Err(format!("the reload is fenced: {error}"))
                }
            }
        };
        let begin = |world: World| world.begin(next, Kind::Reload);
        let failing = change.fails.is_some();
        let done = if failing {
            let undo = |world: World| world.undo(Undo::Failed);
            self.during(change.during, reload, &[&begin, &undo]).await?
        } else {
            let keep = |world: World| vec![world.keep()];
            self.during(change.during, reload, &[&begin, &keep]).await?
        };

        if done == failing {
            return Err(format!(
                "the reload {}",
                if done { "succeeded" } else { "was refused" }
            ));
        }
        if done {
            self.saved = document(&desired);
        }
        Ok(done)
    }

    async fn transaction(
        &mut self,
        change: &Change,
        next: &Candidate,
        desired: Config,
    ) -> Checked<bool> {
        let candidate_toml = document(&desired);
        let confirm_id = if change.confirm { "walk" } else { "" }.to_owned();
        let request = proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: self.daemon.token(&candidate_toml).await,
            candidate_toml,
            confirm_id,
            confirm_timeout_seconds: if change.confirm {
                u32::try_from(CONFIRM).unwrap()
            } else {
                0
            },
            ..Default::default()
        };
        let mut apply = tokio::spawn(self.daemon.controller.clone().apply(request));
        let (_, idle) = mpsc::channel(1);
        let mut events = std::mem::replace(&mut self.daemon.persist, idle);
        // The candidate file is written before the runtime changes.
        let staged = tokio::select! {
            staged = events.recv() => staged,
            result = &mut apply => {
                self.daemon.persist = events;
                let response = result.unwrap().map_err(|error| format!("apply: {error}"))?;
                let noop = proto::ConfigTransactionPlanStatus::Noop as i32;
                if response.status == noop && *next == self.configured {
                    return Ok(false);
                }
                let plan = self.daemon.plan_toml(&document(&desired)).await;
                return Err(format!(
                    "the plan was refused: {:?} {}",
                    plan.unsupported_sections, plan.human_text
                ));
            }
        };
        let Some(ConfigEvent::ConfigTransactionCommitted {
            candidate_toml,
            ack: Some(ack),
            ..
        }) = staged
        else {
            return Err("a transaction stages its candidate file".into());
        };
        let ends = |result: Result<_, _>, fails: Option<Fails>| match (result, fails) {
            (Ok(_), None) | (Err(_), Some(_)) => Ok(fails.is_none()),
            (result, _) => Err(format!("{fails:?}: {result:?}")),
        };
        if change.fails == Some(Fails::Stage) {
            ack.fail_write("refused by the walk");
            self.daemon.persist = events;
            return ends(apply.await.unwrap(), change.fails);
        }
        let ConfigPersistAck::Staged { staged, commit } = ack else {
            return Err("a transaction stages its candidate file".into());
        };
        let _ = staged.send(Ok(()));
        let begin = |world: World| world.begin(next, Kind::Transaction);
        if matches!(change.fails, Some(Fails::InPlace | Fails::Session)) {
            let undo = |world: World| world.undo(Undo::Failed);
            let result = self.during(change.during, apply, &[&begin, &undo]).await;
            self.daemon.persist = events;
            return ends(result.unwrap(), change.fails);
        }
        // Every runtime change is made and the file is not replaced yet.
        let Ok(publish) = self.during(change.during, commit, &[&begin]).await else {
            return Err(format!("the apply ended early: {:?}", apply.await.unwrap()));
        };
        self.settle().await?;
        for event in &change.unsaved {
            self.event(*event).await?;
        }
        let refused = change.fails == Some(Fails::Publish);
        let _ = publish.send(if refused {
            ConfigPersistCommitOutcome::NotPublished("refused by the walk".into())
        } else {
            ConfigPersistCommitOutcome::PublishedDurable
        });
        let result = apply.await.unwrap();
        self.daemon.persist = events;
        let done = ends(result, change.fails)?;
        if !done {
            self.worlds = then(&self.worlds, |world| world.undo(Undo::Refused));
            return Ok(false);
        }
        self.saved = candidate_toml;
        if change.confirm {
            self.pending = Some((self.configured.clone(), self.now + CONFIRM));
        } else {
            self.worlds = then(&self.worlds, |world| vec![world.keep()]);
        }
        Ok(true)
    }

    async fn end(&mut self, end: End, during: Option<(usize, NeighborEvent)>) -> Checked {
        let Some((prior, deadline)) = self.pending.take() else {
            return Ok(());
        };
        let controller = self.daemon.controller.clone();
        let confirm_id = "walk".to_owned();
        if end == End::Confirm {
            let request = proto::ConfirmConfigTransactionRequest { confirm_id };
            let confirmed = controller.confirm(request).await;
            confirmed.map_err(|error| format!("confirm: {error}"))?;
            self.worlds = then(&self.worlds, |world| vec![world.keep()]);
            return self.settle().await;
        }
        if end == End::Expire {
            self.pass(deadline - self.now - 1).await?;
        }
        let abort = (end == End::Abort).then(|| {
            tokio::spawn(
                controller
                    .clone()
                    .abort(proto::AbortConfigTransactionRequest { confirm_id }),
            )
        });
        let (_, idle) = mpsc::channel(1);
        let mut events = std::mem::replace(&mut self.daemon.persist, idle);
        let undo = |world: World| world.undo(Undo::Reverted);
        if end == End::Expire {
            tokio::time::advance(Duration::from_secs(1)).await;
            self.now += 1;
            self.worlds = then(&self.worlds, |world| world.pass(1));
        }
        let status = controller.status_fn();
        let revert = async {
            let Some(ConfigEvent::ConfigTransactionCommitted {
                candidate_toml,
                ack: Some(ConfigPersistAck::Staged { staged, commit }),
                ..
            }) = events.recv().await
            else {
                return Err("a rollback stages the prior file".to_owned());
            };
            let _ = staged.send(Ok(()));
            let publish = commit.await.map_err(|_| "the rollback ended early")?;
            let _ = publish.send(ConfigPersistCommitOutcome::PublishedDurable);
            if let Some(abort) = abort {
                let aborted = abort.await.unwrap();
                aborted.map_err(|error| format!("abort: {error}"))?;
                return Ok(candidate_toml);
            }
            loop {
                use proto::ConfigTransactionConfirmationStatus as Status;
                let request = proto::GetConfigTransactionStatusRequest::default();
                let record = status(request).await.map_err(|error| format!("{error}"))?;
                match record.confirmation.unwrap().status() {
                    Status::Pending => tokio::task::yield_now().await,
                    Status::AutoReverted => return Ok(candidate_toml),
                    other => return Err(format!("the timeout ended as {other:?}")),
                }
            }
        };
        let saved = self.during(during, revert, &[&undo]).await;
        self.daemon.persist = events;
        self.saved = saved?;
        self.configured = prior;
        self.settle().await
    }

    async fn step(&mut self, step: &Step) -> Checked {
        match step {
            Step::Event(event) => self.event(*event).await,
            Step::Pass(seconds) => {
                let left = self
                    .pending
                    .as_ref()
                    .map(|(_, deadline)| deadline - self.now);
                match left.filter(|left| left <= seconds) {
                    Some(_) => self.end(End::Expire, None).await,
                    None => self.pass(*seconds).await,
                }
            }
            Step::Change(change) => self.change(change).await,
            Step::End(end, during) => self.end(*end, *during).await,
        }?;
        self.check_config().await
    }
}

/// Run `steps`, or say which one ends in a state the documents don't allow.
fn walk(steps: &[Step], aggregate: bool) -> Result<(), (usize, String)> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let progress = Arc::new(AtomicUsize::new(0));
    let (done, ended) = std::sync::mpsc::channel::<()>();
    let stuck = Arc::new(Notify::new());
    // A paused clock runs ahead when nothing is ready, except while a
    // blocking task runs. This one also reports a step that is stuck.
    runtime.spawn_blocking({
        let (progress, stuck) = (Arc::clone(&progress), Arc::clone(&stuck));
        move || {
            let mut last = 0;
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = ended.recv_timeout(STALL) {
                let now = progress.load(Ordering::SeqCst);
                if now == last {
                    stuck.notify_one();
                }
                last = now;
            }
        }
    });
    let result = runtime.block_on(async {
        let mut walk = Walk::new(aggregate, progress).await;
        for (index, step) in steps.iter().enumerate() {
            let result = tokio::select! {
                result = Box::pin(walk.step(step)) => result,
                () = stuck.notified() => Err("the step is stuck".into()),
            };
            result.map_err(|error| (index, error))?;
        }
        walk.daemon.rib_task.abort();
        Ok(())
    });
    drop(done);
    runtime.shutdown_background();
    result
}

/// Drop steps the failure does not need.
fn shorten(mut steps: Vec<Step>, aggregate: bool) -> Vec<Step> {
    let mut size = steps.len().div_ceil(2);
    loop {
        let mut at = 0;
        while at < steps.len() {
            let mut fewer = steps.clone();
            fewer.drain(at..(at + size).min(steps.len()));
            if walk(&fewer, aggregate).is_err() {
                steps = fewer;
            } else {
                at += size;
            }
        }
        if size == 1 {
            return steps;
        }
        size = size.div_ceil(2);
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

/// `RUSTBGPD_RUN_WALK_SEED` is the first seed, `RUSTBGPD_RUN_WALK_SEEDS` how
/// many follow and `RUSTBGPD_RUN_WALK_STEPS` the length of each history.
#[test]
fn random_histories_leave_every_neighbor_as_documented() {
    let first = number("RUSTBGPD_RUN_WALK_SEED", 1);
    let steps = usize::try_from(number("RUSTBGPD_RUN_WALK_STEPS", 60)).unwrap();
    let mut failed = String::new();
    for seed in first..first + number("RUSTBGPD_RUN_WALK_SEEDS", 10) {
        let mut history = history(seed, steps);
        let aggregate = seed % 3 == 0;
        let Err((at, mut error)) = walk(&history, aggregate) else {
            continue;
        };
        history.truncate(at + 1);
        let mut shorter = shorten(history, aggregate);
        if let Err((at, again)) = walk(&shorter, aggregate) {
            shorter.truncate(at + 1);
            error = again;
        }
        writeln!(failed, "seed {seed}, step {at}, aggregate {aggregate}:").unwrap();
        for step in &shorter {
            writeln!(failed, "  {step:?}").unwrap();
        }
        writeln!(failed, "{error}\n").unwrap();
    }
    assert!(failed.is_empty(), "{failed}");
}
