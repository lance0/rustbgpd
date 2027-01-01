//! Seeded random histories of neighbors whose settings change while they run:
//! reloads and config transactions that succeed, fail and are taken back,
//! between operator commands, prefix-limit stops, timed restarts, lost
//! connections and crashed sessions, some of them in the middle of a change.
//! After every step each neighbor must run or stay stopped as `reference`
//! says, with the settings it says.
//!
//! The neighbors are two static ones, a member of a dynamic range and an
//! interface-only one. Each history edits two of them. A static neighbor's
//! own policy chain changes by reload only: the planner refuses such a
//! transaction.
//!
//! The manager, the transaction controller, the RIB and the sessions are the
//! real ones. The clock stands still except where a step moves it.
mod intent;
mod reference;

use super::transactions::{Daemon, run};
use super::walk::{Client, Random};
use super::*;
use crate::config_transaction_control::ConfigTransactionController;
use crate::peer_manager::tests::unnumbered;
use reference::{
    Action, Candidate, DYNAMIC, Event, Held, Kind, PORT, Seconds, Settings, Undo, View, World,
};
use rustbgpd_api::peer_types::{
    AdminDownReason, ConfigEvent, ConfigPersistAck, ConfigPersistCommitOutcome,
};
use rustbgpd_api::proto;
use rustbgpd_api::server::ConfigTransactionApplyError;
use rustbgpd_transport::SessionTaskExitNotice;
use rustbgpd_wire::{
    ExtendedNextHopFamily, Ipv4NlriEntry, MpReachNlri, MpUnreachNlri, NlriEntry,
    RouteRefreshMessage, RouteRefreshSubtype,
};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, AtomicUsize};

const NEIGHBORS: [&str; 4] = ["a", "b", DYNAMIC, PORT];
/// The interface of the interface-only neighbor, and its index.
const INTERFACE: (&str, u32) = ("swp1", 7);
/// Configured last and never connected: its edit is the one that fails.
const LAST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 250));
const MAX_ROUTES: u32 = 3;
/// How long an applied transaction waits for its confirmation.
const CONFIRM: Seconds = 97;
/// Real time the daemon has to reach the expected state. A step without any
/// progress for four times as long is stuck.
const SETTLE: Duration = Duration::from_secs(5);
/// The same while a failing history is made shorter.
const SETTLE_AGAIN: Duration = Duration::from_millis(500);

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
    /// The neighbor whose session takes no command until the change is over.
    busy: Option<&'static str>,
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

/// What a history draws from: random numbers and two of the neighbors.
struct Draw {
    random: Random,
    names: [&'static str; 2],
}

impl Draw {
    fn below(&mut self, n: usize) -> usize {
        self.random.below(n)
    }

    fn name(&mut self) -> &'static str {
        self.names[self.below(2)]
    }
}

fn event(random: &mut Draw) -> NeighborEvent {
    let name = random.name();
    let routes = [0, 1, 2, MAX_ROUTES, MAX_ROUTES][random.below(5)];
    let event = match random.below(14) {
        0..=3 => Event::Connect(routes),
        4..=6 => Event::Announce(routes),
        7 | 8 => Event::Enable,
        9 => Event::Disable,
        10 => Event::Close,
        11 | 12 => Event::Drain {
            on: random.below(3) > 0,
            all: random.below(3) == 0,
        },
        _ => Event::Crash,
    };
    let event = match random.below(5) {
        0 if name == PORT => Event::Lose,
        1 if name == PORT => Event::Find,
        _ => event,
    };
    (name, event)
}

fn field(random: &mut Draw) -> Field {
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

/// A static neighbor at a configured address.
fn fixed(name: &str) -> bool {
    name == "a" || name == "b"
}

fn change(random: &mut Draw) -> Change {
    let transaction = random.below(2) == 0;
    let name = random.name();
    let mut edits: Vec<_> = (0..=random.below(3))
        .map(|_| (name, field(random)))
        .collect();
    if random.below(3) == 0 {
        edits.push((random.name(), field(random)));
    }
    // The planner refuses a transaction that changes static neighbors and
    // others, or the policy chain of a static neighbor.
    let others = transaction && !fixed(name);
    if transaction {
        edits.retain(|(other, field)| match field {
            _ if others => *other == name,
            Field::Narrow(_) => false,
            _ => fixed(other),
        });
        // A new policy and a new timer: neither may hide the other.
        if others && random.below(4) == 0 {
            edits = vec![
                (name, Field::Narrow(random.below(2) == 0)),
                (name, Field::Restart([Some(10), Some(40)][random.below(2)])),
            ];
        }
    }
    let fails = match random.below(6) {
        0 if transaction => Some(Fails::Stage),
        1 | 2 if transaction => Some(Fails::Publish),
        // The last neighbor is a static one.
        _ if others => None,
        0 | 1 => Some(Fails::InPlace),
        3 => Some(Fails::Session),
        _ => None,
    };
    if !transaction && fixed(name) && random.below(8) == 0 {
        return Change {
            kind: Kind::Reload,
            edits: vec![(name, Field::Down(true))],
            fails,
            confirm: false,
            busy: Some(name),
            during: None,
            unsaved: Vec::new(),
        };
    }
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
        busy: None,
        during,
        unsaved,
    }
}

/// The history of one seed. Each step stands on its own, so a failing
/// history can lose steps and still run.
fn history(seed: u64, steps: usize) -> Vec<Step> {
    let pairs = [("a", DYNAMIC), ("a", "b"), ("b", PORT), (DYNAMIC, PORT)];
    let (first, second) = pairs[usize::try_from(seed % 4).unwrap()];
    let random = &mut Draw {
        random: Random(seed),
        names: [first, second],
    };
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
        // The range and the interface stay, and the group of a range cannot
        // set `admin_down`.
        match field {
            Field::Present(_) if *name == DYNAMIC || *name == PORT => continue,
            Field::Down(_) if *name == DYNAMIC => continue,
            _ => {}
        }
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
        let table = if *name == DYNAMIC {
            format!(
                "[[dynamic_neighbors]]\nprefix = \"127.0.1.0/24\"\nremote_asn = {SOURCE_ASN}\n\
                 peer_group = \"edge\"\n[peer_groups.edge]\n"
            )
        } else if *name == PORT {
            let interface = INTERFACE.0;
            format!(
                "[[neighbors]]\ninterface = \"{interface}\"\nremote_asn = {SOURCE_ASN}\n\
                 families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n"
            )
        } else {
            let address = address(name, 0).ip();
            format!("[[neighbors]]\naddress = \"{address}\"\nremote_asn = {SOURCE_ASN}\n")
        };
        write!(
            toml,
            "{table}import_policy_chain = [\"{policy}\"]\nmax_prefix_action = \"{action}\"\n\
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

/// Where a neighbor connects from. The interface-only neighbor has another
/// address each time it is `found`.
fn address(name: &str, found: u16) -> SocketAddr {
    let host = match name {
        "a" => [127, 0, 0, 7],
        "b" => [127, 0, 0, 9],
        DYNAMIC => [127, 0, 1, 7],
        _ => {
            let address = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2 + found);
            return std::net::SocketAddrV6::new(address, 40000, 0, INTERFACE.1).into();
        }
    };
    SocketAddr::from((host, 40000))
}

/// The client end of a neighbor's connection.
struct Link {
    /// Send the routes again after a change, or close when dropped.
    announce: mpsc::UnboundedSender<()>,
    routes: Arc<AtomicU32>,
    /// The hold time in the daemon's OPEN, 0 until the session is up.
    hold: Arc<AtomicU32>,
    traffic: Arc<Traffic>,
    task: tokio::task::JoinHandle<()>,
}

/// Counts the messages of a session at both ends after the daemon's OPEN, to
/// tell when none is on its way.
struct Traffic {
    metrics: BgpMetrics,
    /// The neighbor in the daemon's metrics.
    label: String,
    /// What the daemon had received and sent before.
    before: Mutex<(u64, u64)>,
    /// What the client sent or is about to send, and what it received.
    sent: AtomicU64,
    received: AtomicU64,
}

impl std::fmt::Debug for Traffic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (received, sent) = self.metrics.peer_message_totals(&self.label);
        let before = self.before.lock().unwrap();
        write!(
            f,
            "client sent {:?} and received {:?}, daemon received {received} and sent {sent}, \
             {before:?} before",
            self.sent, self.received
        )
    }
}

impl Traffic {
    fn begin(&self) {
        *self.before.lock().unwrap() = self.metrics.peer_message_totals(&self.label);
    }

    fn delivered(&self) -> bool {
        let (received, sent) = self.metrics.peer_message_totals(&self.label);
        let before = *self.before.lock().unwrap();
        received >= before.0 + self.sent.load(Ordering::SeqCst)
            && before.1 + self.received.load(Ordering::SeqCst) >= sent
    }
}

fn route(n: u32) -> Ipv4NlriEntry {
    Ipv4NlriEntry {
        path_id: 0,
        prefix: Ipv4Prefix::new(Ipv4Addr::new(10, u8::try_from(n).unwrap(), 0, 0), 24),
    }
}

/// An UPDATE with the first `routes` routes and without the others. The
/// interface-only neighbor has no IPv4 next hop (RFC 8950).
fn update(routes: u32, unnumbered: bool) -> Message {
    if unnumbered {
        return update_with_ipv6_next_hop(routes);
    }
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

fn update_with_ipv6_next_hop(routes: u32) -> Message {
    let entry = |n| NlriEntry {
        path_id: 0,
        prefix: Prefix::V4(route(n).prefix),
    };
    let withdrawn =
        MpUnreachNlri::unicast(Afi::Ipv4, (routes + 1..=MAX_ROUTES).map(entry).collect());
    let announced = MpReachNlri::unicast(
        Afi::Ipv4,
        "2001:db8::2".parse().unwrap(),
        (1..=routes).map(entry).collect(),
    );
    let mut attributes = Vec::new();
    if routes < MAX_ROUTES {
        attributes.push(PathAttribute::MpUnreachNlri(Box::new(withdrawn)));
    }
    if routes > 0 {
        attributes.extend([
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN])],
            }),
            PathAttribute::MpReachNlri(Box::new(announced)),
        ]);
    }
    let mode = Ipv4UnicastMode::MpReach;
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &attributes,
        true,
        false,
        mode,
    ))
}

impl Link {
    fn connect(
        peers: &mpsc::Sender<PeerManagerCommand>,
        metrics: &BgpMetrics,
        address: SocketAddr,
        routes: u32,
    ) -> Self {
        let (announce, mut announced) = mpsc::unbounded_channel();
        let label = if address.is_ipv6() {
            rustbgpd_telemetry::interface_peer_label(INTERFACE.0)
        } else {
            address.ip().to_string()
        };
        let traffic = Arc::new(Traffic {
            metrics: metrics.clone(),
            label,
            before: Mutex::default(),
            // OPEN, KEEPALIVE, End-of-RIB and the routes; one KEEPALIVE back.
            sent: AtomicU64::new(4),
            received: AtomicU64::new(1),
        });
        let routes = Arc::new(AtomicU32::new(routes));
        let hold = Arc::new(AtomicU32::new(0));
        let peers = peers.clone();
        let task = tokio::spawn({
            let (routes, hold) = (Arc::clone(&routes), Arc::clone(&hold));
            let traffic = Arc::clone(&traffic);
            async move {
                let mut open = graceful_open(SOURCE_ASN);
                open.hold_time = u16::MAX;
                open.capabilities
                    .retain(|c| !matches!(c, Capability::GracefulRestart { .. }));
                (open.capabilities)
                    .extend([Capability::RouteRefresh, Capability::EnhancedRouteRefresh]);
                if address.is_ipv6() {
                    let next_hop = ExtendedNextHopFamily {
                        nlri_afi: Afi::Ipv4,
                        nlri_safi: Safi::Unicast,
                        next_hop_afi: Afi::Ipv6,
                    };
                    open.capabilities.extend([
                        Capability::MultiProtocol {
                            afi: Afi::Ipv6,
                            safi: Safi::Unicast,
                        },
                        Capability::ExtendedNextHop(vec![next_hop]),
                    ]);
                }
                let opened = || traffic.begin();
                let dial = Client::dial(&peers, address, open, opened);
                let Some((mut client, theirs)) = dial.await else {
                    return;
                };
                hold.store(theirs.hold_time.into(), Ordering::SeqCst);
                let current = || update(routes.load(Ordering::SeqCst), address.is_ipv6());
                let mut up = client.send(&current()).await;
                while up {
                    up = tokio::select! {
                        message = client.next() => match message {
                            None => false,
                            Some(Message::RouteRefresh(request))
                                if request.subtype() == RouteRefreshSubtype::Normal =>
                            {
                                traffic.sent.fetch_add(3, Ordering::SeqCst);
                                traffic.received.fetch_add(1, Ordering::SeqCst);
                                let marker = |subtype| {
                                    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
                                    Message::RouteRefresh(RouteRefreshMessage::new_with_subtype(afi, safi, subtype))
                                };
                                client.send(&marker(RouteRefreshSubtype::BoRR)).await
                                    && client.send(&current()).await
                                    && client.send(&marker(RouteRefreshSubtype::EoRR)).await
                            }
                            Some(Message::Keepalive) => {
                                traffic.sent.fetch_add(1, Ordering::SeqCst);
                                traffic.received.fetch_add(1, Ordering::SeqCst);
                                client.send(&Message::Keepalive).await
                            }
                            Some(_) => {
                                traffic.received.fetch_add(1, Ordering::SeqCst);
                                true
                            }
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
            traffic,
            task,
        }
    }

    fn up(&self) -> bool {
        !self.task.is_finished()
    }
}

type ManagerCall = Box<dyn FnOnce(&mut PeerManager) + Send>;
type AbortResult = Result<proto::AbortConfigTransactionResponse, ConfigTransactionApplyError>;
type ManagerCalls = Arc<Mutex<VecDeque<ManagerCall>>>;

/// Calls the manager makes one by one, each at its next `Ping`.
fn take_calls(mgr: &mut PeerManager) -> ManagerCalls {
    let calls = ManagerCalls::default();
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
    calls
}

/// End the task of `peer`'s session as a panic does.
fn crash(mgr: &mut PeerManager, peer: &PeerKey) {
    let Some(managed) = mgr.peers.get(peer) else {
        return;
    };
    let session = SessionIdentity::primary(managed.session_id());
    let notices = Some(mgr.session_notify_tx.clone());
    let exit = SessionTaskExitNotice::new(notices, session, peer.address);
    tokio::spawn(async move {
        let _exit = exit;
        std::panic::resume_unwind(Box::new("injected session panic"));
    });
}

/// Reload `desired` as SIGHUP does. `false` when it was rejected without
/// effect.
async fn reload(
    peers: &mpsc::Sender<PeerManagerCommand>,
    internal: &mpsc::Sender<InternalCommand>,
    rib: &mpsc::Sender<RibUpdate>,
    desired: Config,
) -> Checked<bool> {
    use crate::reload::{
        HonorRedrive, SighupReloadOutcome, SighupReloadPlan, reload_config_with_tcp_ao,
    };
    let baseline = crate::reload::runtime_config_snapshot(peers).await?;
    let listeners = baseline.global.telemetry.clone();
    let plan = SighupReloadPlan {
        baseline_runtime: baseline,
        desired: crate::AcceptedConfigSnapshot::from_config_for_test(desired),
        honor_redrive: HonorRedrive::default(),
        running_cluster_id: None,
    };
    let reload = reload_config_with_tcp_ao(
        plan,
        listeners.grpc_tcp.as_ref(),
        listeners.grpc_uds.as_ref(),
        peers,
        Some(internal),
        Some(rib),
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
}

/// The messages still to pass, where to tell that one is held, and what lets
/// it go.
type Armed = (usize, oneshot::Sender<()>, oneshot::Receiver<()>);

/// Stops the messages from the manager and its sessions to the RIB at a
/// chosen one, until the walk lets them pass.
#[derive(Clone, Default)]
struct Tap(Arc<Mutex<Option<Armed>>>);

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

async fn add_neighbors(mgr: &mut PeerManager, config: &Config) {
    for neighbor in &config.neighbors {
        let resolved = config.resolve_neighbor(neighbor).unwrap();
        let config = PeerManager::peer_manager_config_from_resolved(resolved, false);
        mgr.add_peer(config).await.unwrap();
    }
}

fn run_daemon(
    mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
) -> Daemon {
    let (_, updates) = mpsc::channel(1);
    run(Retained {
        mgr,
        rib_tx,
        rib_task,
        observer: Observer {
            updates,
            routes: BTreeSet::new(),
            withdrawn: BTreeSet::new(),
        },
        source_peer: observer_peer(),
    })
}

fn held(reason: AdminDownReason) -> Held {
    match reason {
        AdminDownReason::Operator => Held::Operator,
        AdminDownReason::ConfigAdminDown => Held::Config,
        AdminDownReason::MaxPrefixLatched => Held::Limit,
        AdminDownReason::SessionCrashLatched => Held::Crash,
    }
}

/// Apply `desired`, with a confirmation timer or without.
async fn apply_request(
    daemon: &Daemon,
    desired: &Config,
    confirm: bool,
) -> proto::ApplyConfigTransactionRequest {
    let candidate_toml = document(desired);
    let timeout = u32::try_from(CONFIRM).unwrap();
    proto::ApplyConfigTransactionRequest {
        expected_runtime_snapshot_token: daemon.token(&candidate_toml).await,
        candidate_toml,
        confirm_id: if confirm { "walk" } else { "" }.to_owned(),
        confirm_timeout_seconds: if confirm { timeout } else { 0 },
        ..Default::default()
    }
}

/// Save the file of a rollback and wait for its end: that of `abort`, or of
/// the confirmation timer. Returns the file.
async fn reverted(
    controller: &ConfigTransactionController,
    events: &mut mpsc::Receiver<ConfigEvent>,
    abort: Option<tokio::task::JoinHandle<AbortResult>>,
) -> Checked<String> {
    let Some(ConfigEvent::ConfigTransactionCommitted {
        candidate_toml,
        ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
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
    let status = controller.status_fn();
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
}

struct Walk {
    daemon: Daemon,
    metrics: BgpMetrics,
    aggregate: bool,
    tap: Tap,
    calls: ManagerCalls,
    links: BTreeMap<&'static str, Link>,
    /// How often the interface-only neighbor was found.
    found: u16,
    port: unnumbered::PortChannels,
    /// Whether its interface is up.
    carrier: bool,
    /// Commands still waiting for their answer.
    asked: Vec<tokio::task::JoinHandle<()>>,
    /// Every state the documents allow for what has happened so far.
    worlds: Vec<World>,
    configured: Candidate,
    last: Last,
    /// The neighbors whose policy a change moved.
    policies: BTreeSet<&'static str>,
    /// The prior configuration and the deadline of a pending transaction.
    pending: Option<(Candidate, Seconds)>,
    now: Seconds,
    /// The configuration file.
    saved: String,
    progress: Arc<AtomicUsize>,
    settles: Duration,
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
    async fn new(aggregate: bool, progress: Arc<AtomicUsize>, settles: Duration) -> Self {
        let configured: Candidate = NEIGHBORS.iter().map(|name| (*name, START)).collect();
        let last = Last::default();
        let initial = config(&configured, last, aggregate);
        let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial.clone());
        let tap = Tap::default();
        mgr.rib_tx = tap.between(rib_tx.clone());
        let calls = take_calls(&mut mgr);
        add_neighbors(&mut mgr, &initial).await;
        let metrics = mgr.metrics.clone();
        let (mgr, port) = unnumbered::attach_bound_port(mgr).await;
        let daemon = run_daemon(mgr, rib_tx, rib_task);
        Self {
            daemon,
            metrics,
            aggregate,
            tap,
            calls,
            links: BTreeMap::new(),
            found: 0,
            port,
            carrier: true,
            asked: Vec::new(),
            worlds: vec![World::new(&configured, aggregate)],
            configured,
            last,
            policies: BTreeSet::new(),
            pending: None,
            now: 0,
            saved: document(&initial),
            progress,
            settles,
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
        let (peer, from) = (self.key(name), address(name, self.found));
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
            Event::Drain { on, all } => {
                self.asked.push(tokio::spawn(async move {
                    let (reply, done) = oneshot::channel();
                    let command = PeerManagerCommand::SetGracefulShutdown {
                        peer: (!all).then_some(peer),
                        enabled: on,
                        reply,
                    };
                    peers.send(command).await.unwrap();
                    let _ = done.await.unwrap();
                }));
            }
            Event::Connect(routes) if link.is_none() => {
                let link = Link::connect(&peers, &self.metrics, from, routes);
                self.links.insert(name, link);
            }
            Event::Announce(routes) => {
                if let Some(link) = link {
                    link.routes.store(routes, Ordering::SeqCst);
                    link.traffic.sent.fetch_add(1, Ordering::SeqCst);
                    let _ = link.announce.send(());
                }
            }
            Event::Close => {
                self.links.remove(name);
            }
            Event::Lose | Event::Find => {
                self.carrier = event == Event::Find;
                let (interface, index) = INTERFACE;
                let links = [(interface, index, self.carrier)];
                self.port.0.send_replace(unnumbered::snapshot(true, &links));
                if self.carrier {
                    self.found += 1;
                    let found = unnumbered::learned(2 + self.found);
                    self.call(move |mgr| mgr.handle_discovery_event(found));
                }
            }
            Event::Crash if link.is_some() => self.call(move |mgr| crash(mgr, &peer)),
            Event::Connect(_) | Event::Crash => {}
        }
    }

    /// Whether `event` does what the reference takes it to do: a client that
    /// is still connected does not connect again.
    fn applies(&self, (name, event): NeighborEvent) -> bool {
        let up = self.links.get(name).is_some_and(Link::up);
        match event {
            Event::Connect(_) => !up,
            Event::Announce(_) | Event::Close | Event::Crash => up,
            Event::Enable | Event::Disable | Event::Drain { .. } => true,
            Event::Lose => self.carrier,
            Event::Find => !self.carrier,
        }
    }

    fn key(&self, name: &str) -> PeerKey {
        let interface = (name == PORT).then(|| INTERFACE.0.to_owned());
        PeerKey::new(address(name, self.found).ip(), interface, None)
    }

    /// What the daemon reports, or what is still on its way while a session
    /// comes up or goes down.
    async fn views(&self) -> Result<BTreeMap<&'static str, View>, String> {
        let (reply, infos) = oneshot::channel();
        let command = PeerManagerCommand::ListPeers { reply };
        self.daemon.peers.send(command).await.unwrap();
        let infos = infos.await.unwrap();
        let mut views = BTreeMap::new();
        for name in NEIGHBORS {
            let link = self.links.get(name).filter(|link| link.up());
            let peer = self.key(name);
            let info = infos.iter().find(|info| match &info.interface_only {
                Some(_) => name == PORT,
                None => info.address == peer.address,
            });
            let Some(info) = info else {
                if link.is_some() {
                    return Err(format!("{name} is connected and not a neighbor"));
                }
                continue;
            };
            let up = info.state == SessionState::Established;
            if up != link.is_some() {
                let link = link.map(|link| &link.traffic);
                return Err(format!("{name} is {:?} with {link:?}", info.state));
            }
            let hold_time = info.hold_time.unwrap();
            if let Some(link) = link
                && (link.hold.load(Ordering::SeqCst) != u32::from(hold_time)
                    || !link.traffic.delivered())
            {
                return Err(format!(
                    "{name} is up with hold time {hold_time}, its client has {:?} and {:?}",
                    link.hold, link.traffic
                ));
            }
            let row = |family: &str| {
                let rows = info.inbound_prefix_limits.iter();
                (rows.filter(|row| row.family == family).map(|row| row.limit)).next()
            };
            let unbound =
                (info.interface_only.as_ref()).is_some_and(|state| state.learned_address.is_none());
            let limit = if self.aggregate {
                Some(info.max_prefixes)
            } else {
                (!unbound).then(|| row("ipv4_unicast"))
            };
            let held = info.admin_down_reason.map(held);
            if info.enabled != held.is_none() {
                return Err(format!("{name} is enabled: {}, {held:?}", info.enabled));
            }
            let view = View {
                held,
                drained: info.graceful_shutdown_advertise_intent,
                limit,
                restart: info.max_prefix_restart_seconds,
                hold: hold_time,
                action: info.max_prefix_action.clone(),
                restart_in: (info.max_prefix_restart_remaining_millis).map(|ms| ms.div_ceil(1_000)),
                accepted: up.then(|| u32::try_from(info.prefix_count_ipv4).unwrap()),
            };
            views.insert(name, view);
        }
        Ok(views)
    }

    /// Wait until the daemon is quiet in a state the documents allow.
    async fn settle(&mut self) -> Checked {
        for asked in std::mem::take(&mut self.asked) {
            asked
                .await
                .map_err(|error| format!("a command was lost: {error}"))?;
        }
        let mut waited = Duration::ZERO;
        let mut agreed = 0;
        loop {
            let started = std::time::Instant::now();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let views = self.views().await;
            // If the process was stopped meanwhile, the daemon had no time to
            // settle either, so one round counts for at most this long.
            waited += started.elapsed().min(Duration::from_millis(100));
            let seen =
                (views.iter()).flat_map(|views| self.worlds.iter().filter_map(|w| w.seen(views)));
            let worlds = unique(seen);
            if worlds.is_empty() {
                agreed = 0;
                if waited > self.settles {
                    let mut error = format!("at second {}, reported:\n", self.now);
                    match &views {
                        Ok(views) => {
                            for view in views {
                                writeln!(error, "  {view:?}").unwrap();
                            }
                        }
                        Err(unsettled) => writeln!(error, "  {unsettled}").unwrap(),
                    }
                    for world in &self.worlds {
                        writeln!(error, "allowed:").unwrap();
                        for neighbor in &world.neighbors {
                            writeln!(error, "  {neighbor:?}").unwrap();
                        }
                    }
                    return Err(error);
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
                let mut ends = all(worlds, &parts[at..]);
                if name == DYNAMIC && matches!(event, Event::Connect(_)) {
                    // A range accepts nobody while a rollback, too, is staged.
                    ends.extend(all(before.clone(), parts));
                }
                if let Event::Connect(routes) = event {
                    // Its routes can arrive later than the connection.
                    for later in at..=parts.len() {
                        let open = |w: World| w.event(name, Event::Connect(0));
                        let worlds = then(&all(before.clone(), &parts[..at]), open);
                        let worlds = all(worlds, &parts[at..later]);
                        let sent = |w: World| w.event(name, Event::Announce(routes));
                        ends.extend(all(then(&worlds, sent), &parts[later..]));
                    }
                }
                ends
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
        let mut next = edited(&self.configured, &change.edits, self.aggregate);
        for (name, settings) in &mut next {
            let Some(prior) = self.configured.get(name) else {
                continue;
            };
            // One removed and added again would change its policy chain.
            if change.kind == Kind::Transaction && fixed(name) {
                settings.narrow = prior.narrow;
            }
            if settings.narrow != prior.narrow {
                self.policies.insert(name);
            }
        }
        // A reload waits for a session that may owe a refresh for a policy.
        if change.busy.is_some_and(|name| self.policies.contains(name)) {
            return Ok(());
        }
        let last = self.last;
        self.fail_last(change.fails, true);
        let config = self.config(&next);
        let done = match change.kind {
            Kind::Reload => Box::pin(self.reload(change, &next, config)).await,
            Kind::Transaction => Box::pin(self.transaction(change, &next, config)).await,
        }?;
        if done {
            self.configured = next;
        } else {
            self.last = last;
        }
        self.fail_last(change.fails, false);
        self.settle().await
    }

    /// Take every free place in the command queue of `name`'s session.
    async fn occupy(
        &mut self,
        name: Option<&'static str>,
    ) -> Option<Vec<mpsc::OwnedPermit<PeerCommand>>> {
        let name = name.filter(|name| self.links.get(name).is_some_and(Link::up))?;
        let (peer, (found, commands)) = (self.key(name), oneshot::channel());
        self.call(move |mgr| {
            let _ = found.send(mgr.peers[&peer].handle().commands_sender());
        });
        let commands = commands.await.unwrap();
        let mut slots = Vec::new();
        while let Ok(slot) = commands.clone().try_reserve_owned() {
            slots.push(slot);
        }
        Some(slots)
    }

    async fn reload(
        &mut self,
        change: &Change,
        next: &Candidate,
        desired: Config,
    ) -> Checked<bool> {
        let slots = self.occupy(change.busy).await;
        let (peers, internal, rib) = (
            self.daemon.peers.clone(),
            self.daemon.internal.clone(),
            self.daemon.rib_tx.clone(),
        );
        let reload = Box::pin(reload(&peers, &internal, &rib, desired.clone()));
        let begin = |world: World| world.begin(next, Kind::Reload);
        let failing = change.fails.is_some();
        let done = if failing && slots.is_some() {
            // The session has not taken the stop when it is taken back.
            self.during(None, reload, &[]).await?
        } else if failing {
            let undo = |world: World| world.undo(Undo::Failed);
            self.during(change.during, reload, &[&begin, &undo]).await?
        } else {
            let keep = World::keep;
            self.during(change.during, reload, &[&begin, &keep]).await?
        };
        drop(slots);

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
        let request = apply_request(&self.daemon, &desired, change.confirm).await;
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
        let ConfigPersistAck::Staged { staged, commit, .. } = ack else {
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
        self.worlds = then(&self.worlds, World::publish);
        if change.confirm {
            self.pending = Some((self.configured.clone(), self.now + CONFIRM));
        } else {
            self.worlds = then(&self.worlds, World::keep);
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
            self.worlds = then(&self.worlds, World::keep);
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
        let revert = reverted(&controller, &mut events, abort);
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
                if let Some(left) = left.filter(|left| left <= seconds) {
                    self.end(End::Expire, None).await?;
                    self.pass(*seconds - left).await
                } else {
                    self.pass(*seconds).await
                }
            }
            Step::Change(change) => Box::pin(self.change(change)).await,
            Step::End(end, during) => self.end(*end, *during).await,
        }?;
        self.check_config().await
    }
}

/// Run `steps`, or say which one ends in a state the documents don't allow.
fn walk(steps: &[Step], aggregate: bool, settles: Duration) -> Result<(), (usize, String)> {
    on_paused_clock(settles, async |progress, stuck| {
        let mut walk = Box::pin(Walk::new(aggregate, progress, settles)).await;
        for (index, step) in steps.iter().enumerate() {
            let result = tokio::select! {
                result = Box::pin(walk.step(step)) => result,
                () = stuck.notified() => Err("the step is stuck".into()),
            };
            result.map_err(|error| (index, error))?;
        }
        walk.daemon.rib_task.abort();
        Ok(())
    })
}

/// Run `run` with a clock that only moves where `run` moves it. It counts its
/// progress, and is told when there was none for four times `settles`.
fn on_paused_clock<T>(
    settles: Duration,
    run: impl AsyncFnOnce(Arc<AtomicUsize>, Arc<Notify>) -> T,
) -> T {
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
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                ended.recv_timeout(4 * settles)
            {
                let now = progress.load(Ordering::SeqCst);
                if now == last {
                    stuck.notify_one();
                }
                last = now;
            }
        }
    });
    let result = runtime.block_on(run(progress, stuck));
    drop(done);
    runtime.shutdown_background();
    result
}

/// Drop steps the failure does not need.
fn shorten<S: Clone>(mut steps: Vec<S>, fails: impl Fn(&[S]) -> bool) -> Vec<S> {
    let mut size = steps.len().div_ceil(2);
    loop {
        let mut at = 0;
        while at < steps.len() {
            let mut fewer = steps.clone();
            fewer.drain(at..(at + size).min(steps.len()));
            if fails(&fewer) {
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

/// The report of a history that fails, with only the steps it needs.
fn failure(seed: u64, steps: usize) -> Option<String> {
    let mut history = history(seed, steps);
    let aggregate = seed.is_multiple_of(3);
    let (at, mut error) = walk(&history, aggregate, SETTLE).err()?;
    history.truncate(at + 1);
    let mut shorter = shorten(history.clone(), |steps| {
        walk(steps, aggregate, SETTLE_AGAIN).is_err()
    });
    if let Err((at, again)) = walk(&shorter, aggregate, SETTLE) {
        shorter.truncate(at + 1);
        error = again;
    } else {
        shorter = history;
    }
    let mut report = format!("seed {seed}, step {at}, aggregate {aggregate}:\n");
    for step in &shorter {
        writeln!(report, "  {step:?}").unwrap();
    }
    Some(report + &error)
}

/// Run `failure` for many seeds, and fail with what it reports.
/// `RUSTBGPD_RUN_WALK_SEED` is the first seed, `RUSTBGPD_RUN_WALK_SEEDS` how
/// many follow and `RUSTBGPD_RUN_WALK_STEPS` the length of each history. Each
/// thread stops at its first failure.
fn no_seed_fails(seeds: u64, steps: u64, failure: impl Fn(u64, usize) -> Option<String> + Sync) {
    let first = number("RUSTBGPD_RUN_WALK_SEED", 1);
    let seeds = first..first + number("RUSTBGPD_RUN_WALK_SEEDS", seeds);
    let steps = usize::try_from(number("RUSTBGPD_RUN_WALK_STEPS", steps)).unwrap();
    let failure = &failure;
    let failed: Vec<_> = std::thread::scope(|scope| {
        let threads = (0..4).map(|offset| {
            let mut seeds = seeds.clone().skip(offset).step_by(4);
            scope.spawn(move || seeds.find_map(|seed| failure(seed, steps)))
        });
        let threads: Vec<_> = threads.collect();
        (threads.into_iter())
            .filter_map(|thread| thread.join().unwrap())
            .collect()
    });
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

#[test]
fn random_histories_leave_every_neighbor_as_documented() {
    no_seed_fails(80, 60, failure);
}

/// Three routes exceed both limits. Ten seconds into the stop the same
/// interval leaves 30 seconds, even when the undo replaces the session.
#[test]
fn a_trial_stop_keeps_its_deadline() {
    for name in ["a", PORT] {
        let edit = |field, confirm| {
            Step::Change(Change {
                kind: Kind::Transaction,
                edits: vec![(name, field)],
                fails: None,
                confirm,
                busy: None,
                during: None,
                unsaved: Vec::new(),
            })
        };
        for (end, operator) in [
            (End::Confirm, None),
            (End::Expire, None),
            (End::Abort, None),
            (End::Abort, Some(Event::Disable)),
            (End::Abort, Some(Event::Enable)),
        ] {
            let mut steps = vec![
                edit(Field::Restart(Some(40)), false),
                edit(Field::Limit(Some(1)), true),
            ];
            if end == End::Expire {
                steps.push(Step::Pass(CONFIRM - 10));
            }
            steps.push(Step::Event((name, Event::Connect(3))));
            if end != End::Expire {
                steps.push(Step::Pass(10));
            }
            steps.extend(operator.map(|event| Step::Event((name, event))));
            steps.extend([Step::End(end, None), Step::Pass(29), Step::Pass(1)]);
            assert_eq!(walk(&steps, true, SETTLE), Ok(()), "{steps:?}");
        }
    }
}

/// `admin_down` set and cleared again after an operator's disable enables the
/// neighbor, but not one without an address.
#[test]
fn an_operator_disable_outlasts_admin_down_only_without_an_address() {
    let edit = |name, down| {
        Step::Change(Change {
            kind: Kind::Reload,
            edits: vec![(name, Field::Down(down))],
            fails: None,
            confirm: false,
            busy: None,
            during: None,
            unsaved: Vec::new(),
        })
    };
    for (name, lost) in [("a", false), (PORT, false), (PORT, true)] {
        let mut steps = vec![Step::Event((name, Event::Disable))];
        steps.extend(lost.then_some(Step::Event((name, Event::Lose))));
        steps.extend([edit(name, true), edit(name, false)]);
        steps.extend(lost.then_some(Step::Event((name, Event::Find))));
        assert_eq!(walk(&steps, false, SETTLE), Ok(()), "{name}, lost {lost}");
    }
}

/// A transaction clears `admin_down`, and its limit then stops the neighbor.
/// Once confirmed, that stop keeps its countdown when a later transaction is
/// aborted. Aborting the first one sets `admin_down` again.
#[test]
fn a_stop_after_cleared_admin_down_is_owed_its_restart() {
    let change = |kind, edits, confirm| {
        Step::Change(Change {
            kind,
            edits,
            fails: None,
            confirm,
            busy: None,
            during: None,
            unsaved: Vec::new(),
        })
    };
    for (name, lost) in [("a", false), (PORT, false), (PORT, true)] {
        for operator in [None, Some(Event::Disable)] {
            let down = [
                Field::Limit(Some(1)),
                Field::Restart(Some(40)),
                Field::Down(true),
            ];
            let down = down.map(|field| (name, field)).to_vec();
            let mut first = vec![change(Kind::Reload, down, false)];
            first.extend(operator.map(|event| Step::Event((name, event))));
            first.extend(lost.then_some(Step::Event((name, Event::Lose))));
            let up = vec![(name, Field::Down(false))];
            first.push(change(Kind::Transaction, up, true));
            first.extend(lost.then_some(Step::Event((name, Event::Find))));
            first.push(Step::Event((name, Event::Connect(3))));

            let mut aborted = first.clone();
            aborted.extend([Step::End(End::Abort, None), Step::Pass(41)]);
            assert_eq!(walk(&aborted, true, SETTLE), Ok(()), "{aborted:?}");

            // The first replaces the session, the second cancels the countdown.
            for field in [Field::Hold(60_000), Field::Restart(None)] {
                let mut later = first.clone();
                later.extend([
                    Step::End(End::Confirm, None),
                    change(Kind::Transaction, vec![(name, field)], true),
                    Step::End(End::Abort, None),
                    Step::Pass(41),
                ]);
                assert_eq!(walk(&later, true, SETTLE), Ok(()), "{later:?}");
            }
        }
    }
}

/// A static session adopts the restored limit before publication. A port
/// keeps the trial limit until the new binding can be committed.
async fn refused_abort_limit(name: &'static str) {
    let mut walk = Box::pin(Walk::new(false, Arc::default(), SETTLE)).await;
    let info = async |walk: &Walk| {
        let (reply, infos) = oneshot::channel();
        walk.daemon
            .peers
            .send(PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap();
        let address = walk.key(name).address;
        let infos = infos.await.unwrap();
        infos
            .into_iter()
            .find(|i| i.address == address || (name == PORT && i.interface_only.is_some()))
            .unwrap()
    };
    let limit = |i: &rustbgpd_api::peer_types::PeerInfo| {
        i.inbound_prefix_limits
            .iter()
            .find(|r| r.family == "ipv4_unicast")
            .map(|r| r.limit)
    };
    let raise = Change {
        kind: Kind::Transaction,
        edits: vec![(name, Field::Limit(Some(3)))],
        fails: None,
        confirm: true,
        busy: None,
        during: None,
        unsaved: Vec::new(),
    };
    walk.change(&raise).await.unwrap();
    assert_eq!(limit(&info(&walk).await), Some(3));
    let request = proto::AbortConfigTransactionRequest {
        confirm_id: "walk".to_owned(),
    };
    let abort = tokio::spawn(walk.daemon.controller.clone().abort(request));
    let Some(ConfigEvent::ConfigTransactionCommitted {
        ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
        ..
    }) = walk.daemon.persist.recv().await
    else {
        panic!("a rollback stages the prior file");
    };
    let _ = staged.send(Ok(()));
    let publish = commit.await.unwrap();
    let staged_limit = limit(&info(&walk).await);
    assert_eq!(staged_limit, Some(if name == PORT { 3 } else { 2 }));
    if name != PORT {
        walk.start((name, Event::Connect(3)));
        loop {
            if info(&walk).await.admin_down_reason == Some(AdminDownReason::MaxPrefixLatched) {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    let _ = publish.send(ConfigPersistCommitOutcome::NotPublished("refused".into()));
    abort.await.unwrap().unwrap_err();
    let end = info(&walk).await;
    assert_eq!(limit(&end), Some(3));
    assert!(end.enabled, "{name}: {:?}", end.admin_down_reason);
    walk.daemon.rib_task.abort();
}

#[tokio::test(start_paused = true)]
async fn refused_abort_restores_the_limit_on_static_and_interface_neighbors() {
    for name in ["a", PORT] {
        let (done, ended) = std::sync::mpsc::channel::<()>();
        // Keep the paused clock from advancing the confirmation timeout.
        tokio::task::spawn_blocking(move || ended.recv_timeout(Duration::from_secs(40)));
        Box::pin(refused_abort_limit(name)).await;
        drop(done);
    }
}
