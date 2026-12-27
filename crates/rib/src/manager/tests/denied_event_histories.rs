//! Which denied paths each client is told of, over random histories through
//! the real actor, one poll at a time.
//!
//! The checks see only what an operator and the clients can: the route events,
//! the routes on the wire and the policies. A small model of the input says
//! which paths each client's policy denies.
//!
//! * When nothing is left to do, a client must have been told, in its present
//!   session, of every path that its policy denies, since the path was last
//!   permitted.
//! * No client is told twice of a path that stays denied, except in these
//!   cases, which are counted apart: after a third move before the actor was
//!   idle, if the group that it left denied the path then and stopped before
//!   the actor was idle, after a selection hold ends, and in a new session.
//! * No client is told of a path that its policy permits. Two cases are
//!   counted apart: an event of the session before that comes after a client
//!   is back, and a new data set that denies a path before the actor applies
//!   input that is in the queue.
//!
//! One gap is counted and does not fail: a client without a group has a record
//! of its own, which follows its writer. If it was behind, as its channel was
//! full or its table was being sent, it may not hear of a path that was
//! permitted and denied again before it caught up. It never got the route.
//!
//! `DENIAL_SEEDS` sets how many histories run and `DENIAL_FIRST` the first one.
//! `DENIAL_REPORT=1` prints the counts and the first case of each fault
//! instead of failing. A seed always gives the same steps, but the actor reads
//! the clock and can take its turns differently, so each fault comes with what
//! happened to its path.

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry, SetStore};
use rustbgpd_policy::{NamedPolicy, PolicyAction, PolicyChain, RouteModifications};

use super::update_groups::community_chain;
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement, RibCommandError};

type Family = (Afi, Safi);
/// A path by its source and prefix.
type Path = (u8, Prefix);
/// The preference of each source's route.
type Input = BTreeMap<Prefix, BTreeMap<u8, u32>>;

const FAMILIES: [Family; 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
const CLIENTS: u8 = 6;
/// The clients that send routes too, the other sources, and the source that
/// restarts gracefully. A hold waits for the two other sources.
const SOURCES: [u8; 5] = [1, 2, WAITERS[0], WAITERS[1], RESTARTING];
const WAITERS: [u8; 2] = [7, 8];
const RESTARTING: u8 = 9;

/// Turns after which the routes of the last message are in the tables.
const APPLIED_AFTER: usize = 8;

const NEVER: &str = "never told";
const SILENT: &str = "not told when denied again";
const BEHIND: &str = "not told when denied again while it was behind";
const BEHIND_ALONE: &str = "the same, by a client that had no group meanwhile";
const TWICE: &str = "told twice";
const TWICE_IN_HOLD: &str = "told twice in a hold";
const PERMITTED: &str = "told of a permitted path";
/// Not a fault: the event is right, but of the session before. The actor had
/// not read yet that it ended, or was removing it: if the client was the best
/// source of a prefix, the next best path can be one that its policy denies.
const SESSION_BEFORE: &str = "told of a path that the session before was denied";
/// Not a fault: a data set takes effect at once, also for a route that newer
/// input in the queue changes.
const NEW_DATA: &str = "told of a path that a new data set denied before queued input";
const THIRD_MOVE: &str = "again after three moves without a rest";
const OLD_GROUP: &str = "again as the group that it left stopped denying the path";
const RELEASE: &str = "again after a hold";
const SESSION: &str = "again in a new session";
const FAULTS: [&str; 6] = [NEVER, SILENT, BEHIND, TWICE, TWICE_IN_HOLD, PERMITTED];

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

fn address(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

fn id(n: u8) -> PeerId {
    peer_v4(address(n))
}

fn slot(prefix: &Prefix) -> usize {
    usize::from(matches!(prefix, Prefix::V6(_)))
}

fn key(i: usize) -> Prefix {
    let i = u16::try_from(i).unwrap();
    if i.is_multiple_of(2) {
        let address = Ipv4Addr::from(0x0a00_0000 + u32::from(i));
        Prefix::V4(Ipv4Prefix::new(address, 32))
    } else {
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);
        Prefix::V6(Ipv6Prefix::new(address, 128))
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % bound
    }

    fn one_in(&mut self, bound: usize) -> bool {
        self.below(bound) == 0
    }

    fn of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }
}

/// What a policy denies, and how it tags the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    denies: Denies,
    tag: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Denies {
    Nothing,
    PreferenceTo(u32),
    PreferenceFrom(u32),
    /// Every third prefix.
    Third,
    /// What the data set leaves out.
    Unlisted,
}

fn rule(random: &mut Random) -> Rule {
    let denies = match random.below(8) {
        0 | 1 => Denies::Nothing,
        2 => Denies::PreferenceTo(200),
        3 => Denies::PreferenceTo(300),
        4 => Denies::PreferenceFrom(250),
        5 => Denies::PreferenceFrom(100),
        6 => Denies::Third,
        _ => Denies::Unlisted,
    };
    let tag = if denies == Denies::Unlisted {
        0
    } else {
        u32::try_from(random.below(3)).unwrap()
    };
    Rule { denies, tag }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Plain,
    AddPath,
    PerClientBest,
}

/// What a policy makes of the routes for one client.
#[derive(Default)]
struct Outcome {
    sent: BTreeSet<Path>,
    denied: BTreeSet<Path>,
    /// These too, if the client shares a table. The choice for a group goes on
    /// to a second source, for the client that sent the first one.
    may_be_denied: BTreeSet<Path>,
}

impl Outcome {
    fn add(
        &mut self,
        kind: Kind,
        n: u8,
        prefix: Prefix,
        paths: &BTreeMap<u8, u32>,
        denied: impl Fn(u32) -> bool,
    ) {
        let mut order: Vec<_> = paths
            .iter()
            .map(|(&source, &pref)| (pref, source))
            .collect();
        order.sort_by_key(|&(pref, source)| (std::cmp::Reverse(pref), source));
        if kind == Kind::Plain {
            order.truncate(1);
        }
        let room = if kind == Kind::AddPath { 2 } else { 1 };
        let (mut sent, mut permitted) = (0, 0);
        for (pref, source) in order {
            let path = (source, prefix);
            if !denied(pref) {
                permitted += 1;
                if source != n && sent < room {
                    sent += 1;
                    self.sent.insert(path);
                }
            } else if source != n && sent < room {
                self.denied.insert(path);
            } else if source != n && kind == Kind::PerClientBest && permitted < 2 {
                self.may_be_denied.insert(path);
            }
        }
    }
}

/// The input that denied a path, and the first one of those right before it
/// that did not, if that is certain.
#[derive(Clone, Copy)]
struct Since {
    denied: u64,
    open: Option<u64>,
}

/// The last event for a path that is still denied.
#[derive(Clone, Copy)]
struct Told {
    /// The oldest and the newest input that it can be about.
    from: u64,
    to: u64,
    at: u64,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a separate fact about the client that the checks need"
)]
struct Client {
    kind: Kind,
    rule: Rule,
    /// The rules that reloads in progress replace.
    old_rules: Vec<Rule>,
    slow: bool,
    session: u64,
    feed: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    /// It does not read.
    full: bool,
    /// Since it was last checked at rest, its session began, it did not read, its
    /// channel was full or it was sent its table again, also by a reload in pages.
    behind: bool,
    wire: BTreeMap<(Prefix, u32), u8>,
    /// What its policy denies of the last input, and what it may deny: a reload
    /// that goes on has clients with the old policy, and a hold has old routes.
    denied: BTreeSet<Path>,
    may_be_denied: BTreeSet<Path>,
    /// What the session before can still be told of when this one begins.
    denied_before: BTreeSet<Path>,
    /// The version that this session began with.
    joined: u64,
    told: BTreeMap<Path, Told>,
    ever_told: BTreeSet<Path>,
    /// Told in the last session, and denied since.
    past: BTreeSet<Path>,
    /// The input from which on a path that may have been denied was not.
    opened: BTreeMap<Path, u64>,
    /// Since when the paths in `denied` are.
    since: BTreeMap<Path, Since>,
    /// The last input that did not deny a path for certain and that the actor had
    /// taken in when the path was denied, and whether the client was behind then.
    last_seen_open: BTreeMap<Path, (u64, bool)>,
    /// It had no group at some time since it was last checked at rest.
    alone: bool,
    /// When it changed its group since the actor was last idle, at the latest.
    moves: Vec<u64>,
    /// The rules that it left since then and when, and when each path that it
    /// was told of before was last not denied by one of them that other clients
    /// still have.
    left: Vec<(Rule, u64)>,
    left_open: BTreeMap<Path, u64>,
    /// From when on a second event has a reason, by family.
    excuses: [BTreeMap<&'static str, u64>; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    EndOfRib,
    Refresh,
    Done,
}

#[derive(Default)]
struct Hold {
    waits: BTreeMap<u8, Wait>,
    released: bool,
}

impl Hold {
    fn holds(&self) -> bool {
        !self.waits.is_empty() && !self.released
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Away,
    Up,
    /// Its session ended, and its routes stay.
    Stale,
    /// It is back and has not sent End-of-RIB.
    Resending,
}

/// Breaks the events on their way to the checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tamper {
    Nothing,
    Lose,
    Repeat,
    Permitted,
}

struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Report {
    counts: BTreeMap<&'static str, usize>,
    examples: BTreeMap<&'static str, String>,
    events: usize,
    denied: usize,
    rests: usize,
}

struct World {
    actor: Pin<Box<dyn Future<Output = RibManager>>>,
    tx: mpsc::Sender<RibUpdate>,
    events: broadcast::Receiver<Arc<RouteEvent>>,
    seed: u64,
    random: Random,
    keys: usize,
    clients: BTreeMap<u8, Client>,
    sources: BTreeMap<u8, (Source, u64)>,
    input: Input,
    /// The input when the hold began, until its end has been taken in, and the
    /// families that it is about.
    held_input: Option<Input>,
    held_families: [bool; 2],
    /// The prefixes that the next change is about.
    touched: BTreeSet<Prefix>,
    /// Routes that go when their source ends its refresh or its restart.
    stale: BTreeSet<Path>,
    data: Arc<DatasetHandle>,
    data_chain: PolicyChain,
    listed: BTreeSet<Prefix>,
    /// The data set that a refresh in progress replaces.
    old_listed: Option<BTreeSet<Prefix>>,
    /// By family, the version of the last data set that came before input was
    /// applied.
    data_ahead: [u64; 2],
    /// Counts the changes that were sent. The actor has taken in `applied`
    /// completely, by family.
    version: u64,
    applied: [u64; 2],
    holds: [Hold; 2],
    /// A command was sent and not answered yet.
    waiting: bool,
    /// Turns since the actor took the last message out of the queue.
    since_message: usize,
    /// A session or a restart ended or began, which can take many turns.
    long_work: bool,
    clock: u64,
    sessions: u64,
    name: String,
    tamper: Tamper,
    /// The steps, and what happened to each path.
    log: Vec<(u64, Option<Prefix>, String)>,
    report: Report,
}

fn some_keys(random: &mut Random, keys: usize) -> BTreeSet<Prefix> {
    (0..keys).filter(|_| random.one_in(2)).map(key).collect()
}

fn data_of(listed: &BTreeSet<Prefix>) -> DatasetData {
    let entries = listed.iter().map(|&prefix| PrefixSetEntry {
        prefix,
        ge: None,
        le: None,
    });
    DatasetData::Prefix(PrefixSet::new(entries.collect::<Vec<_>>()))
}

fn data_policy(listed: &BTreeSet<Prefix>) -> (Arc<DatasetHandle>, PolicyChain) {
    let handle = DatasetHandle::new("listed", DatasetKind::Prefix, data_of(listed));
    let handle = Arc::new(handle);
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let text = "dataset prefix-set listed\npolicy p { term t { if route.prefix in listed \
                { accept } reject } }";
    let compiled = RpolFile::parse(text)
        .unwrap()
        .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
        .unwrap()
        .unwrap();
    let policy = NamedPolicy::from_rpol("p".to_owned(), Arc::new(compiled));
    (handle, PolicyChain::from_named(vec![policy]))
}

impl Client {
    fn new(kind: Kind, rule: Rule) -> Self {
        Self {
            kind,
            rule,
            old_rules: Vec::new(),
            slow: false,
            session: 0,
            feed: None,
            full: false,
            behind: false,
            wire: BTreeMap::new(),
            denied: BTreeSet::new(),
            may_be_denied: BTreeSet::new(),
            denied_before: BTreeSet::new(),
            joined: 0,
            told: BTreeMap::new(),
            ever_told: BTreeSet::new(),
            past: BTreeSet::new(),
            opened: BTreeMap::new(),
            since: BTreeMap::new(),
            last_seen_open: BTreeMap::new(),
            alone: kind == Kind::AddPath,
            moves: Vec::new(),
            left: Vec::new(),
            left_open: BTreeMap::new(),
            excuses: Default::default(),
        }
    }
}

impl World {
    fn new(seed: u64, hold: bool, tamper: Tamper) -> Self {
        let name = format!("seed {seed}");
        let seed = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5bd1_e995;
        let mut random = Random(seed);
        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let held_families = random.of(&[[true, true], [true, false], [false, true]]);
        let held_families = held_families.map(|held| held && hold);
        if hold {
            let families = FAMILIES.iter().zip(held_families);
            let families = families
                .filter(|(_, held)| *held)
                .map(|(family, _)| *family);
            let families: Vec<_> = families.collect();
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_hours(10),
                waiters: WAITERS
                    .map(|n| SelectionDeferralWaiterConfig {
                        peer: id(n).into(),
                        families: families.clone(),
                    })
                    .to_vec(),
            });
        }
        // Mostly every table is large enough to be built and sent in pages.
        let page = random.of(&[2, 4, 16]);
        let replay = random.of(&[1, 1, 1, usize::MAX]);
        let build = random.of(&[1, 1, 30, usize::MAX]);
        TEST_PAGE_ROWS.set(page);
        manager.initial_member_replays.min_routes = Some(replay);
        manager.first_group_build_min_routes = build;
        manager.initial_dump_defer_min_routes = random.of(&[0, 1_000]);
        let events = manager.route_events_tx.subscribe();
        let keys = random.of(&[12, 40, 100]);
        let kinds = if random.one_in(2) {
            [Kind::Plain; 2]
        } else {
            [
                Kind::Plain,
                random.of(&[Kind::AddPath, Kind::PerClientBest]),
            ]
        };
        let listed = some_keys(&mut random, keys);
        let (data, data_chain) = data_policy(&listed);
        let first = rule(&mut random);
        let clients = (1..=CLIENTS).map(|n| {
            let client = Client::new(kinds[usize::from(n > 4)], first);
            (n, client)
        });
        let clients = clients.collect();
        Self {
            actor: Box::pin(manager.run_actor()),
            tx,
            events,
            seed,
            random,
            keys,
            clients,
            sources: SOURCES.map(|n| (n, (Source::Away, 0))).into(),
            input: Input::new(),
            held_input: None,
            held_families,
            touched: BTreeSet::new(),
            stale: BTreeSet::new(),
            data,
            data_chain,
            listed,
            old_listed: None,
            data_ahead: [0; 2],
            version: 1,
            applied: [0; 2],
            holds: Default::default(),
            waiting: false,
            since_message: 0,
            long_work: false,
            clock: 0,
            sessions: 0,
            name: format!(
                "{name} hold {hold} page {page} replay {replay} build {build} keys {keys} \
                 {kinds:?}"
            ),
            tamper,
            log: Vec::new(),
            report: Report::default(),
        }
    }

    fn begin(&mut self, step: String) {
        self.note(None, step);
    }

    fn note(&mut self, prefix: Option<Prefix>, what: String) {
        self.log.push((self.clock, prefix, what));
    }

    fn found(&mut self, what: &'static str, n: u8, path: Path) {
        *self.report.counts.entry(what).or_default() += 1;
        if self.report.examples.contains_key(what) {
            return;
        }
        let about = |prefix: &Option<Prefix>| prefix.is_none_or(|prefix| prefix == path.1);
        let lines = self.log.iter().filter(|(_, prefix, _)| about(prefix));
        let mut lines: Vec<_> = lines
            .map(|(at, _, what)| format!("{at:>6} {what}"))
            .collect();
        lines.drain(..lines.len().saturating_sub(100));
        let text = format!(
            "{}: client {n} ({:?}), {} from {}\n{}",
            self.name,
            self.clients[&n].kind,
            path.1,
            path.0,
            lines.join("\n")
        );
        self.report.examples.insert(what, text);
    }

    /// What client `n` gets by this rule and data set, with the routes from
    /// before the hold if `held`.
    fn model(&self, n: u8, held: bool, rule: Rule, listed: &BTreeSet<Prefix>) -> Outcome {
        let mut outcome = Outcome::default();
        for (i, prefix) in (0..self.keys).map(key).enumerate() {
            let input = match &self.held_input {
                Some(input) if held && self.held_families[slot(&prefix)] => input,
                _ => &self.input,
            };
            let Some(paths) = input.get(&prefix) else {
                continue;
            };
            let kind = self.clients[&n].kind;
            outcome.add(kind, n, prefix, paths, |pref| match rule.denies {
                Denies::Nothing => false,
                Denies::PreferenceTo(limit) => pref <= limit,
                Denies::PreferenceFrom(limit) => pref >= limit,
                Denies::Third => i.is_multiple_of(3),
                Denies::Unlisted => !listed.contains(&prefix),
            });
        }
        outcome
    }

    /// The input or a policy changed. Call before the message goes out.
    fn changed(&mut self) {
        self.version += 1;
        let version = self.version;
        let touched = std::mem::take(&mut self.touched);
        for n in 1..=CLIENTS {
            let client = &self.clients[&n];
            let latest = self.model(n, false, client.rule, &self.listed);
            let mut may = &latest.denied | &latest.may_be_denied;
            // Other states that the actor can still go through.
            let mixed = self.waiting
                || self.held_input.is_some()
                || self.old_listed.is_some()
                || !client.old_rules.is_empty();
            if mixed {
                for held in [false, true] {
                    for &rule in client.old_rules.iter().chain([&client.rule]) {
                        for listed in self.old_listed.iter().chain([&self.listed]) {
                            let outcome = self.model(n, held, rule, listed);
                            may.extend(outcome.denied.into_iter().chain(outcome.may_be_denied));
                        }
                    }
                }
            }
            let applied = self.applied;
            let client = self.clients.get_mut(&n).unwrap();
            for path in client.may_be_denied.difference(&may) {
                client.opened.insert(*path, version);
            }
            for path in may.difference(&client.may_be_denied) {
                let applied = applied[slot(&path.1)];
                if client.opened.get(path).is_none_or(|at| *at <= applied) {
                    client
                        .last_seen_open
                        .insert(*path, (applied, client.behind));
                }
            }
            for path in &latest.denied {
                let before = client.denied.contains(path);
                // Old policies can permit one of several new routes.
                let unclear = mixed && touched.contains(&path.1);
                if before && !unclear {
                    continue;
                }
                let open = !unclear && !client.may_be_denied.contains(path);
                let open = open.then(|| client.opened.get(path).copied().unwrap_or(0));
                let since = Since {
                    denied: version,
                    open,
                };
                client.since.insert(*path, since);
            }
            client.past.retain(|path| latest.denied.contains(path));
            client.denied = latest.denied;
            client.may_be_denied = may;
            self.note_left_groups(n);
        }
    }

    /// Which paths the groups that client `n` left do not deny. Their tables
    /// tell what it knew, as long as its pass over the new one goes on.
    fn note_left_groups(&mut self, n: u8) {
        let kind = self.clients[&n].kind;
        let mut open = BTreeSet::new();
        for &(rule, at) in &self.clients[&n].left {
            let mut others = self.present().into_iter().filter(|&other| other != n);
            if !others.any(|other| self.group(other) == (kind, rule, None)) {
                continue;
            }
            for held in [false, true] {
                if held && self.held_input.is_none() {
                    continue;
                }
                for listed in self.old_listed.iter().chain([&self.listed]) {
                    let denied = self.model(n, held, rule, listed).denied;
                    let told = self.clients[&n].told.iter();
                    let told = told
                        .filter(|(_, told)| told.at <= at)
                        .map(|(path, _)| *path);
                    open.extend(told.filter(|path| !denied.contains(path)));
                }
            }
        }
        let client = self.clients.get_mut(&n).unwrap();
        client
            .left_open
            .extend(open.into_iter().map(|path| (path, self.clock)));
    }

    /// Client `n` leaves its group.
    fn leaves_group(&mut self, n: u8) {
        let at = self.clock;
        let client = self.clients.get_mut(&n).unwrap();
        client.moves.push(at);
        if !client.slow {
            client.left.push((client.rule, at));
        }
    }

    async fn send(&mut self, message: RibUpdate) {
        self.since_message = 0;
        self.long_work |= matches!(
            message,
            RibUpdate::PeerUp { .. }
                | RibUpdate::PeerDown { .. }
                | RibUpdate::PeerGracefulRestart { .. }
                | RibUpdate::PeerSlowState { .. }
                | RibUpdate::EndOfRib { .. }
                | RibUpdate::EndRouteRefresh { .. }
        );
        let mut message = Some(message);
        for _ in 0..100_000 {
            match self.tx.try_send(message.take().unwrap()) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(back)) => message = Some(back),
                Err(error) => panic!("{}: {error}", self.name),
            }
            self.poll().await;
        }
        panic!("{}: the actor stopped reading", self.name);
    }

    /// One poll of the actor, and the checks. `true` if it waits for a message
    /// or a timer.
    async fn poll(&mut self) -> bool {
        self.clock += 1;
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        let actor = &mut self.actor;
        let ended = poll_fn(|_| {
            let mut context = Context::from_waker(&waker);
            Poll::Ready(actor.as_mut().poll(&mut context).is_ready())
        });
        assert!(!ended.await, "{}: the actor ended", self.name);
        tokio::task::yield_now().await;
        self.read_events();
        for client in self.clients.values_mut() {
            client.read();
        }
        let idle = !flag.0.load(Ordering::Relaxed);
        let taken = self.tx.capacity() == self.tx.max_capacity();
        self.since_message = if taken { self.since_message + 1 } else { 0 };
        self.long_work &= !(idle && taken);
        // A few routes, or a command that was answered, are in the tables soon,
        // also while events or resends go on in pages.
        let applied = idle || (self.since_message >= APPLIED_AFTER && !self.long_work);
        if taken && applied && !self.waiting {
            for (slot, hold) in self.holds.iter().enumerate() {
                if !hold.holds() {
                    self.applied[slot] = self.version;
                }
            }
            if self.held_input.is_some() && !self.holding() {
                self.held_input = None;
                self.changed();
            }
        }
        if idle && taken && !self.waiting && !self.holding() && self.held_input.is_none() {
            // No pass goes on that could need an old group.
            for client in self.clients.values_mut() {
                // One without a group can still wait for its writer.
                if client.old_rules.is_empty() && !(client.alone && client.behind) {
                    client.moves.clear();
                    client.left.clear();
                    client.left_open.clear();
                }
            }
        }
        idle
    }

    async fn turns(&mut self, count: usize) {
        for _ in 0..count {
            self.poll().await;
        }
    }

    fn read_events(&mut self) {
        loop {
            let event = match self.events.try_recv() {
                Ok(event) => event,
                Err(broadcast::error::TryRecvError::Empty) => return,
                Err(error) => panic!("{}: {error}", self.name),
            };
            if event.event_type != RouteEventType::PolicyFiltered {
                continue;
            }
            let number = |peer: Option<IpAddr>| {
                (1..=RESTARTING)
                    .find(|&n| Some(id(n).addr()) == peer)
                    .unwrap()
            };
            let (n, path) = (
                number(event.target_peer),
                (number(event.peer), event.prefix),
            );
            assert_ne!(n, path.0, "{}: told of its own route", self.name);
            self.report.events += 1;
            // Every 50th event is enough to be found.
            let hit = self.report.events.is_multiple_of(50);
            if hit && self.tamper == Tamper::Lose {
                continue;
            }
            self.told(n, path);
            if hit && self.tamper == Tamper::Repeat {
                self.told(n, path);
            }
            if hit && self.tamper == Tamper::Permitted {
                let paths = self.input.iter();
                let mut paths =
                    paths.flat_map(|(prefix, from)| from.keys().map(|&source| (source, *prefix)));
                let denied = &self.clients[&n].may_be_denied;
                let open = paths.find(|path| path.0 != n && !denied.contains(path));
                if let Some(path) = open {
                    self.told(n, path);
                }
            }
        }
    }

    fn told(&mut self, n: u8, path: Path) {
        let family = slot(&path.1);
        let (version, applied, now) = (self.version, self.applied[family], self.clock);
        let unlisted = !self.listed.contains(&path.1);
        let data_ahead = applied < self.data_ahead[family] && unlisted;
        self.note(
            Some(path.1),
            format!("  told {n} of the one from {}", path.0),
        );
        let client = self.clients.get_mut(&n).unwrap();
        // A path that has been denied since then was denied by one change.
        let since = client.since.get(&path).copied();
        let since = since.filter(|_| client.denied.contains(&path));
        let opened = client.opened.get(&path).copied().unwrap_or(0);
        let new = Told {
            from: applied,
            to: version,
            at: now,
        };
        let before = client.told.insert(path, new);
        client.ever_told.insert(path);
        let excuses = &client.excuses[family];
        let what = if !client.may_be_denied.contains(&path) && opened <= applied {
            if applied < client.joined && client.denied_before.contains(&path) {
                // This session was not told of it.
                client.told.remove(&path);
                SESSION_BEFORE
            } else if data_ahead
                && client
                    .old_rules
                    .iter()
                    .chain([&client.rule])
                    .any(|rule| rule.denies == Denies::Unlisted)
            {
                NEW_DATA
            } else {
                PERMITTED
            }
        } else if let Some(before) = before
            && let Some(since) = since
            && (since.denied <= before.from || since.open.is_some_and(|open| open <= before.from))
        {
            let after = |(_, at): &(&&'static str, &u64)| **at > before.at;
            let excuse = excuses.iter().filter(after).max_by_key(|(_, at)| **at);
            let moves = client.moves.iter().filter(|at| **at >= before.at);
            let left_open = client.left_open.get(&path);
            if let Some((reason, _)) = excuse {
                reason
            } else if before.from < client.joined {
                SESSION
            } else if moves.count() > 2 {
                THIRD_MOVE
            } else if left_open.is_some_and(|at| *at >= before.at) {
                OLD_GROUP
            } else if self.holds[family].holds() {
                TWICE_IN_HOLD
            } else {
                TWICE
            }
        } else if before.is_none() && client.past.remove(&path) {
            SESSION
        } else {
            return;
        };
        self.found(what, n, path);
    }

    async fn answer<T>(&mut self, mut reply: oneshot::Receiver<T>) -> T {
        self.waiting = true;
        for _ in 0..50_000 {
            if let Ok(answer) = reply.try_recv() {
                self.waiting = false;
                return answer;
            }
            // Routes that change between two pages.
            if self.random.one_in(10) {
                self.input().await;
            }
            self.poll().await;
            tokio::time::advance(Duration::from_millis(5)).await;
        }
        panic!("{}: {:?} was never answered", self.name, self.log.last());
    }

    /// Until the actor has read every message.
    async fn taken(&mut self) {
        while self.tx.capacity() < self.tx.max_capacity() {
            self.poll().await;
        }
        self.poll().await;
    }

    async fn join(&mut self, n: u8) {
        self.sessions += 1;
        let session_id = self.sessions;
        let rule = if self.random.one_in(3) {
            rule(&mut self.random)
        } else {
            self.clients[&n].rule
        };
        let room = self.random.of(&[1, 2, 64]);
        self.begin(format!("{n} joins with {rule:?}, room {room}"));
        let (out, feed) = mpsc::channel(room);
        let applied = self.applied;
        let client = self.clients.get_mut(&n).unwrap();
        client.denied_before = client.may_be_denied.clone();
        let opened = client.opened.iter();
        let opened = opened.filter(|(path, at)| **at > applied[slot(&path.1)]);
        client.denied_before.extend(opened.map(|(path, _)| *path));
        client.rule = rule;
        client.slow = false;
        client.session = session_id;
        client.feed = Some(feed);
        client.full = false;
        client.behind = true;
        client.wire.clear();
        client.past = client.told.keys().copied().collect();
        client.told.clear();
        client.ever_told.clear();
        client.moves.clear();
        client.left.clear();
        client.left_open.clear();
        client.excuses = Default::default();
        let kind = client.kind;
        if let Some(source) = self.sources.get_mut(&n) {
            *source = (Source::Up, session_id);
        }
        self.changed();
        let client = self.clients.get_mut(&n).unwrap();
        client.joined = self.version;
        client.opened.clear();
        for since in client.since.values_mut() {
            since.open = None;
        }
        client.last_seen_open.clear();
        let mut up = registration_with_sender(id(n), session_id, out);
        let policy = self.chain(rule);
        let RibUpdate::PeerUp {
            peer_asn,
            peer_router_id,
            sendable_families,
            export_policy,
            per_client_best,
            add_path_send_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 64_600 + u32::from(n);
        *peer_router_id = address(n);
        *sendable_families = FAMILIES.to_vec();
        *export_policy = Some(policy);
        *per_client_best = kind == Kind::PerClientBest;
        if kind == Kind::AddPath {
            *add_path_send_families = FAMILIES.map(|family| (family, 2)).to_vec();
        }
        self.send(up).await;
    }

    async fn leave(&mut self, n: u8) {
        self.begin(format!("{n} leaves"));
        let client = self.clients.get_mut(&n).unwrap();
        client.feed = None;
        let session_id = client.session;
        if let Some(source) = self.sources.get_mut(&n) {
            source.0 = Source::Away;
            self.remove_all(n);
        }
        self.changed();
        let peer = id(n);
        self.send(RibUpdate::PeerDown { peer, session_id }).await;
        self.taken().await;
    }

    fn remove_all(&mut self, source: u8) {
        self.input.retain(|prefix, paths| {
            if paths.remove(&source).is_some() {
                self.touched.insert(*prefix);
            }
            !paths.is_empty()
        });
        self.stale.retain(|path| path.0 != source);
    }

    fn chain(&self, rule: Rule) -> PolicyChain {
        let mut chain = community_chain(0x0002_0000 + rule.tag);
        let mut deny = chain.policies[0].policy.entries[0].clone();
        deny.action = PolicyAction::Deny;
        deny.modifications = RouteModifications::default();
        let entries = match rule.denies {
            Denies::Nothing => vec![],
            Denies::PreferenceTo(limit) => {
                deny.match_local_pref_le = Some(limit);
                vec![deny]
            }
            Denies::PreferenceFrom(limit) => {
                deny.match_local_pref_ge = Some(limit);
                vec![deny]
            }
            Denies::Third => {
                let third = (0..self.keys).step_by(3).map(|i| {
                    let mut deny = deny.clone();
                    deny.prefix = Some(key(i));
                    deny
                });
                third.collect()
            }
            Denies::Unlisted => return self.data_chain.share(),
        };
        let mut policies = chain.policies;
        policies[0].policy.entries.splice(0..0, entries);
        chain = PolicyChain::from_named(policies);
        chain
    }

    async fn source_up(&mut self, n: u8) {
        self.sessions += 1;
        let session = self.sessions;
        self.begin(format!("{n} is up"));
        let state = self.sources.get_mut(&n).unwrap();
        let next = if state.0 == Source::Stale {
            Source::Resending
        } else {
            Source::Up
        };
        *state = (next, session);
        if WAITERS.contains(&n) {
            self.wait_for(n, Wait::EndOfRib);
        }
        for message in receive_only_waiter(id(n), session, &FAMILIES) {
            self.send(message).await;
        }
    }

    fn wait_for(&mut self, n: u8, wait: Wait) {
        for (hold, held) in self.holds.iter_mut().zip(self.held_families) {
            if held && !hold.released {
                self.held_input.get_or_insert_with(|| self.input.clone());
                hold.waits.insert(n, wait);
            }
        }
    }

    /// Call before the message goes out that can end a hold. Once it waits only
    /// for a refresh, the actor prepares the release and tells of its paths.
    fn settle_holds(&mut self) {
        for family in 0..2 {
            let hold = &mut self.holds[family];
            if hold.holds() && hold.waits.values().all(|wait| *wait != Wait::EndOfRib) {
                hold.released = hold.waits.values().all(|wait| *wait == Wait::Done);
                for client in self.clients.values_mut() {
                    client.excuses[family].insert(RELEASE, self.clock + 1);
                }
            }
        }
    }

    fn holding(&self) -> bool {
        self.holds.iter().any(Hold::holds)
    }

    /// Whether a hold waits for the End-of-RIB of `n`.
    fn awaited(&self, n: u8) -> bool {
        let mut waits = self.holds.iter().map(|hold| hold.waits.get(&n));
        waits.any(|wait| wait == Some(&Wait::EndOfRib))
    }

    /// Some source announces or withdraws a few routes.
    async fn input(&mut self) {
        let n = self.random.of(&SOURCES);
        let count = self.random.of(&[1, 4, 12]);
        self.announce(n, count).await;
    }

    async fn announce(&mut self, n: u8, count: usize) {
        let (state, session) = self.sources[&n];
        if matches!(state, Source::Away | Source::Stale) {
            return;
        }
        let from = self.random.below(self.keys);
        let withdraw = self.random.one_in(3);
        let (mut announced, mut withdrawn) = (Vec::new(), Vec::new());
        for prefix in (from..(from + count).min(self.keys)).map(key) {
            self.stale.remove(&(n, prefix));
            self.touched.insert(prefix);
            if withdraw {
                let paths = self.input.entry(prefix).or_default();
                if paths.remove(&n).is_some() {
                    self.note(Some(prefix), format!("  {n} withdraws it"));
                    withdrawn.push((prefix, 0));
                }
                continue;
            }
            let pref = 100 + 50 * u32::try_from(self.random.below(6)).unwrap();
            self.note(Some(prefix), format!("  {n} announces it with {pref}"));
            self.input.entry(prefix).or_default().insert(n, pref);
            let any = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
            let mut route = make_route_with_lp(any, address(n), pref);
            route.prefix = prefix;
            announced.push(route);
        }
        self.changed();
        self.send(RibUpdate::RoutesReceived {
            peer: id(n),
            session_id: session,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await;
    }

    /// The routes of `source` that did not come again are gone.
    fn drop_stale(&mut self, source: u8) {
        for (n, prefix) in std::mem::take(&mut self.stale) {
            if n != source {
                self.stale.insert((n, prefix));
            } else if let Some(paths) = self.input.get_mut(&prefix) {
                paths.remove(&n);
                self.touched.insert(prefix);
            }
        }
        self.changed();
    }

    fn mark_stale(&mut self, n: u8) {
        let mine = self
            .input
            .iter()
            .filter(|(_, paths)| paths.contains_key(&n));
        self.stale.extend(mine.map(|(prefix, _)| (n, *prefix)));
    }

    async fn end_of_rib(&mut self, n: u8) {
        self.begin(format!("{n} sends End-of-RIB"));
        let session_id = self.sources[&n].1;
        for hold in &mut self.holds {
            if hold.waits.get(&n) == Some(&Wait::EndOfRib) {
                hold.waits.insert(n, Wait::Done);
            }
        }
        self.settle_holds();
        self.drop_stale(n);
        for (afi, safi) in FAMILIES {
            self.send(RibUpdate::EndOfRib {
                peer: id(n),
                session_id,
                afi,
                safi,
            })
            .await;
        }
    }

    /// The restarting source goes on to its next state.
    async fn restart(&mut self) {
        let (state, session_id) = self.sources[&RESTARTING];
        match state {
            Source::Away | Source::Stale => self.source_up(RESTARTING).await,
            Source::Resending => {
                self.end_of_rib(RESTARTING).await;
                self.sources.get_mut(&RESTARTING).unwrap().0 = Source::Up;
            }
            Source::Up => {
                self.begin(format!("{RESTARTING} restarts"));
                self.sources.get_mut(&RESTARTING).unwrap().0 = Source::Stale;
                self.mark_stale(RESTARTING);
                self.send(RibUpdate::PeerGracefulRestart {
                    session_id,
                    peer: id(RESTARTING),
                    restart_time: 4_000,
                    stale_routes_time: 40_000,
                    gr_families: FAMILIES.to_vec(),
                    peer_notification_gr: false,
                    peer_llgr_capable: false,
                    peer_llgr_families: vec![],
                    llgr_stale_time: 0,
                })
                .await;
            }
        }
    }

    /// A second session of an awaited source starts and ends at once, and the
    /// first one sends its routes again. The hold starts again.
    async fn hold_again(&mut self, n: u8) {
        let (_, survivor) = self.sources[&n];
        self.begin(format!("{n} connects twice"));
        self.remove_all(n);
        self.changed();
        self.sessions += 1;
        let session_id = self.sessions;
        self.wait_for(n, Wait::EndOfRib);
        for message in receive_only_waiter(id(n), session_id, &FAMILIES) {
            self.send(message).await;
        }
        let turns = self.random.below(20);
        self.turns(turns).await;
        self.wait_for(n, Wait::Refresh);
        self.settle_holds();
        let peer = id(n);
        self.send(RibUpdate::PeerDown { peer, session_id }).await;
        for (afi, safi) in FAMILIES {
            self.send(RibUpdate::BeginRouteRefresh {
                peer,
                session_id: survivor,
                afi,
                safi,
            })
            .await;
        }
        for _ in 0..3 {
            self.announce(n, 12).await;
            let turns = self.random.below(6);
            self.turns(turns).await;
        }
        for hold in &mut self.holds {
            if hold.waits.get(&n) == Some(&Wait::Refresh) {
                hold.waits.insert(n, Wait::Done);
            }
        }
        self.settle_holds();
        for (afi, safi) in FAMILIES {
            self.send(RibUpdate::EndRouteRefresh {
                peer,
                session_id: survivor,
                afi,
                safi,
            })
            .await;
        }
    }

    fn present(&self) -> Vec<u8> {
        let up = self.clients.iter().filter(|(_, c)| c.feed.is_some());
        up.map(|(&n, _)| n).collect()
    }

    /// Clients with the same one share a table.
    fn group(&self, n: u8) -> (Kind, Rule, Option<u8>) {
        let client = &self.clients[&n];
        (client.kind, client.rule, client.slow.then_some(n))
    }

    fn move_to(&mut self, who: &[u8], rule: Rule) {
        for &n in who {
            if self.clients[&n].rule != rule {
                self.leaves_group(n);
            }
            let client = self.clients.get_mut(&n).unwrap();
            let old = std::mem::replace(&mut client.rule, rule);
            client.old_rules.push(old);
            // The reload of a client that never has a group goes out in pages.
            client.behind |= client.kind == Kind::AddPath;
        }
        self.changed();
    }

    fn moving(&mut self) -> Vec<u8> {
        let mask = self.random.of(&[0x7e, 0x7e, 0x0e, 0x70, 0x2a, 0x06]);
        let mut who = self.present();
        who.retain(|n| mask >> n & 1 == 1);
        who
    }

    async fn reload(&mut self) {
        let who = self.moving();
        if who.is_empty() {
            return;
        }
        let rule = rule(&mut self.random);
        let way = self.random.below(4);
        self.begin(format!("reload {who:?} to {rule:?}, way {way}"));
        self.move_to(&who, rule);
        let replacements = self.replacements(&who, rule);
        let pending = self.replace(&replacements, way).await;
        self.finish_reload(&replacements, pending).await;
    }

    /// Two reloads, and routes that change, are queued at once. The second
    /// reload starts before the first one's events are all out.
    async fn two_reloads(&mut self) {
        let who = self.moving();
        if who.is_empty() {
            return;
        }
        let rules = [rule(&mut self.random), rule(&mut self.random)];
        self.begin(format!("reload {who:?} to {rules:?} at once"));
        let mut responses = Vec::new();
        let mut replacements = Vec::new();
        self.waiting = true;
        for rule in rules {
            if !responses.is_empty() {
                self.input().await;
            }
            self.move_to(&who, rule);
            replacements = self.replacements(&who, rule);
            responses.push(self.authoritatively(&replacements).await);
        }
        let mut pending = Vec::new();
        for response in responses {
            pending = self.answer(response).await.unwrap();
        }
        self.finish_reload(&replacements, pending).await;
    }

    fn replacements(&self, who: &[u8], rule: Rule) -> Vec<PeerExportPolicyReplacement> {
        let policy = self.chain(rule);
        let replacement = |&n: &u8| PeerExportPolicyReplacement {
            peer: id(n),
            export_policy: Some(policy.share()),
            original_registration: None,
        };
        who.iter().map(replacement).collect()
    }

    async fn finish_reload(
        &mut self,
        replacements: &[PeerExportPolicyReplacement],
        pending: Vec<PeerId>,
    ) {
        self.apply_paced(replacements, pending).await;
        let now = self.clock;
        for client in self.clients.values_mut() {
            // The reload moved the client at some time until now.
            let reloads = client.old_rules.len().min(client.moves.len());
            let first = client.moves.len() - reloads;
            if let Some(&began) = client.moves.get(first) {
                // The old group can have told it of a path until then.
                for (_, at) in &mut client.left {
                    *at = if *at >= began { now } else { *at };
                }
            }
            client.moves[first..].fill(now);
            client.old_rules.clear();
        }
        self.changed();
    }

    /// The clients that still have to move one by one.
    async fn replace(
        &mut self,
        replacements: &[PeerExportPolicyReplacement],
        way: usize,
    ) -> Vec<PeerId> {
        if way == 0 && replacements.len() == 1 {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::ReplacePeerExportPolicy {
                peer: replacements[0].peer,
                expected_registration: None,
                export_policy: replacements[0].export_policy.clone(),
                reply,
            })
            .await;
            // A client that still waits for its place in the tables is refused.
            if self.answer(response).await.is_ok() {
                return vec![];
            }
        }
        if way > 1 {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: replacements.to_vec(),
                reply,
            })
            .await;
            match self.answer(response).await.unwrap() {
                ExportPolicyCohortOutcome::Committed => return vec![],
                ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => return peers,
                _ => {}
            }
        }
        let response = self.authoritatively(replacements).await;
        self.answer(response).await.unwrap()
    }

    async fn authoritatively(
        &mut self,
        replacements: &[PeerExportPolicyReplacement],
    ) -> oneshot::Receiver<Result<Vec<PeerId>, RibCommandError>> {
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements.to_vec(),
            reply,
        })
        .await;
        response
    }

    async fn apply_paced(
        &mut self,
        replacements: &[PeerExportPolicyReplacement],
        mut pending: Vec<PeerId>,
    ) {
        let mut cost = None;
        while !pending.is_empty() {
            let (reply, response) = oneshot::channel();
            let rest = replacements.iter().filter(|r| pending.contains(&r.peer));
            self.send(RibUpdate::ApplyPacedExportPolicies {
                replacements: rest.cloned().collect(),
                cost,
                reply,
            })
            .await;
            let outcome = self.answer(response).await.unwrap();
            pending = outcome.pending;
            cost = outcome.cost;
        }
    }

    async fn new_data(&mut self) {
        self.begin("new data set".to_owned());
        // The clients see it at once, also with routes that are in the queue.
        self.taken().await;
        let listed = some_keys(&mut self.random, self.keys);
        self.old_listed = Some(std::mem::replace(&mut self.listed, listed));
        let queued = self.applied.map(|applied| applied < self.version);
        self.changed();
        self.data_ahead = queued.map(|queued| if queued { self.version } else { 0 });
        self.data.refresh(data_of(&self.listed));
        let mut peers = self.present();
        peers.retain(|n| self.clients[n].rule.denies == Denies::Unlisted);
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ReevaluatePeerExportPolicies {
            peers: peers.into_iter().map(id).collect(),
            swaps: None,
            reply,
        })
        .await;
        self.answer(response).await.unwrap();
        self.old_listed = None;
        self.changed();
    }

    /// A slow client leaves its group, and comes back.
    async fn slow(&mut self, n: u8) {
        let slow = !self.clients[&n].slow;
        self.begin(format!("{n} slow {slow}"));
        self.leaves_group(n);
        let client = self.clients.get_mut(&n).unwrap();
        client.slow = slow;
        client.alone = true;
        let session_id = self.clients[&n].session;
        self.send(RibUpdate::PeerSlowState {
            peer: id(n),
            session_id,
            slow,
        })
        .await;
        self.taken().await;
        // It left its group at some time until now.
        let now = self.clock;
        if let Some(at) = self.clients.get_mut(&n).unwrap().moves.last_mut() {
            *at = now;
        }
    }

    /// The operator or the client asks for the whole table again.
    async fn resend(&mut self, n: u8) {
        let ways = self.random.below(3);
        self.begin(format!("{n} is sent its table again, way {ways}"));
        self.clients.get_mut(&n).unwrap().behind = true;
        if ways == 2 {
            let (reply, _) = oneshot::channel();
            self.send(RibUpdate::RefreshPeerOutbound {
                peer: id(n),
                reply,
                done: None,
            })
            .await;
            return;
        }
        let (afi, safi) = FAMILIES[ways];
        self.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: id(n),
            session_id: self.clients[&n].session,
            afi,
            safi,
        })
        .await;
    }

    async fn step(&mut self, at: u64) {
        // The steps do not depend on how many turns the ones before took.
        self.random = Random(self.seed ^ at.wrapping_mul(0xd134_2543_de82_ef95));
        self.random.below(1);
        let n = u8::try_from(1 + self.random.below(CLIENTS.into())).unwrap();
        let here = self.clients[&n].feed.is_some();
        match self.random.below(24) {
            0..=6 => {
                self.begin("input".to_owned());
                self.input().await;
            }
            7..=9 => self.reload().await,
            10 => self.two_reloads().await,
            11 => {
                // The second one finds the first one's events under way, and
                // routes that changed since.
                self.reload().await;
                self.input().await;
                self.turns(APPLIED_AFTER + 2).await;
                self.reload().await;
            }
            12 | 13 if here => {
                let client = self.clients.get_mut(&n).unwrap();
                client.full = !client.full;
                let full = client.full;
                self.begin(format!("{n} full {full}"));
            }
            14 if here => self.leave(n).await,
            12..=14 => self.join(n).await,
            15 if here => self.slow(n).await,
            16 | 17 if here => self.resend(n).await,
            18 => self.new_data().await,
            19 | 20 => self.restart().await,
            21 if self.holding() => {
                let n = self.random.of(&WAITERS);
                if self.random.one_in(2) {
                    self.hold_again(n).await;
                } else if self.awaited(n) {
                    self.end_of_rib(n).await;
                }
            }
            21 | 22 => self.rest().await,
            _ => {
                let by = self.random.of(&[10, 1_100]);
                self.begin(format!("{by} ms pass"));
                tokio::time::advance(Duration::from_millis(by)).await;
            }
        }
        let turns = self.random.of(&[0, 0, 1, 3, 10, 40]);
        self.turns(turns).await;
    }

    /// Until nothing is left to do. Then every client that reads must have
    /// been told of all that its policy denies, unless a hold goes on.
    async fn rest(&mut self) {
        self.begin("rest".to_owned());
        self.taken().await;
        let mut quiet = 0;
        for _ in 0..200_000 {
            let before = (self.report.events, self.received());
            let idle = self.poll().await;
            tokio::time::advance(Duration::from_millis(20)).await;
            quiet = if idle && before == (self.report.events, self.received()) {
                quiet + 1
            } else {
                0
            };
            if quiet > 150 {
                break;
            }
        }
        assert!(quiet > 0, "{}: the work never ended", self.name);
        self.report.rests += 1;
        for n in self.present() {
            let client = &self.clients[&n];
            if client.full {
                continue;
            }
            let outcome = self.model(n, false, client.rule, &self.listed);
            let mut wire: BTreeSet<Path> = client
                .wire
                .iter()
                .map(|((prefix, _), source)| (*source, *prefix))
                .collect();
            let held = |path: &Path| self.holds[slot(&path.1)].holds();
            wire.retain(|path| !held(path));
            let sent: BTreeSet<Path> = outcome
                .sent
                .into_iter()
                .filter(|path| !held(path))
                .collect();
            assert!(
                wire == sent,
                "{} at {}: client {n} {:?} {:?} has too much {:?}, too little {:?}",
                self.name,
                self.clock,
                client.kind,
                client.rule,
                wire.difference(&sent).collect::<Vec<_>>(),
                sent.difference(&wire).collect::<Vec<_>>(),
            );
            let missed = client.denied.iter().filter(|path| !held(path));
            self.report.denied += missed.clone().count();
            let missed = missed.filter_map(|path| {
                let open = client.last_seen_open.get(path);
                let told = client.told.get(path);
                if told.is_some_and(|told| open.is_none_or(|open| told.to > open.0)) {
                    return None;
                }
                let what = match open {
                    _ if !client.ever_told.contains(path) => NEVER,
                    Some((_, true)) if client.alone => BEHIND_ALONE,
                    Some((_, true)) => BEHIND,
                    _ => SILENT,
                };
                Some((*path, what))
            });
            let missed: Vec<_> = missed.collect();
            // Nothing it was refused is left to send.
            let client = self.clients.get_mut(&n).unwrap();
            client.behind = false;
            client.alone = client.slow || client.kind == Kind::AddPath;
            for (path, what) in missed {
                self.found(what, n, path);
                // Once for each time that it is lost.
                let told = Told {
                    from: self.version,
                    to: self.version,
                    at: self.clock,
                };
                self.clients.get_mut(&n).unwrap().told.insert(path, told);
            }
        }
    }

    fn received(&self) -> usize {
        let clients = self.clients.values();
        clients.map(|client| client.wire.len()).sum()
    }

    async fn finish(&mut self) {
        if self.holding() {
            for n in WAITERS {
                self.end_of_rib(n).await;
            }
            assert!(!self.holding());
        }
        for client in self.clients.values_mut() {
            client.full = false;
        }
        self.rest().await;
    }
}

impl Client {
    fn read(&mut self) {
        let Some(feed) = &mut self.feed else {
            return;
        };
        self.behind |= self.full || feed.len() == feed.max_capacity();
        if self.full {
            return;
        }
        while let Ok(update) = feed.try_recv() {
            for key in update.unicast_withdrawals() {
                self.wire.remove(key);
            }
            for (index, row) in update.announce.iter().enumerate() {
                if update.announces(index) {
                    let source = (1..=RESTARTING).find(|&n| id(n) == row.peer);
                    self.wire.insert((row.prefix, row.path_id), source.unwrap());
                }
            }
        }
    }
}

async fn history(seed: u64, hold: bool, tamper: Tamper) -> Report {
    let mut world = World::new(seed, hold, tamper);
    let sources_first = world.random.one_in(2);
    for early in [sources_first, !sources_first] {
        if early {
            world.source_up(RESTARTING).await;
            if !hold {
                for n in WAITERS {
                    world.source_up(n).await;
                }
            }
            for n in SOURCES {
                world.announce(n, 40).await;
            }
        } else {
            for n in 1..=CLIENTS {
                world.join(n).await;
            }
        }
    }
    if hold {
        // The clients have routes before the hold begins.
        world.rest().await;
        for n in WAITERS {
            world.source_up(n).await;
        }
        for n in WAITERS {
            world.announce(n, 40).await;
        }
    }
    for at in 0..45 {
        if at == 25 && hold {
            world.finish().await;
        }
        world.step(at).await;
    }
    world.finish().await;
    TEST_PAGE_ROWS.set(1_024);
    world.report
}

/// Run the histories, print what they found, and return the faults.
async fn histories(hold: bool) {
    let first = setting("DENIAL_FIRST", 0);
    let mut all = Report::default();
    let mut runs: BTreeMap<&str, usize> = BTreeMap::new();
    let seeds = setting("DENIAL_SEEDS", 30);
    for seed in first..first + seeds {
        let report = history(seed, hold, Tamper::Nothing).await;
        for (what, count) in report.counts {
            *all.counts.entry(what).or_default() += count;
            *runs.entry(what).or_default() += 1;
        }
        for (what, text) in report.examples {
            all.examples.entry(what).or_insert(text);
        }
        all.events += report.events;
        all.denied += report.denied;
        all.rests += report.rests;
    }
    println!(
        "{seeds} histories, hold {hold}: {} events, {} denied paths checked at {} rests",
        all.events, all.denied, all.rests
    );
    for (what, count) in &all.counts {
        println!("{what}: {count} in {} histories", runs[what]);
    }
    let first = |what: &&'static str| {
        let example = all.examples.get(what)?;
        Some(format!("{what}, first in {example}"))
    };
    if setting("DENIAL_REPORT", 0) != 0 {
        let found: Vec<_> = all.examples.keys().filter_map(first).collect();
        println!("{}", found.join("\n"));
        return;
    }
    let faults: Vec<_> = FAULTS.iter().filter_map(first).collect();
    assert!(faults.is_empty(), "{}", faults.join("\n"));
    assert!(all.denied > 1_000 || seeds < 30, "too little was denied");
}

#[tokio::test(start_paused = true)]
async fn every_denied_path_is_told_once() {
    histories(false).await;
}

#[tokio::test(start_paused = true)]
async fn every_denied_path_is_told_once_around_a_hold() {
    histories(true).await;
}

/// The checks find an event that is left out, sent again or wrong.
#[tokio::test(start_paused = true)]
async fn the_checks_find_lost_repeated_and_wrong_events() {
    let mut found = BTreeMap::new();
    for tamper in [
        Tamper::Nothing,
        Tamper::Lose,
        Tamper::Repeat,
        Tamper::Permitted,
    ] {
        for seed in 0..4 {
            for (what, count) in history(seed, false, tamper).await.counts {
                *found.entry((format!("{tamper:?}"), what)).or_insert(0) += count;
            }
        }
    }
    let count = |tamper: Tamper, what: &str| {
        let counts = found.iter();
        let counts =
            counts.filter(|((by, found), _)| *by == format!("{tamper:?}") && *found == what);
        counts.map(|(_, count)| *count).sum::<usize>()
    };
    let lost = |tamper| count(tamper, NEVER) + count(tamper, SILENT);
    assert!(lost(Tamper::Lose) > lost(Tamper::Nothing), "{found:?}");
    assert!(
        count(Tamper::Repeat, TWICE) > count(Tamper::Nothing, TWICE),
        "{found:?}"
    );
    assert!(count(Tamper::Permitted, PERMITTED) > 0, "{found:?}");
}
