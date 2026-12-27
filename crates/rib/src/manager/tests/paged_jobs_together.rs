//! Random histories with several paged jobs alive at once: the first table of
//! an Add-Path client, a forced resend, a restart entry, a source departure
//! and a reload build, with End-of-RIB markers and small updates from other
//! peers between their pages.
//!
//! Each history runs twice. The reference sends every table in one turn and
//! settles after each event. The other side pages every table, runs one step
//! per actor poll, takes the next event after a few turns, and has readers
//! that stop or lag. Once it settles, its Loc-RIB and what each peer holds
//! equal the reference, no job or queued message is left, every peer got its
//! End-of-RIB, every refresh its answer and every forced resend each row it
//! owed. A small update from an unrelated peer is applied within a number of
//! turns, not counting those of a departure or those a build holds the head of
//! the queue.
//!
//! In half of the histories one client of the other side has an outbound
//! prefix limit. Which prefixes it is sent depends on the order of the turns,
//! so its table only has to be part of the reference's, never above the
//! limit, and full when prefixes are left out.
//!
//! `RUSTBGPD_PAGED_JOBS_SEEDS=first..end` runs other histories, and
//! `RUSTBGPD_PAGED_JOBS_SHRINK=1` drops events from the first failures while
//! they still fail.

use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::task::{Context, Poll};

use super::exportability::ReusableExactExportEncoder;
use super::lifecycle::{test_peer_up, test_session_routes_received};
use super::outbound_commit_accounting::barrier;
use super::*;
use crate::manager::first_group_order::Intake;
use crate::update::{PacedApplyOutcome, PeerExportPolicyReplacement, RibCommandError};
use rustbgpd_wire::RouteRefreshSubtype;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
/// Rows of a large source: together they fill two pages of table buckets,
/// and three pages of a departure each. The second one starts at row `OVERLAP`.
const TABLE: u32 = 900;
const OVERLAP: u32 = 450;
/// Prefixes the small updates compete for, spread over both tables.
const HOT: u32 = 24;
/// The histories of a plain run. Every two jobs that can overlap do so in
/// one of them. The first fails when a departure's changes are not recorded
/// for a client whose table is being sent, and the last when a refresh is
/// answered ahead of a first table. Seed 2 overlaps a resend with a
/// departure and a group build even when GR entry skips selection.
const SEEDS: [u64; 4] = [92, 2, 157, 352];
/// Rows of the source that never changes.
const STEADY: u32 = 24;

/// The peers, by index. The first two announce large tables and the third a
/// few rows. They come and go.
const SOURCES: usize = 3;
/// Sends the small updates whose wait is counted.
const PROBER: usize = 3;
/// Its rows never change.
const STILL: usize = 4;
/// Three clients that share an export policy, and reload together. The next
/// one takes every winner as it is.
const COHORT: std::ops::Range<usize> = 5..8;
/// The one with an outbound prefix limit, and that limit.
const LIMITED: usize = 7;
const LIMIT: usize = 1_000;
const FEW_PATHS: usize = 9;
const ALL_PATHS: usize = 10;
const CLIENT_BEST: usize = 11;
const PEERS: usize = 12;

fn address(peer: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, u8::try_from(peer).unwrap() + 1)
}

fn id(peer: usize) -> PeerId {
    peer_v4(address(peer))
}

fn prefix(row: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + (row << 8)), 24)
}

fn hot(index: u32) -> Ipv4Prefix {
    prefix(index * 57)
}

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        u32::try_from((z ^ (z >> 31)) % u64::from(bound)).unwrap()
    }

    fn index(&mut self, bound: usize) -> usize {
        self.below(u32::try_from(bound).unwrap()) as usize
    }
}

#[derive(Clone, Debug)]
enum Event {
    /// `(hot prefix, preference)` rows.
    Announce(usize, Vec<(u32, u32)>),
    Withdraw(usize, Vec<u32>),
    /// Every `step`th row of a large source's table again.
    Table {
        source: usize,
        step: u32,
        preference: u32,
    },
    /// The session ends and its routes are retained.
    Restart(usize),
    /// The session ends, and its routes leave.
    Down(usize),
    /// The source registers again and sends every `step`th row.
    Return {
        source: usize,
        step: u32,
    },
    /// The client's session ends if it is up, and a new one registers.
    Join(usize),
    EndOfRib(usize),
    RouteRefresh(usize),
    /// Send every advertised row again.
    Resend(usize),
    /// The next policy for the whole cohort.
    Reload,
    /// The next policy for one client.
    Policy(usize),
    /// One small update whose wait is counted.
    Probe(u32),
    /// Envelopes the peer reads per turn.
    Reads(usize, usize),
}

/// Turns, or milliseconds of paused time, before the next event.
#[derive(Clone, Copy, Debug)]
enum Gap {
    Turns(u32),
    Idle(u64),
}

#[derive(Clone, Debug)]
struct History {
    seed: u64,
    /// Which sources restart into the long-lived phase.
    long_lived: [bool; SOURCES],
    /// Envelopes a rejoining peer's writer queue holds.
    queue: usize,
    events: Vec<(Event, Gap)>,
    limited: bool,
}

fn history(seed: u64) -> History {
    let mut rng = Rng(seed);
    let long_lived = std::array::from_fn(|_| rng.below(3) == 0);
    let queue = [2, 8, 64][rng.index(3)];
    let mut events = Vec::new();
    // Most histories open with two or more jobs at once, in any order.
    let first = rng.index(5);
    for job in (0..5).map(|job| (first + job) % 5) {
        if rng.below(2) == 0 {
            let event = match job {
                0 => {
                    let client = FEW_PATHS + rng.index(2);
                    let reads = Event::Reads(client, [0, 1, 1][rng.index(3)]);
                    events.push((reads, Gap::Turns(0)));
                    events.push((Event::Join(client), Gap::Turns(2)));
                    continue;
                }
                1 => Event::Resend(COHORT.start + rng.index(4)),
                2 => Event::Restart(rng.index(2)),
                3 => Event::Down(rng.index(2)),
                _ => Event::Reload,
            };
            events.push((event, Gap::Turns(rng.below(3))));
        }
    }
    while events.len() < 24 {
        let source = rng.index(SOURCES);
        let client = COHORT.start + rng.index(PEERS - COHORT.start);
        let event = match rng.below(32) {
            0..=3 => {
                let mut row = |_| (rng.below(HOT), 100 + 100 * rng.below(3));
                let rows = (0..3).map(&mut row).collect();
                Event::Announce(source, rows)
            }
            4..=5 => Event::Withdraw(source, (0..3).map(|_| rng.below(HOT)).collect()),
            6 => Event::Table {
                source,
                step: 1 + rng.below(5),
                preference: 100 + 100 * rng.below(3),
            },
            7..=8 => Event::Restart(source),
            9 => Event::Down(source),
            10..=12 => Event::Return {
                source,
                step: 1 + rng.below(3),
            },
            13..=14 => Event::EndOfRib(source),
            15 => Event::Down(client),
            16..=18 => Event::Join(client),
            19 => Event::RouteRefresh(client),
            20..=21 => Event::Resend(client),
            22..=23 => Event::Reload,
            24 => Event::Policy(ALL_PATHS),
            25..=28 => Event::Probe(rng.below(2 * HOT)),
            _ => Event::Reads(rng.index(PEERS), [0, 1, usize::MAX][rng.index(3)]),
        };
        let gap = match rng.below(12) {
            0..=4 => Gap::Turns(0),
            5..=8 => Gap::Turns(1 + rng.below(4)),
            9..=10 => Gap::Turns(rng.below(40)),
            _ => Gap::Idle(u64::from(rng.below(30))),
        };
        events.push((event, gap));
    }
    History {
        seed,
        long_lived,
        queue,
        events,
        limited: rng.below(2) == 0,
    }
}

/// Denies one hot prefix and tags the other rows. The paged reload build
/// takes a policy this small.
fn policy(number: u32) -> PolicyChain {
    let mut chain = super::update_groups::community_chain(0xfde8_0000 + number);
    let denied = super::update_groups::deny_statement(hot(number % 4));
    chain.policies[0].policy.entries.insert(0, denied);
    chain
}

/// The jobs whose meetings are counted.
const JOBS: [&str; 6] = [
    "first Add-Path table",
    "resend",
    "restart entry",
    "source departure",
    "reload build",
    "group build",
];

/// The pairs that never overlap. A restart entry is a source departure too,
/// and there is one at a time. Both builds share a slot. A reload build
/// holds the queue at any session end.
const APART: [(usize, usize); 4] = [(2, 3), (2, 4), (3, 4), (4, 5)];

type Pairs<T> = [[T; JOBS.len()]; JOBS.len()];

#[derive(Default)]
struct Coverage {
    /// Turns that ended with both jobs alive, and histories with such a turn.
    turns: Pairs<usize>,
    histories: Pairs<usize>,
    met: Pairs<bool>,
    /// End-of-RIB markers and small updates that met two or more jobs.
    markers: usize,
    probes: usize,
    /// The longest wait of a probe, apart from the turns of departures and
    /// restart entries, the messages queued ahead of it, and the seed.
    longest: (u32, usize, u64),
    settled: (u32, u64),
    /// Histories that ended with a client at its limit.
    capped: usize,
    /// Withdrawals of rows a peer did not hold.
    unknown: usize,
}

/// A small update on its way.
#[derive(Clone, Debug)]
struct Probe {
    prefix: Prefix,
    number: u32,
    turn: u32,
    departing: u32,
    held_back: u32,
    ahead: usize,
}

thread_local! {
    static TURN: Cell<u32> = const { Cell::new(0) };
    /// The jobs alive at the last turn, and whether anything else is owed.
    static ALIVE: Cell<([bool; JOBS.len()], bool)> =
        const { Cell::new(([false; JOBS.len()], false)) };
    /// Turns that ended with a departure's pages left.
    static DEPARTING: Cell<u32> = const { Cell::new(0) };
    /// Turns that ended with the queue's head held behind a build: a command
    /// for a client that an earlier policy change names keeps everything
    /// behind it waiting until the build ends.
    static HELD_BACK: Cell<u32> = const { Cell::new(0) };
    /// Messages the actor had parked at its last turn.
    static BACKLOG: Cell<usize> = const { Cell::new(0) };
    static MEETINGS: RefCell<Coverage> = RefCell::default();
    static PROBES: RefCell<Vec<Probe>> = const { RefCell::new(Vec::new()) };
    /// Turns each applied probe waited without a departure or a held head, and
    /// the messages ahead of it.
    static WAITS: RefCell<Vec<(u32, usize)>> = const { RefCell::new(Vec::new()) };
}

fn watch(manager: &RibManager) {
    let any = |test: &dyn Fn(PeerId) -> bool| (0..PEERS).any(|peer| test(id(peer)));
    let alive = [
        any(&|peer| manager.loc_rib.first_table_open(peer)),
        any(&|peer| manager.is_member_reconcile(peer)),
        manager.paging_retention(),
        manager.source_departure.is_some() && !manager.paging_retention(),
        manager.accepted_reload_build(),
        manager.first_group_build.is_some() && !manager.accepted_reload_build(),
    ];
    let owed = manager.primary_backlog() > 0
        || !manager.first_group_deferred_intents.is_empty()
        || !manager.pending_initial_registrations.is_empty()
        || !manager.pending_route_batches.is_empty()
        || !manager.dirty_peers.is_empty()
        || !manager.pending_refresh.is_empty()
        || manager.outbound_limit_recovery_pending()
        || any(&|peer| {
            manager.is_initial_member_replay(peer)
                || manager.owing(peer).is_some()
                || manager.eor.owes_peer(peer)
        });
    ALIVE.set((alive, owed));
    BACKLOG.set(manager.parked.len());
    if manager.source_departure.is_some() {
        DEPARTING.set(DEPARTING.get() + 1);
    } else if manager.first_group_build.is_some()
        && manager
            .parked
            .head()
            .is_some_and(|head| matches!(manager.first_group_primary_intake(head), Intake::Hold))
    {
        HELD_BACK.set(HELD_BACK.get() + 1);
    }
    MEETINGS.with_borrow_mut(|coverage| {
        for first in 0..JOBS.len() {
            for second in first + 1..JOBS.len() {
                if alive[first] && alive[second] {
                    coverage.turns[first][second] += 1;
                    coverage.met[first][second] = true;
                }
            }
        }
    });
    let Some(rib) = manager.ribs.get(&id(PROBER)) else {
        return;
    };
    PROBES.with_borrow_mut(|probes| {
        probes.retain(|probe| {
            let number = rib.iter_prefix(&probe.prefix).find_map(Route::med_attr);
            let applied = number >= Some(probe.number);
            if applied {
                let turns = TURN.get() - probe.turn;
                let departing = DEPARTING.get() - probe.departing;
                let held_back = HELD_BACK.get() - probe.held_back;
                let waited = turns.saturating_sub(departing + held_back);
                WAITS.with_borrow_mut(|waits| waits.push((waited, probe.ahead)));
            }
            !applied
        });
    });
}

fn live_jobs() -> usize {
    ALIVE.get().0.iter().filter(|alive| **alive).count()
}

/// More turns than any history takes. While a client reads nothing its table
/// is tried again every 10 ms, for up to 200,000 turns until the retained
/// routes expire.
const MOST_TURNS: u32 = 1_000_000;

/// Counts the polls of the actor, and stops one that never goes idle: while
/// it can run, paused time stands still and no timeout fires.
struct Turns<F>(Pin<Box<F>>);

impl<F: Future> Future for Turns<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        TURN.set(TURN.get() + 1);
        assert!(
            TURN.get() < MOST_TURNS,
            "still running after too many turns"
        );
        self.0.as_mut().poll(context)
    }
}

/// The source, next hop and attributes of a row.
type Row = (PeerId, IpAddr, Arc<AttrSet>);

fn row(route: &Route) -> Row {
    (route.peer, route.next_hop, Arc::clone(&route.attributes))
}

struct Held {
    row: Row,
    /// Received on this session, and since a refresh answer began.
    current: bool,
    refreshed: bool,
}

/// One peer as its router sees it: rows of an earlier session stay until
/// End-of-RIB, and a refresh answer drops the rows it left out.
struct Peer {
    session: u64,
    up: bool,
    output: mpsc::Receiver<OutboundRouteUpdate>,
    /// Envelopes read per turn, and in this session so far.
    reads: usize,
    read: usize,
    held: BTreeMap<(Prefix, u32), Held>,
    markers: usize,
    /// Rows a forced resend owes, in envelopes from this position on.
    resend: Option<(usize, HashSet<(Prefix, u32)>)>,
    /// The answer to a route refresh starts at this position or later.
    refresh: Option<usize>,
    answering: Option<usize>,
    policy: Option<u32>,
    limit: usize,
}

impl Peer {
    fn new(who: usize) -> Self {
        Self {
            session: 0,
            up: false,
            output: mpsc::channel(1).1,
            reads: usize::MAX,
            read: 0,
            held: BTreeMap::new(),
            markers: 0,
            resend: None,
            refresh: None,
            answering: None,
            policy: (COHORT.contains(&who) || who == ALL_PATHS).then_some(0),
            limit: usize::MAX,
        }
    }

    /// The position of the next envelope the RIB queues.
    fn next(&self) -> usize {
        self.read + self.output.len()
    }

    fn end(&mut self) -> u64 {
        self.up = false;
        self.output = mpsc::channel(1).1;
        self.session
    }

    fn read(&mut self, who: usize) -> Result<(), String> {
        for _ in 0..self.reads {
            let Ok(update) = self.output.try_recv().map(delivered) else {
                break;
            };
            self.receive(&update, who)?;
        }
        Ok(())
    }

    fn receive(&mut self, update: &OutboundRouteUpdate, who: usize) -> Result<(), String> {
        let position = self.read;
        self.read += 1;
        let marked = |kind| update.refresh_markers.iter().any(|marker| marker.2 == kind);
        if marked(RouteRefreshSubtype::BoRR) {
            self.answering = Some(position);
            for held in self.held.values_mut() {
                held.refreshed = false;
            }
        }
        for key in update.unicast_withdrawals() {
            // A withdrawal of a row the peer does not hold changes nothing,
            // so it is only counted.
            if self.held.remove(key).is_none_or(|held| !held.current) {
                MEETINGS.with_borrow_mut(|coverage| coverage.unknown += 1);
            }
            self.resent(usize::MAX, key);
        }
        for route in update.announce.iter() {
            if update.announce_source_exclusion == Some(route.peer) {
                continue;
            }
            let key = (route.prefix, route.path_id);
            let held = Held {
                row: row(route),
                current: true,
                refreshed: true,
            };
            self.held.insert(key, held);
            self.resent(position, &key);
        }
        let current = self.held.values().filter(|held| held.current).count();
        if current > self.limit {
            return Err(format!("peer {who} was sent {current} prefixes"));
        }
        if marked(RouteRefreshSubtype::EoRR) {
            if self.answering.take() >= self.refresh {
                self.refresh = None;
            }
            self.held.retain(|_, held| held.refreshed);
            self.whole("an EoRR", who)?;
        }
        if !update.end_of_rib.is_empty() {
            self.markers += 1;
            // A refresh requested ahead of the registration has no answer
            // of its own: the whole table follows it.
            if self.refresh == Some(0) {
                self.refresh = None;
            }
            self.held.retain(|_, held| held.current);
            self.whole("End-of-RIB", who)?;
        }
        Ok(())
    }

    fn resent(&mut self, position: usize, key: &(Prefix, u32)) {
        if let Some((from, owed)) = &mut self.resend
            && position >= *from
        {
            owed.remove(key);
        }
    }

    /// The marker follows every row that never changed.
    fn whole(&self, marker: &str, who: usize) -> Result<(), String> {
        let steady = self.held.values().filter(|held| held.row.0 == id(STILL));
        let steady = steady.count();
        if who == STILL || self.limit < usize::MAX || steady == STEADY as usize {
            Ok(())
        } else {
            Err(format!("{marker} to peer {who} after {steady} steady rows"))
        }
    }

    fn finished(&self) -> Result<(), String> {
        if !self.up {
            return Ok(());
        }
        if self.markers == 0 {
            return Err("got no End-of-RIB".to_owned());
        }
        if self.refresh.is_some() || self.answering.is_some() {
            return Err("got no full refresh answer".to_owned());
        }
        match &self.resend {
            Some((_, owed)) if !owed.is_empty() => Err(format!(
                "was not sent {} rows again, such as {:?}",
                owed.len(),
                owed.iter().next()
            )),
            _ => Ok(()),
        }
    }
}

enum Reloading {
    Batch(oneshot::Receiver<Result<Vec<PeerId>, RibCommandError>>),
    Members(oneshot::Receiver<Result<PacedApplyOutcome, RibCommandError>>),
}

/// One manager and its peers.
struct Side {
    paged: bool,
    long_lived: [bool; SOURCES],
    queue: usize,
    tx: mpsc::Sender<RibUpdate>,
    peers: Vec<Peer>,
    /// The policies of reloads not started, and the running reload.
    reloads: VecDeque<u32>,
    reloading: Option<(u32, Reloading)>,
    policy: u32,
    /// The end of each forced resend.
    resends: Vec<oneshot::Receiver<()>>,
    probes: u32,
    failure: Option<String>,
}

fn table(source: usize, step: u32, preference: u32) -> Vec<Route> {
    let rows = match source {
        0 => 0..TABLE,
        1 => OVERLAP..OVERLAP + TABLE,
        _ => 0..0,
    };
    rows.step_by(step as usize)
        .map(|row| make_route_with_lp(prefix(row), address(source), preference))
        .collect()
}

fn long_lived_family() -> rustbgpd_wire::LlgrFamily {
    rustbgpd_wire::LlgrFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: true,
        stale_time: 900,
    }
}

fn retained_end(source: usize, session_id: u64, long_lived: bool) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        peer: id(source),
        session_id,
        restart_time: if long_lived { 0 } else { 600 },
        stale_routes_time: 600,
        gr_families: if long_lived { Vec::new() } else { vec![V4] },
        peer_notification_gr: false,
        peer_llgr_capable: long_lived,
        peer_llgr_families: long_lived.then(long_lived_family).into_iter().collect(),
        llgr_stale_time: if long_lived { 900 } else { 0 },
    }
}

impl Side {
    fn new(history: &History, paged: bool) -> (Self, tokio::task::JoinHandle<RibManager>) {
        TURN.set(0);
        DEPARTING.set(0);
        HELD_BACK.set(0);
        PROBES.take();
        WAITS.take();
        let (tx, rx) = mpsc::channel(1024);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        super::distribution_window::untimed_window(&mut manager);
        // The first sessions and tables are set up alike on both sides.
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        manager.first_group_build_min_routes = usize::MAX;
        manager.initial_dump_defer_min_routes = usize::MAX;
        let mut side = Self {
            paged,
            long_lived: history.long_lived,
            queue: 4096,
            tx,
            peers: (0..PEERS).map(Peer::new).collect(),
            reloads: VecDeque::new(),
            reloading: None,
            policy: 0,
            resends: Vec::new(),
            probes: 0,
            failure: None,
        };
        if paged && history.limited {
            use super::outbound_prefix_limits::{apply, limit_config, prepare};
            let limit = u32::try_from(LIMIT).unwrap();
            let config = limit_config(&[(id(LIMITED), Some(limit), None)], &[]);
            prepare(&mut manager, 1, config).unwrap();
            apply(&mut manager, 1, true).unwrap();
            side.peers[LIMITED].limit = LIMIT;
        }
        let steady = |row| make_route(prefix(4_000 + row * 9), address(STILL));
        for (peer, routes) in [
            (STILL, (0..STEADY).map(steady).collect()),
            (0, table(0, 1, 200)),
            (1, table(1, 1, 100)),
            (2, Vec::new()),
            (PROBER, Vec::new()),
        ]
        .into_iter()
        .chain((COHORT.start..PEERS).map(|client| (client, Vec::new())))
        {
            for message in side.registration(peer) {
                manager.handle_update(message);
            }
            if !routes.is_empty() {
                manager.handle_update(test_session_routes_received(id(peer), 1, routes));
                drain_route_chunks(&mut manager);
            }
        }
        manager.actor_turn_check = Some(watch);
        if paged {
            manager.flush_poll_budget = Duration::ZERO;
            side.queue = history.queue;
            manager.initial_member_replays.min_routes = Some(1);
            manager.first_group_build_min_routes = 1;
            manager.initial_dump_defer_min_routes = 1;
            manager.retention_page_rows = 128;
        } else {
            manager.parked.strict_fifo = true;
            manager.full_restart_entry = true;
        }
        (side, tokio::spawn(Turns(Box::pin(manager.run_actor()))))
    }

    /// The messages that register the next session of `peer`.
    fn registration(&mut self, peer: usize) -> [RibUpdate; 3] {
        let long_lived = self.long_lived.get(peer).copied().unwrap_or(false);
        let (outbound, output) = mpsc::channel(self.queue);
        let last = std::mem::replace(&mut self.peers[peer], Peer::new(peer));
        let state = &mut self.peers[peer];
        state.session = last.session + 1;
        state.up = true;
        state.output = output;
        state.reads = last.reads;
        state.policy = last.policy;
        state.limit = last.limit;
        state.held = last.held;
        for held in state.held.values_mut() {
            held.current = false;
        }
        let session_id = state.session;
        let mut up = test_peer_up(id(peer), session_id, outbound);
        let RibUpdate::PeerUp {
            per_client_best,
            add_path_send_families,
            export_policy,
            negotiated_llgr_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *per_client_best = peer == CLIENT_BEST;
        if peer == FEW_PATHS || peer == ALL_PATHS {
            let limit = if peer == FEW_PATHS { 2 } else { u32::MAX };
            *add_path_send_families = add_path_limits([V4], limit);
        }
        *export_policy = state.policy.map(policy);
        if long_lived {
            *negotiated_llgr_families = vec![V4];
        }
        [
            RibUpdate::SetPeerGracefulRestartContext {
                peer: id(peer),
                session_id,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: if long_lived { 0 } else { 600 },
                peer_gr_families: preserved([V4]),
                peer_enhanced_refresh: true,
                local_llgr_stale_time: if long_lived { 900 } else { 0 },
                peer_llgr_families: long_lived.then(long_lived_family).into_iter().collect(),
            },
            RibUpdate::SetPeerExportEncoder {
                peer: id(peer),
                session_id,
                encoder: ReusableExactExportEncoder::new(peer as u64 + 1, 1),
            },
            up,
        ]
    }

    fn fail(&mut self, what: impl Into<String>) {
        self.failure.get_or_insert(what.into());
    }

    async fn send(&mut self, update: RibUpdate) {
        if self.tx.send(update).await.is_err() {
            self.fail("the actor stopped");
        }
    }

    async fn routes(&mut self, source: usize, announced: Vec<Route>, gone: Vec<Ipv4Prefix>) {
        let session = self.peers[source].session;
        let mut update = test_session_routes_received(id(source), session, announced);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        *withdrawn = gone
            .into_iter()
            .map(|prefix| (Prefix::V4(prefix), 0))
            .collect();
        self.send(update).await;
    }

    async fn join(&mut self, peer: usize) {
        for message in self.registration(peer) {
            self.send(message).await;
        }
    }

    async fn down(&mut self, peer: usize) {
        let session_id = self.peers[peer].end();
        let peer = id(peer);
        self.send(RibUpdate::PeerDown { peer, session_id }).await;
    }

    /// Queue `event`, unless it needs a session that is not there.
    async fn apply(&mut self, event: &Event) {
        match *event {
            Event::Announce(source, ref rows) if self.peers[source].up => {
                let route = |&(row, preference): &(u32, u32)| {
                    make_route_with_lp(hot(row), address(source), preference)
                };
                self.routes(source, rows.iter().map(route).collect(), Vec::new())
                    .await;
            }
            Event::Withdraw(source, ref rows) if self.peers[source].up => {
                let gone = rows.iter().map(|&row| hot(row)).collect();
                self.routes(source, Vec::new(), gone).await;
            }
            Event::Table {
                source,
                step,
                preference,
            } if self.peers[source].up => {
                let routes = table(source, step, preference);
                self.routes(source, routes, Vec::new()).await;
            }
            Event::Restart(source) if self.peers[source].up => {
                let session = self.peers[source].end();
                let end = retained_end(source, session, self.long_lived[source]);
                self.send(end).await;
            }
            Event::Down(peer) if self.peers[peer].up => self.down(peer).await,
            Event::Return { source, step } if !self.peers[source].up => {
                self.join(source).await;
                self.routes(source, table(source, step, 200), Vec::new())
                    .await;
            }
            Event::Join(peer) => {
                if self.peers[peer].up {
                    self.down(peer).await;
                }
                self.join(peer).await;
            }
            Event::EndOfRib(source) if self.peers[source].up => {
                if self.paged && live_jobs() > 1 {
                    MEETINGS.with_borrow_mut(|coverage| coverage.markers += 1);
                }
                let session_id = self.peers[source].session;
                self.send(RibUpdate::EndOfRib {
                    peer: id(source),
                    session_id,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                })
                .await;
            }
            Event::RouteRefresh(peer) if self.peers[peer].up => {
                let state = &mut self.peers[peer];
                state.refresh = Some(state.next());
                let session_id = state.session;
                self.send(RibUpdate::RouteRefreshRequest {
                    peer: id(peer),
                    session_id,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                })
                .await;
            }
            Event::Resend(peer) if self.peers[peer].up => self.resend(peer).await,
            Event::Reload => {
                self.policy += 1;
                for peer in COHORT {
                    self.peers[peer].policy = Some(self.policy);
                }
                self.reloads.push_back(self.policy);
                self.reload().await;
            }
            Event::Policy(peer) => {
                let next = self.peers[peer].policy.map_or(0, |number| number + 1);
                self.peers[peer].policy = Some(next);
                if self.peers[peer].up {
                    self.send(RibUpdate::ReplacePeerExportPolicy {
                        peer: id(peer),
                        expected_registration: None,
                        export_policy: Some(policy(next)),
                        reply: oneshot::channel().0,
                    })
                    .await;
                }
            }
            Event::Probe(row) => self.probe(row).await,
            Event::Reads(peer, envelopes) if self.paged => self.peers[peer].reads = envelopes,
            _ => {}
        }
    }

    async fn resend(&mut self, peer: usize) {
        let state = &mut self.peers[peer];
        let owed = state.held.iter().filter(|(_, held)| held.current);
        let owed = owed.map(|(key, _)| *key).collect();
        state.resend = Some((state.next(), owed));
        let (done, finished) = oneshot::channel();
        self.resends.push(finished);
        self.send(RibUpdate::RefreshPeerOutbound {
            peer: id(peer),
            reply: oneshot::channel().0,
            done: Some(done),
        })
        .await;
    }

    async fn probe(&mut self, row: u32) {
        if self.paged && live_jobs() > 1 {
            MEETINGS.with_borrow_mut(|coverage| coverage.probes += 1);
        }
        self.probes += 1;
        // Half of them share a prefix with the tables.
        let prefix = if row < HOT {
            hot(row)
        } else {
            prefix(3_000 + row)
        };
        let mut route = make_route_with_lp(prefix, address(PROBER), 150);
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Med(self.probes));
        });
        let probe = Probe {
            prefix: Prefix::V4(prefix),
            number: self.probes,
            turn: TURN.get(),
            departing: DEPARTING.get(),
            held_back: HELD_BACK.get(),
            ahead: BACKLOG.get() + self.tx.max_capacity() - self.tx.capacity(),
        };
        PROBES.with_borrow_mut(|probes| probes.push(probe));
        self.routes(PROBER, vec![route], Vec::new()).await;
    }

    /// Act as the reload's caller: send the batch, then the members it
    /// handed back until none is left, then the next batch.
    async fn reload(&mut self) {
        use oneshot::error::TryRecvError::Empty;
        let (pending, cost) = match &mut self.reloading {
            None => (Vec::new(), None),
            Some((_, Reloading::Batch(reply))) => match reply.try_recv() {
                Err(Empty) => return,
                Ok(Ok(deferred)) => (deferred, None),
                other => return self.fail(format!("reload reply {other:?}")),
            },
            Some((_, Reloading::Members(reply))) => match reply.try_recv() {
                Err(Empty) => return,
                Ok(Ok(outcome)) => (outcome.pending, outcome.cost),
                other => return self.fail(format!("member reply {other:?}")),
            },
        };
        let replace = |peers: Vec<PeerId>, number| {
            let replacement = |peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(policy(number)),
            };
            peers.into_iter().map(replacement).collect()
        };
        let finished = self.reloading.take().map(|(number, _)| number);
        if let Some(number) = finished
            && !pending.is_empty()
        {
            let (reply, response) = oneshot::channel();
            self.reloading = Some((number, Reloading::Members(response)));
            self.send(RibUpdate::ApplyPacedExportPolicies {
                replacements: replace(pending, number),
                cost,
                reply,
            })
            .await;
        } else if let Some(number) = self.reloads.pop_front() {
            let (reply, response) = oneshot::channel();
            self.reloading = Some((number, Reloading::Batch(response)));
            self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replace(COHORT.map(id).collect(), number),
                reply,
            })
            .await;
        }
    }

    /// What the peers and the callers do between two turns.
    async fn between(&mut self) {
        use oneshot::error::TryRecvError::Empty;
        for who in 0..PEERS {
            if let Err(what) = self.peers[who].read(who) {
                self.fail(what);
            }
        }
        self.reload().await;
        // One is refused while the peer still waits to register: it has
        // been sent nothing yet.
        self.resends
            .retain_mut(|finished| matches!(finished.try_recv(), Err(Empty)));
    }

    /// Read everything until no job is alive and nothing is owed.
    async fn settle(&mut self) -> Result<(), String> {
        for peer in &mut self.peers {
            peer.reads = usize::MAX;
        }
        let mut quiet = 0;
        for _ in 0..3_000 {
            self.between().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            // The turn that ended the last job may not have been checked.
            if quiet == 1 && !self.tx.is_closed() {
                barrier(&self.tx).await;
            }
            if self.tx.is_closed() {
                self.fail("the actor stopped");
            }
            if let Some(failure) = &self.failure {
                return Err(failure.clone());
            }
            let (alive, owed) = ALIVE.get();
            let busy = alive.contains(&true)
                || owed
                || self.reloading.is_some()
                || !self.resends.is_empty()
                || !PROBES.with_borrow(Vec::is_empty);
            quiet = if busy { 0 } else { quiet + 1 };
            if quiet > 2 {
                for (who, peer) in self.peers.iter().enumerate() {
                    peer.finished()
                        .map_err(|what| format!("peer {who} {what}"))?;
                }
                return Ok(());
            }
        }
        let (alive, owed) = ALIVE.get();
        let alive: Vec<_> = JOBS.iter().zip(alive).filter(|(_, alive)| *alive).collect();
        Err(format!(
            "still busy after 30 s: jobs {alive:?}, owed={owed}, reload={}, resends {}, {:?}",
            self.reloading.is_some(),
            self.resends.len(),
            PROBES.with_borrow(Clone::clone),
        ))
    }

    /// The Loc-RIB, and what each connected peer holds. Path IDs are left
    /// out: they depend on which ones were free.
    async fn outcome(&self) -> Result<Outcome, String> {
        let mut best: Vec<_> = query_best_routes(&self.tx)
            .await
            .iter()
            .map(|route| {
                let rank = crate::best_path::stale_rank(route);
                (route.prefix, row(route), format!("{rank:?}"))
            })
            .collect();
        best.sort_by_key(|(prefix, ..)| *prefix);
        let mut held = vec![Vec::new(); PEERS];
        for (who, peer) in self.peers.iter().enumerate().filter(|(_, peer)| peer.up) {
            let advertised = collect_advertised_routes(&self.tx, id(who)).await;
            let advertised: BTreeSet<_> = advertised
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .collect();
            if advertised != peer.held.keys().copied().collect() {
                return Err(format!("peer {who} holds other rows than its table lists"));
            }
            let rows = peer.held.iter();
            held[who].extend(rows.map(|((prefix, _), held)| (*prefix, held.row.clone())));
            held[who].sort_by_key(|(prefix, row)| (*prefix, row.0));
        }
        Ok(Outcome { best, held })
    }
}

#[derive(PartialEq)]
struct Outcome {
    best: Vec<(Prefix, Row, String)>,
    held: Vec<Vec<(Prefix, Row)>>,
}

impl Outcome {
    fn compare(&self, reference: &Self, limited: bool) -> Result<(), String> {
        fn same<T: PartialEq + std::fmt::Debug>(got: &[T], want: &[T]) -> Result<(), String> {
            if got == want {
                return Ok(());
            }
            let extra = got.iter().find(|row| !want.contains(row));
            let missing = want.iter().find(|row| !got.contains(row));
            Err(format!(
                "{} rows, not {}; extra {extra:?}; missing {missing:?}",
                got.len(),
                want.len()
            ))
        }
        same(&self.best, &reference.best).map_err(|what| format!("Loc-RIB has {what}"))?;
        for (who, (got, want)) in self.held.iter().zip(&reference.held).enumerate() {
            if limited && who == LIMITED && want.len() > LIMIT {
                if got.len() != LIMIT || !got.iter().all(|row| want.contains(row)) {
                    let got = got.len();
                    return Err(format!("peer {who} holds {got} rows at its limit"));
                }
                continue;
            }
            same(got, want).map_err(|what| format!("peer {who} holds {what}"))?;
        }
        Ok(())
    }
}

/// Run one side of `history`. The actor has stopped when this returns, so the
/// next run finds the counters unused.
async fn run(history: &History, paged: bool) -> Result<[Outcome; 2], String> {
    let (side, mut actor) = Side::new(history, paged);
    let result = tokio::select! {
        // A panic of the actor is reported before what follows from it.
        biased;
        stopped = &mut actor => {
            return Err(stopped.map_or_else(
                |error| format!("actor: {error}"),
                |_| "the actor stopped".to_owned(),
            ));
        }
        result = drive(side, history, paged) => result,
    };
    if result.is_err() {
        actor.abort();
        let _ = actor.await;
    } else {
        actor.await.map_err(|error| format!("actor: {error}"))?;
    }
    result
}

/// Returns the tables once the history settled, and after every retained
/// route that did not come back expired.
async fn drive(mut side: Side, history: &History, paged: bool) -> Result<[Outcome; 2], String> {
    side.settle().await?;
    for (event, gap) in &history.events {
        side.apply(event).await;
        match *gap {
            _ if !paged => side.settle().await?,
            Gap::Turns(turns) => {
                for _ in 0..turns {
                    side.between().await;
                    tokio::task::yield_now().await;
                }
            }
            Gap::Idle(milliseconds) => {
                side.between().await;
                tokio::time::sleep(Duration::from_millis(milliseconds)).await;
            }
        }
    }
    let last = TURN.get();
    side.settle().await?;
    if paged {
        let waits = WAITS.take();
        MEETINGS.with_borrow_mut(|coverage| {
            coverage.settled = coverage.settled.max((TURN.get() - last, history.seed));
            for &(turns, ahead) in &waits {
                coverage.longest = coverage.longest.max((turns, ahead, history.seed));
            }
        });
        // Each message ahead takes at most the four chunks of a table, in
        // turns with a build. A build that falls behind counts 64 turns first.
        let limit = |ahead: usize| 64 + 8 * (u32::try_from(ahead).unwrap() + 1);
        if let Some(late) = waits.iter().find(|(turns, ahead)| *turns > limit(*ahead)) {
            return Err(format!("a small update waited too long: {late:?}"));
        }
    }
    let settled = side.outcome().await?;
    tokio::time::sleep(Duration::from_secs(2_000)).await;
    side.settle().await?;
    let expired = side.outcome().await?;
    Ok([settled, expired])
}

async fn check(history: &History) -> Result<(), String> {
    let reference = run(history, false)
        .await
        .map_err(|what| format!("in one turn: {what}"))?;
    let paged = run(history, true).await?;
    if history.limited && reference[0].held[LIMITED].len() > LIMIT {
        MEETINGS.with_borrow_mut(|coverage| coverage.capped += 1);
    }
    for (index, when) in ["settled", "expired"].into_iter().enumerate() {
        paged[index]
            .compare(&reference[index], history.limited)
            .map_err(|what| format!("{when}: {what}"))?;
    }
    Ok(())
}

/// Drop events while the history still fails in the same way.
async fn shrink(mut history: History, mut what: String) -> (History, String) {
    let kind = |what: &str| {
        let words = what.split(' ').take(6);
        words
            .filter(|word| !word.contains(char::is_numeric))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let mut chunk = history.events.len() / 2;
    while chunk > 0 {
        let mut at = 0;
        while at < history.events.len() {
            let mut fewer = history.clone();
            let end = (at + chunk).min(fewer.events.len());
            fewer.events.drain(at..end);
            match check(&fewer).await {
                Err(still) if kind(&still) == kind(&what) => (history, what) = (fewer, still),
                _ => at += chunk,
            }
        }
        chunk /= 2;
    }
    (history, what)
}

#[tokio::test(start_paused = true)]
async fn random_histories_end_as_if_every_table_went_out_in_one_turn() {
    let range = std::env::var("RUSTBGPD_PAGED_JOBS_SEEDS").ok();
    let seeds: Vec<u64> = range.as_ref().map_or(SEEDS.to_vec(), |range| {
        let (first, end) = range.split_once("..").expect("first..end");
        (first.parse().unwrap()..end.parse().unwrap()).collect()
    });
    let shrinks = std::env::var("RUSTBGPD_PAGED_JOBS_SHRINK").is_ok();
    let mut failures = Vec::new();
    for seed in seeds {
        let history = history(seed);
        if let Err(what) = check(&history).await {
            eprintln!("seed {seed}: {what}");
            if shrinks && failures.len() < 3 {
                let (history, what) = shrink(history, what).await;
                eprintln!("seed {seed} shrunk: {what}\n{history:?}");
            }
            failures.push(seed);
        }
        MEETINGS.with_borrow_mut(|coverage| {
            let met = std::mem::take(&mut coverage.met);
            for (total, met) in coverage.histories.iter_mut().zip(met) {
                for (total, met) in total.iter_mut().zip(met) {
                    *total += usize::from(met);
                }
            }
        });
    }
    let coverage = MEETINGS.take();
    for first in 0..JOBS.len() {
        for second in first + 1..JOBS.len() {
            let histories = coverage.histories[first][second];
            let pair = [JOBS[first], JOBS[second]];
            eprintln!(
                "{pair:?}: {histories} histories, {} turns",
                coverage.turns[first][second]
            );
            if APART.contains(&(first, second)) {
                assert_eq!(histories, 0, "{pair:?} share a slot or a fence");
            } else {
                assert!(range.is_some() || histories > 0, "{pair:?} never met");
            }
        }
    }
    eprintln!("{} histories ended at the limit", coverage.capped);
    assert!(range.is_some() || coverage.capped > 0);
    eprintln!(
        "amid two jobs: {} End-of-RIB, {} small updates; longest wait (turns without a \
         departure, messages ahead, seed) {:?}; longest settle {:?}; {} unknown withdrawals",
        coverage.markers, coverage.probes, coverage.longest, coverage.settled, coverage.unknown
    );
    assert!(failures.is_empty(), "failing seeds {failures:?}");
}
