//! Random startup holds on two families, through the real actor one poll at
//! a time. Neighbors are route sources, waiters and clients at once. They
//! come, go, resend, change their families and policies, and the two holds
//! start, stop, start again and end in any order.
//!
//! A model of each family's hold says when its routes and its End-of-RIB may
//! go out. The expected tables come from a new manager without a hold that is
//! given only the final state.

mod late_clients;
mod late_flaps;
mod live_family;
mod record_in_use;
mod restarting_source;
mod returning_client;

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::super::bmp::read_monitored;
use super::super::outbound_prefix_limits::limit_config;
use super::super::update_groups::{community_chain, deny_statement};
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
use rustbgpd_bmp::BmpEvent;
use rustbgpd_policy::PolicyChain;

type Family = (Afi, Safi);
type Table = BTreeMap<Prefix, Vec<String>>;
type Input = BTreeMap<u8, BTreeMap<(Prefix, u32), Route>>;

/// Neighbors 1 to 6 are clients too; 7 and 8 only send.
const CLIENTS: u8 = 6;
const PEERS: u8 = 8;
const LOCAL: u8 = 0;
const KEYS: usize = 14 * 16;
const CONTROL_ASN: u32 = 64_999;
/// Room for all that BMP is told in one history.
const BMP_EVENTS: usize = 1 << 16;
const BOTH: [Family; 2] = [V4, V6];

fn address(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

fn id(n: u8) -> PeerId {
    if n == LOCAL {
        PeerId::LOCAL
    } else {
        peer_v4(address(n))
    }
}

/// The families a neighbor is awaited for.
fn roster(n: u8) -> &'static [Family] {
    match n {
        1 | 4 | 7 | 8 => &BOTH,
        2 => &BOTH[..1],
        3 => &BOTH[1..],
        _ => &[],
    }
}

fn slot_of(prefix: &Prefix) -> usize {
    usize::from(matches!(prefix, Prefix::V6(_)))
}

fn slot(family: Family) -> usize {
    usize::from(family == V6)
}

/// Nested, sibling and host prefixes of both families.
fn key(index: usize) -> Prefix {
    let (block, at) = (u8::try_from(index / 16).unwrap(), index % 16);
    let v4 = |c, d, len| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, block, c, d), len));
    let v6 = |s: u16, l: u16, len| {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, block.into(), s, 0, 0, 0, l),
            len,
        ))
    };
    match at {
        0 => v4(0, 0, 16),
        1 => v4(0, 0, 20),
        2 => v4(0, 0, 24),
        3 => v4(0, 0, 32),
        4 => v4(1, 0, 24),
        5 => v4(1, 1, 32),
        6 => v4(128, 0, 17),
        7 => v4(255, 255, 32),
        8 => v6(0, 0, 48),
        9 => v6(0, 0, 56),
        10 => v6(0, 0, 64),
        11 => v6(0, 0, 128),
        12 => v6(1, 0, 64),
        13 => v6(1, 1, 128),
        14 => v6(0x8000, 0, 49),
        _ => v6(0xffff, 1, 128),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    EndOfRib,
    Refresh,
    Done,
}

/// The hold of one family, as the messages sent so far leave it.
#[derive(Default)]
struct Hold {
    armed: bool,
    staged: bool,
    released: bool,
    waiters: BTreeMap<u8, Wait>,
    /// The prefixes that had a route when it began, by neighbor. A client that
    /// was behind can hear in the hold that another one went before.
    had: BTreeSet<(u8, Prefix)>,
    /// When the release was asked for, in steps.
    since: u64,
}

impl Hold {
    fn settle(&mut self, clock: u64) {
        let waits = |wait| self.waiters.values().any(|state| *state == wait);
        if !self.armed || self.released || waits(Wait::EndOfRib) {
            return;
        }
        if waits(Wait::Refresh) {
            self.staged = true;
        } else {
            self.released = true;
            self.since = clock;
        }
    }

    /// The prefixes that had a route for client `n` when it began.
    fn kept_for(&self, n: u8) -> BTreeSet<Prefix> {
        let others = self.had.iter().filter(|(source, _)| *source != n);
        others.map(|(_, prefix)| *prefix).collect()
    }

    fn holds_marker(&self) -> bool {
        self.armed && !self.released
    }

    fn holds_rows(&self) -> bool {
        self.holds_marker() && !self.staged
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Plain,
    AddPath,
    PerClientBest,
    Reflected,
}

struct Client {
    n: u8,
    session: u64,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    families: Vec<Family>,
    rows: BTreeMap<(Prefix, u32), String>,
    /// Those that a hold lets go at once.
    exempt: BTreeSet<(Prefix, u32)>,
    kept: returning_client::Kept,
    /// The injected routes that an earlier session may have been sent.
    before: BTreeSet<Prefix>,
    /// Rows from before the last resend that did not come again.
    owed: BTreeSet<(Prefix, u32)>,
    ends: Vec<Family>,
    policy: Option<PolicyChain>,
    parked: bool,
    was_parked: bool,
    joined: u64,
    /// Its policy or limits changed: no exact table is known at End-of-RIB.
    changed: bool,
    /// The most prefixes of each family it may have if it has a limit. A
    /// session that came up around the edit keeps what it was sent before, and
    /// so many messages of that time are still unread.
    most: [usize; 2],
    unread: usize,
    /// Nothing sent before the hold can still arrive.
    quiet_rows: [bool; 2],
    /// The prefixes that the hold keeps.
    held: [BTreeSet<Prefix>; 2],
    quiet_marker: [bool; 2],
    /// Its End-of-RIB waited for the release. A hold that starts and ends at
    /// once does not make a marker already on its way wait.
    waited: [bool; 2],
    /// Refreshes it asked for and may still be answered.
    asked: [usize; 2],
    /// How many messages the actor had applied before the pass over the first
    /// table ended. Later changes may follow the marker
    /// (RFC 4724, section 2), also if a full writer holds the marker back.
    pass_ended_at: [Option<usize>; 2],
    /// The same for the marker of each family, if it is in this unread update.
    /// Without such a pass: before the poll that queued the update.
    queued_at: VecDeque<[usize; 2]>,
    marker_at: [usize; 2],
    messages: usize,
    received: usize,
}

/// Whether a row that a client holds is one of ours.
fn injected(row: &str) -> bool {
    row.starts_with(&PeerId::LOCAL.to_string())
}

impl Client {
    fn new(
        n: u8,
        session: u64,
        rx: mpsc::Receiver<OutboundRouteUpdate>,
        families: &[Family],
    ) -> Self {
        Self {
            n,
            session,
            rx,
            families: families.to_vec(),
            rows: BTreeMap::new(),
            exempt: BTreeSet::new(),
            kept: returning_client::Kept::default(),
            before: BTreeSet::new(),
            owed: BTreeSet::new(),
            ends: Vec::new(),
            policy: None,
            parked: false,
            was_parked: false,
            joined: 0,
            changed: false,
            most: [0; 2],
            unread: 0,
            quiet_rows: [false; 2],
            held: Default::default(),
            quiet_marker: [false; 2],
            waited: [false; 2],
            asked: [0; 2],
            pass_ended_at: [None; 2],
            queued_at: VecDeque::new(),
            marker_at: [0; 2],
            messages: 0,
            received: 0,
        }
    }

    fn table(&self) -> Table {
        let mut table = Table::new();
        for ((prefix, _), row) in &self.rows {
            table.entry(*prefix).or_default().push(row.clone());
        }
        for rows in table.values_mut() {
            rows.sort();
        }
        table
    }

    /// How many prefixes of each family it was sent and still has.
    fn prefixes(&self) -> [usize; 2] {
        let mut prefixes: Vec<_> = self.rows.keys().map(|key| key.0).collect();
        prefixes.dedup();
        let v6 = (prefixes.iter())
            .filter(|prefix| slot_of(prefix) == 1)
            .count();
        [prefixes.len() - v6, v6]
    }

    /// It has a new limit.
    fn is_limited(&mut self) {
        self.most = self.prefixes();
        self.unread = self.rx.len();
    }

    /// It registers while `holds` are as they are.
    fn joins_in(&mut self, holds: &[Hold; 2]) {
        for (slot, hold) in holds.iter().enumerate() {
            self.quiet_rows[slot] = hold.holds_rows();
            self.held[slot] = hold.kept_for(self.n);
            self.quiet_marker[slot] = hold.holds_marker();
            self.waited[slot] = hold.holds_marker();
        }
    }

    /// The families whose marker came with this read.
    fn read(&mut self, context: &str) -> Vec<Family> {
        let mut ends = Vec::new();
        while let Ok(update) = self.rx.try_recv() {
            self.messages += 1;
            let queued_at = self.queued_at.pop_front().unwrap_or_default();
            for end in &update.end_of_rib {
                self.marker_at[slot(*end)] = queued_at[slot(*end)];
            }
            if setting("HOLD_TRACE", 0) != 0 && context != "reference" {
                let announced: Vec<_> = update.announce.iter().map(|row| row.prefix).collect();
                eprintln!(
                    "   to {}: {announced:?} withdraw {} ends {:?}",
                    self.n,
                    update.unicast_withdrawals().count(),
                    update.end_of_rib
                );
            }
            for key in update.unicast_withdrawals() {
                let stale = self.kept.stale.remove(key);
                let stale = stale.filter(|_| !self.kept.injected.contains(key));
                let old = self.rows.remove(key).or(stale.map(|(row, _)| row));
                self.owed.remove(key);
                self.exempt.remove(key);
                // A held route stays until the release, unless we injected it.
                // A session can also withdraw, once each, the injected routes
                // of the one before it, which the client may have kept over
                // our restart. Outside a hold, a client that is sent its whole
                // table again may get withdrawals of routes that it does not
                // have.
                assert!(
                    !self.quiet_rows[slot_of(&key.0)]
                        || !self.held[slot_of(&key.0)].contains(&key.0)
                        || old.map_or_else(|| self.before.remove(&key.0), |row| injected(&row)),
                    "{context}: client {} got a withdrawal of {key:?} while its family is held",
                    self.n
                );
            }
            for (index, row) in update.announce.iter().enumerate() {
                if !update.announces(index) {
                    continue;
                }
                assert_ne!(row.peer, id(self.n), "{context}: own route came back");
                let key = (row.prefix, row.path_id);
                let body = format!(
                    "{} {} {:?}",
                    row.peer,
                    row.next_hop,
                    row.attributes.to_vec()
                );
                // A hold that had begun to release can wait again. A client
                // may then get a route again that it already has.
                assert!(
                    !self.quiet_rows[slot_of(&row.prefix)]
                        || crate::manager::helpers::unicast_deferral_exempt(row)
                        || self.rows.get(&key) == Some(&body),
                    "{context}: client {} got {:?} while its family is held",
                    self.n,
                    row.prefix
                );
                self.received += 1;
                self.owed.remove(&key);
                self.kept.stale.remove(&key);
                if row.peer == id(LOCAL) {
                    self.kept.injected.insert(key);
                }
                if crate::manager::helpers::unicast_deferral_exempt(row) {
                    self.exempt.insert(key);
                } else {
                    self.exempt.remove(&key);
                }
                self.rows.insert(key, body);
            }
            for end in &update.end_of_rib {
                assert!(
                    !self.quiet_marker[slot(*end)],
                    "{context}: client {} got End-of-RIB {end:?} in the hold",
                    self.n
                );
                let gone = |key: &(Prefix, u32)| BOTH[slot_of(&key.0)] == *end;
                self.kept.stale.retain(|key, _| !gone(key));
                // The answer to a refresh request ends with a marker too.
                if self.ends.contains(end) && self.asked[slot(*end)] > 0 {
                    self.asked[slot(*end)] -= 1;
                    continue;
                }
                assert!(
                    !self.ends.contains(end) && self.families.contains(end),
                    "{context}: client {}: stray End-of-RIB {end:?}",
                    self.n
                );
                self.ends.push(*end);
                ends.push(*end);
            }
            if self.unread > 0 {
                self.unread -= 1;
                self.most = self.prefixes();
            }
        }
        ends
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each option of a history is on or off"
)]
#[derive(Clone, Copy, Debug)]
struct Shape {
    kinds: [Kind; 3],
    reflector: bool,
    local: bool,
    limits: bool,
    failback: bool,
    source_wait: bool,
    threshold: usize,
    build: usize,
    page: usize,
    /// Clients act on route-server control communities, and some rows have them.
    control: bool,
    /// Route-server control communities, OTC, a client that cannot carry some
    /// routes, and policies that deny some.
    blackholes: bool,
    rs: bool,
    otc: bool,
    reject: bool,
    deny: bool,
    /// The neighbor whose session ended and left its routes long-lived stale.
    stale: Option<u8>,
    /// Only neighbor 8 is awaited.
    late_hold: bool,
    /// BMP is told each change of the Loc-RIB.
    monitored: bool,
    /// Rows per page of a restart or of a lost table, or `None` to take each table in one turn
    /// and select all of it again.
    restart_page: Option<usize>,
    /// Rows from which a client's first table waits for a quiet turn. With a
    /// large value a client connects in the middle of a release.
    defer: usize,
}

/// An export policy that tags with `tag` and denies what `bits` choose.
fn denying(tag: u32, bits: usize) -> PolicyChain {
    let mut chain = community_chain(tag);
    let permit = chain.policies[0].policy.entries[0].clone();
    let mut entries = Vec::new();
    for at in 0..14 {
        // One block in three goes whole, one host or network of each other.
        let mut deny = permit.clone();
        deny.action = rustbgpd_policy::PolicyAction::Deny;
        deny.modifications = rustbgpd_policy::RouteModifications::default();
        let pick = bits.wrapping_mul(2 * at + 7) >> 3;
        let index = at * 16 + pick % 16;
        if pick % 5 < 2 {
            let block = at * 16 + 8 * (pick % 2);
            deny.prefix = Some(key(block));
            deny.le = Some(if pick.is_multiple_of(2) { 32 } else { 128 });
        } else {
            deny.prefix = Some(key(index));
        }
        entries.push(deny);
    }
    entries.push(permit);
    chain.policies[0].policy.entries = entries;
    chain
}

impl Shape {
    fn set_page_sizes(&self, manager: &mut RibManager) {
        manager.initial_dump_defer_min_routes = self.defer;
        manager.first_group_build_min_routes = self.build;
        manager.initial_member_replays.min_routes = Some(self.threshold);
        TEST_PAGE_ROWS.set(self.page);
        if let Some(rows) = self.restart_page {
            manager.retention_page_rows = rows;
        } else {
            manager.full_restart_entry = true;
        }
    }

    fn roster(&self, n: u8) -> &'static [Family] {
        match (self.late_hold, n) {
            (false, _) => roster(n),
            (true, 8) => &BOTH,
            (true, _) => &[],
        }
    }

    fn kind(&self, n: u8) -> Kind {
        self.kinds[usize::from(n % 3)]
    }
}

struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// What a history has besides the usual changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Extra {
    Nothing,
    /// Injected routes that change all the time.
    Injected,
    /// Some policies deny routes.
    Denials,
    /// Planted fault: each marker comes before the routes that changed since
    /// the client joined.
    EarlyMarker,
}

struct World {
    actor: Pin<Box<dyn Future<Output = RibManager>>>,
    tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    shape: Shape,
    bmp: Option<mpsc::Receiver<BmpEvent>>,
    monitored: BTreeMap<Prefix, String>,
    clients: Vec<Client>,
    /// What a neighbor sent before its last restart and not again since.
    stale: BTreeMap<u8, BTreeSet<(Prefix, u32)>>,
    /// The families of the neighbors that are restarting.
    restarting: BTreeMap<u8, Vec<Family>>,
    /// When the restart time of those that are away ends.
    restart_ends: BTreeMap<u8, tokio::time::Instant>,
    /// The neighbors whose restart time ended before they were back.
    restarts_ended: Vec<u8>,
    /// Prefixes whose routes left with a restart time that the actor may not
    /// have handled yet: its timers have no place in the message order.
    expiring: BTreeSet<Prefix>,
    /// What the clients that are away still have.
    away: BTreeMap<u8, returning_client::Kept>,
    /// How many of the keys are in use.
    keys: usize,
    /// The sessions of the neighbors that only send.
    senders: BTreeMap<u8, u64>,
    input: Input,
    holds: [Hold; 2],
    deleted: BTreeSet<u8>,
    /// When each key last changed, in steps.
    touched: BTreeMap<Prefix, u64>,
    /// Which message last changed each key, if a plain UPDATE did.
    changed_by: BTreeMap<Prefix, usize>,
    /// Messages sent, and those before the actor last had nothing left to do.
    sent: usize,
    applied: usize,
    /// A session that `holds` counts already is not up in the actor yet.
    starting: bool,
    clock: u64,
    sessions: u64,
    txn: u64,
    /// Whether each change of `limits` was accepted.
    limits_accepted: Vec<bool>,
    limits: BTreeMap<u8, [Option<u32>; 2]>,
    /// The limits of a change that was sent and whose answer is not read yet.
    next_limits: Option<BTreeMap<u8, [Option<u32>; 2]>>,
    /// The first client that such a change let past its old limit.
    past_old_limit: Option<String>,
    /// Rows of group tables that resyncs read.
    resync_rows: usize,
    started: tokio::time::Instant,
    expired: bool,
    /// Keys a neighbor's open refresh can still remove, by family.
    refreshing: BTreeMap<(u8, usize), Vec<Prefix>>,
    rng: u64,
    context: String,
    seen: Seen,
    trace: bool,
    extra: Extra,
    /// The routes that we injected so far, and those before each client left.
    ours: BTreeSet<Prefix>,
    kept: BTreeMap<u8, BTreeSet<Prefix>>,
    /// Turns without a message after which nothing more is expected.
    quiet: usize,
}

impl Drop for World {
    /// Name the history when a check inside the manager fails.
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("failed in {}, step {}", self.context, self.clock);
        }
    }
}

/// What the histories covered.
#[derive(Debug, Default)]
struct Seen {
    ends: usize,
    stable_rows: usize,
    joins_beside_a_hold: usize,
    joins_beside_injected: usize,
    injected_rows: usize,
    restarted_holds: usize,
    expired: usize,
    reloads: usize,
    limits: usize,
    /// Changes whose routes arrived before the answer was read.
    past_old_limit: usize,
    /// Reads of a client with a limit, per family.
    limited_reads: usize,
    /// The prefixes that BMP knows at the end.
    monitored: usize,
    denials: usize,
    tables: usize,
    rows: usize,
    received: usize,
    undone: usize,
}

fn routes(n: u8, session: u64, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) -> RibUpdate {
    let mut message = update(address(n), announced);
    let RibUpdate::RoutesReceived {
        session_id,
        withdrawn: gone,
        ..
    } = &mut message
    else {
        unreachable!()
    };
    *session_id = session;
    *gone = withdrawn;
    message
}

fn registration(
    n: u8,
    session_id: u64,
    out: mpsc::Sender<OutboundRouteUpdate>,
    shape: Shape,
    families: &[Family],
    policy: Option<PolicyChain>,
    helper: bool,
) -> Vec<RibUpdate> {
    let context = RibUpdate::SetPeerGracefulRestartContext {
        peer: id(n),
        session_id,
        peer_restart_state: false,
        peer_gr_helper: helper,
        peer_restart_time: 120,
        peer_gr_families: preserved(families.to_vec()),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    };
    let mut up = registration_with_sender(id(n), session_id, out);
    let RibUpdate::PeerUp {
        peer_asn,
        peer_router_id,
        sendable_families,
        export_policy,
        is_ebgp,
        route_reflector_client,
        orr_vantage,
        per_client_best,
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = 64_600 + u32::from(n);
    *peer_router_id = address(n);
    *sendable_families = families.to_vec();
    *export_policy = policy;
    if shape.reflector {
        *is_ebgp = false;
        *route_reflector_client = true;
        *peer_asn = 65_000;
    }
    match shape.kind(n) {
        Kind::Plain => {}
        Kind::AddPath => {
            *add_path_send_families = families.iter().map(|&family| (family, 2)).collect();
        }
        Kind::PerClientBest => *per_client_best = !shape.reflector,
        Kind::Reflected => {
            let vantage = IpAddr::V4(Ipv4Addr::new(198, 51, 100, n));
            *orr_vantage = shape.reflector.then_some(vantage);
        }
    }
    let mut messages = vec![context];
    if shape.control {
        messages.push(RibUpdate::SetPeerRsControl {
            peer: id(n),
            session_id,
            rs_control_asn: Some(CONTROL_ASN),
        });
    }
    if shape.rs && n != 4 {
        messages.push(RibUpdate::SetPeerRsControl {
            peer: id(n),
            session_id,
            rs_control_asn: Some(65_000),
        });
    }
    if shape.otc && n != 6 {
        messages.push(RibUpdate::SetPeerExportContext {
            peer: id(n),
            session_id,
            local_role: Some(rustbgpd_wire::BgpRole::Peer),
        });
    }
    if shape.reject && n == 1 {
        let encoder = super::super::exportability::MockExactExportEncoder::accepting(1);
        let rejected = (0..KEYS).filter(|at| at % 7 == 3);
        encoder.set_profile(
            1,
            rejected.flat_map(|at| (0..3).map(move |id| ExactExportKey::Unicast(key(at), id))),
        );
        messages.push(RibUpdate::SetPeerExportEncoder {
            peer: id(n),
            session_id,
            encoder,
        });
    }
    messages.push(up);
    messages
}

fn new_manager(rx: mpsc::Receiver<RibUpdate>, shape: Shape) -> RibManager {
    let cluster = shape.reflector.then_some(Ipv4Addr::new(192, 0, 2, 250));
    RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new())
}

fn inject(route: Route) -> RibUpdate {
    let (reply, _) = oneshot::channel();
    RibUpdate::InjectRoute { route, reply }
}

type Wanted = (u8, Vec<Family>, Option<PolicyChain>);

/// The tables of `clients` in a new manager that never held anything.
/// The session of `n` ends, and its routes stay as long-lived stale ones.
fn long_lived_stale(n: u8, session: u64) -> RibUpdate {
    let mut down = gr_with_llgr(id(n), 0, BOTH.to_vec(), BOTH.to_vec(), 1_000_000);
    if let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut down {
        *session_id = session;
    }
    down
}

fn reference(input: &Input, shape: Shape, clients: &[Wanted]) -> Vec<Table> {
    let (_, clients) = reference_manager(input, shape, clients, None);
    clients.iter().map(Client::table).collect()
}

fn reference_manager(
    input: &Input,
    shape: Shape,
    clients: &[Wanted],
    bmp: Option<mpsc::Sender<BmpEvent>>,
) -> (RibManager, Vec<Client>) {
    let page = TEST_PAGE_ROWS.replace(crate::loc_rib::REGISTRATION_PAGE_SIZE);
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = new_manager(rx, shape);
    if let Some(bmp) = bmp {
        manager = manager.with_bmp_tx(bmp);
    }
    manager.first_group_build_min_routes = usize::MAX;
    manager.initial_dump_defer_min_routes = usize::MAX;
    let mut out = Vec::new();
    for (n, families, policy) in clients {
        let (tx, rx) = mpsc::channel(1 << 12);
        for message in registration(*n, 1, tx, shape, families, policy.clone(), false) {
            manager.handle_update(message);
        }
        out.push(Client::new(*n, 1, rx, families));
    }
    for (&n, rows) in input {
        if n == LOCAL {
            for row in rows.values() {
                manager.handle_update(inject(row.clone()));
            }
            continue;
        }
        if rows.is_empty() {
            continue;
        }
        if !clients.iter().any(|client| client.0 == n) {
            let (tx, _rx) = mpsc::channel(1);
            for message in registration(n, 1, tx, shape, &[], None, false) {
                manager.handle_update(message);
            }
        }
        let rows: Vec<_> = rows.values().cloned().collect();
        for chunk in rows.chunks(64) {
            manager.handle_update(routes(n, 1, chunk.to_vec(), vec![]));
            drain_route_chunks(&mut manager);
        }
    }
    if let Some(n) = shape.stale {
        manager.handle_update(long_lived_stale(n, 1));
        drain_source_departure(&mut manager);
    }
    TEST_PAGE_ROWS.set(page);
    for client in &mut out {
        client.read("reference");
    }
    (manager, out)
}

impl World {
    /// `record_limit` caps one client's record of sent routes, in bytes.
    /// `controls` adds what the last five fields of [`Shape`] say.
    fn new(seed: u64, record_limit: Option<usize>, controls: bool) -> Self {
        Self::shaped(seed, record_limit, |shape, _| {
            shape.blackholes = controls;
            shape.rs = controls && seed.is_multiple_of(3) && !shape.reflector;
            shape.otc = controls && seed % 5 == 1 && !shape.reflector;
            shape.reject = controls && seed % 7 == 2;
            shape.deny = controls && seed % 4 != 3;
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one manager with every choice of the seed"
    )]
    fn shaped(
        seed: u64,
        record_limit: Option<usize>,
        adjust: impl FnOnce(&mut Shape, &mut dyn FnMut(usize) -> usize),
    ) -> Self {
        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5bd1_e995;
        let mut pick = |bound: usize| {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(rng >> 33).unwrap() % bound
        };
        let kinds = [
            Kind::Plain,
            Kind::Plain,
            Kind::Plain,
            Kind::AddPath,
            Kind::PerClientBest,
            Kind::Reflected,
        ];
        let mut shape = Shape {
            kinds: [Kind::Plain, kinds[pick(6)], kinds[pick(6)]],
            reflector: pick(4) == 0,
            local: pick(4) == 0,
            limits: pick(4) == 0,
            failback: pick(2) == 0,
            source_wait: pick(3) == 0,
            threshold: [1, 1, 40][pick(3)],
            build: [1, 1, 60, usize::MAX][pick(4)],
            page: 2 + pick(16),
            control: false,
            blackholes: false,
            rs: false,
            otc: false,
            reject: false,
            deny: false,
            stale: None,
            late_hold: false,
            monitored: false,
            restart_page: Some(crate::manager::ROUTES_RECEIVED_CHUNK_SIZE),
            defer: 0,
        };
        adjust(&mut shape, &mut pick);
        let (tx, rx) = mpsc::channel(8);
        let waiters: Vec<_> = (1..=PEERS)
            .filter(|n| !shape.roster(*n).is_empty())
            .map(|n| SelectionDeferralWaiterConfig {
                peer: id(n).into(),
                families: shape.roster(n).to_vec(),
            })
            .collect();
        let limit = Duration::from_mins(2);
        let mut manager = new_manager(rx, shape).with_selection_deferral(SelectionDeferralConfig {
            timeout: limit,
            waiters: waiters.clone(),
        });
        if shape.source_wait {
            let start = tokio::time::Instant::now();
            manager = manager.with_eor_source_wait(waiters, start, start + limit);
        }
        let mut bmp = None;
        if shape.monitored {
            let (tx, rx) = mpsc::channel(BMP_EVENTS);
            manager = manager.with_bmp_tx(tx);
            bmp = Some(rx);
        }
        shape.set_page_sizes(&mut manager);
        if let Some(bytes) = record_limit {
            manager.pending_group_admitted.set_test_peer_limit(bytes);
        }
        restarting_source::forget_passes();
        manager.actor_turn_check = Some(restarting_source::check_turn);
        let metrics = manager.metrics.clone();
        Self {
            actor: Box::pin(manager.run_actor()),
            tx,
            metrics,
            shape,
            bmp,
            monitored: BTreeMap::new(),
            clients: Vec::new(),
            stale: BTreeMap::new(),
            restarting: BTreeMap::new(),
            restart_ends: BTreeMap::new(),
            restarts_ended: Vec::new(),
            expiring: BTreeSet::new(),
            away: BTreeMap::new(),
            keys: KEYS,
            senders: BTreeMap::new(),
            input: Input::new(),
            holds: Default::default(),
            deleted: BTreeSet::new(),
            touched: BTreeMap::new(),
            changed_by: BTreeMap::new(),
            sent: 0,
            applied: 0,
            starting: false,
            clock: 1,
            sessions: 0,
            txn: 0,
            limits: BTreeMap::new(),
            next_limits: None,
            past_old_limit: None,
            limits_accepted: Vec::new(),
            resync_rows: 0,
            started: tokio::time::Instant::now(),
            expired: false,
            refreshing: BTreeMap::new(),
            rng,
            context: format!("seed={seed} {shape:?}"),
            seen: Seen::default(),
            trace: setting("HOLD_TRACE", 0) != 0,
            extra: Extra::Nothing,
            ours: BTreeSet::new(),
            kept: BTreeMap::new(),
            quiet: 400,
        }
    }

    fn next(&mut self, bound: usize) -> usize {
        self.rng = self
            .rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.rng >> 33).unwrap() % bound
    }

    fn log(&self, what: impl FnOnce() -> String) {
        if self.trace {
            eprintln!("{} {}", self.clock, what());
        }
    }

    async fn send(&mut self, message: RibUpdate) {
        let up = matches!(message, RibUpdate::PeerUp { .. });
        let mut message = Some(message);
        for _ in 0..100_000 {
            match self.tx.try_send(message.take().unwrap()) {
                Ok(()) => {
                    self.sent += 1;
                    self.starting &= !up;
                    return;
                }
                Err(mpsc::error::TrySendError::Full(back)) => message = Some(back),
                Err(error) => panic!("{}: {error}", self.context),
            }
            self.poll().await;
        }
        panic!("{}: the actor stopped reading", self.context);
    }

    /// One actor poll, then every client that reads does. `true` if the actor
    /// did not ask for another turn: it waits for a message or a timer.
    async fn poll(&mut self) -> bool {
        restarting_source::SENT.set(self.sent);
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        let actor = &mut self.actor;
        let (ended, work) = poll_fn(|_| {
            let mut context = Context::from_waker(&waker);
            Poll::Ready(super::super::grouped_move_work::measured(|| {
                actor.as_mut().poll(&mut context).is_ready()
            }))
        })
        .await;
        assert!(!ended, "{}: the actor ended", self.context);
        self.resync_rows += work.total("resync table rows");
        tokio::task::yield_now().await;
        restarting_source::PASS_ENDED.with_borrow(|ended| {
            for client in &mut self.clients {
                let now = BOTH.map(|family| ended.get(&(id(client.n), family)).copied());
                // The marker of a pass that is gone went out in this poll.
                let ended = std::mem::replace(&mut client.pass_ended_at, now);
                let queued_at =
                    std::array::from_fn(|slot| now[slot].or(ended[slot]).unwrap_or(self.applied));
                client.queued_at.resize(client.rx.len(), queued_at);
            }
        });
        let idle = !flag.0.load(Ordering::Relaxed);
        self.read();
        if idle && self.tx.capacity() == self.tx.max_capacity() {
            self.applied = self.sent;
            self.expiring.clear();
            // A hold starts with the session. One that takes over withdraws
            // what the last one sent, right before the hold starts.
            let started = !self.starting;
            let clients = self.clients.iter_mut();
            for client in clients.filter(|client| started && !client.parked) {
                for (slot, hold) in self.holds.iter().enumerate() {
                    if hold.holds_rows() && !client.quiet_rows[slot] {
                        client.quiet_rows[slot] = true;
                        client.held[slot] = hold.kept_for(client.n);
                    }
                    client.quiet_marker[slot] |= hold.holds_marker();
                    client.waited[slot] |= hold.holds_marker();
                }
            }
        }
        idle
    }

    /// Call before the message that can end a hold is sent.
    fn settle_holds(&mut self) {
        for (slot, hold) in self.holds.iter_mut().enumerate() {
            hold.settle(self.clock);
            for client in &mut self.clients {
                client.quiet_rows[slot] &= hold.holds_rows();
                client.quiet_marker[slot] &= hold.holds_marker();
            }
        }
        self.log(|| {
            let holds = self.holds.iter();
            let holds: Vec<_> = holds
                .map(|hold| (hold.armed, hold.staged, hold.released, &hold.waiters))
                .collect();
            format!("holds {holds:?}")
        });
    }

    fn session_up(&mut self, n: u8, families: &[Family], failback: bool) {
        self.starting = !failback;
        if self.deleted.contains(&n) {
            return;
        }
        for &family in self.shape.roster(n) {
            let hold = &mut self.holds[slot(family)];
            if hold.released {
                continue;
            }
            let wait = if !families.contains(&family) {
                Wait::Done
            } else if failback {
                Wait::Refresh
            } else {
                Wait::EndOfRib
            };
            let restarts = wait == Wait::EndOfRib && std::mem::take(&mut hold.staged);
            if !std::mem::replace(&mut hold.armed, true) || restarts {
                for (&source, rows) in &self.input {
                    hold.had.extend(rows.keys().map(|key| (source, key.0)));
                }
            }
            if restarts {
                self.seen.restarted_holds += 1;
            }
            hold.waiters.insert(n, wait);
        }
    }

    fn read(&mut self) {
        for at in 0..self.clients.len() {
            if self.clients[at].parked {
                continue;
            }
            let ends = self.clients[at].read(&self.context);
            self.check_limits(at);
            let client = &self.clients[at];
            if ends.is_empty() || client.changed {
                continue;
            }
            // The table of the live family brings the other one's injected
            // routes that the hold lets pass. No route is from before the hold,
            // and no control community or OTC keeps one from a client.
            if self.extra == Extra::Injected
                && self.seen.restarted_holds == 0
                && !self.shape.blackholes
            {
                for (&(prefix, _), row) in self.input.get(&LOCAL).into_iter().flatten() {
                    let hold = &self.holds[slot_of(&prefix)];
                    let family = BOTH[slot_of(&prefix)];
                    if !hold.holds_rows()
                        || !client.families.contains(&family)
                        || !crate::manager::helpers::unicast_deferral_exempt(row)
                        || self.touched[&prefix] >= client.joined
                    {
                        continue;
                    }
                    assert!(
                        client.rows.keys().any(|key| key.0 == prefix),
                        "{}: client {} has no {prefix:?} at End-of-RIB {ends:?}, step {}",
                        self.context,
                        client.n,
                        self.clock
                    );
                    self.seen.injected_rows += 1;
                }
            }
            // A key that nothing changed since the client joined, or since its
            // family's release was asked for, must be right at the marker. So
            // must one whose last change was applied before the pass over the
            // table ended, or before the marker was queued if it had none.
            let expected = reference(
                &self.input,
                self.shape,
                &[(client.n, client.families.clone(), client.policy.clone())],
            )
            .remove(0);
            let mut got = client.table();
            // Changed since it joined, and before the pass or marker above.
            let before_marker = |prefix: &Prefix| {
                let changed_by = self.changed_by.get(prefix);
                changed_by.is_some_and(|at| *at <= client.marker_at[slot_of(prefix)])
            };
            if self.extra == Extra::EarlyMarker {
                got.retain(|prefix, _| {
                    let changed = self.touched.get(prefix);
                    changed.is_none_or(|at| *at < client.joined) || !before_marker(prefix)
                });
            }
            let stable = |prefix: &&Prefix| {
                let hold = &self.holds[slot_of(prefix)];
                let since = if client.was_parked || !client.waited[slot_of(prefix)] {
                    client.joined
                } else {
                    client.joined.max(hold.since)
                };
                let refreshing = self.refreshing.keys().any(|key| key.1 == slot_of(prefix));
                ends.iter().any(|end| slot(*end) == slot_of(prefix))
                    && !hold.holds_rows()
                    && !refreshing
                    && !self.expiring.contains(*prefix)
                    && (self.touched.get(prefix).is_none_or(|at| *at < since)
                        || before_marker(prefix))
            };
            for prefix in expected.keys().chain(got.keys()).filter(stable) {
                assert_eq!(
                    got.get(prefix),
                    expected.get(prefix),
                    "{}: client {} at End-of-RIB {ends:?}, {prefix:?}, step {}",
                    self.context,
                    client.n,
                    self.clock
                );
                self.seen.stable_rows += 1;
            }
            self.seen.ends += 1;
        }
    }

    /// `prefix` changes with a message that is not sent yet.
    fn touch(&mut self, prefix: Prefix) {
        self.touched.insert(prefix, self.clock);
        self.changed_by.remove(&prefix);
    }

    /// The UPDATE just sent changed `prefixes`.
    fn sent_changes(&mut self, prefixes: impl IntoIterator<Item = Prefix>) {
        let at = self.sent;
        self.changed_by
            .extend(prefixes.into_iter().map(|prefix| (prefix, at)));
    }

    fn session(&self, n: u8) -> Option<u64> {
        let client = self.clients.iter().find(|client| client.n == n);
        client
            .map(|client| client.session)
            .or_else(|| self.senders.get(&n).copied())
    }

    fn row(&mut self, n: u8, prefix: Prefix) -> Route {
        let mut row = match prefix {
            Prefix::V4(prefix) => make_route(prefix, address(n)),
            Prefix::V6(prefix) => make_v6_route(prefix, address(n).to_ipv6_mapped()),
        };
        set_peer(&mut row, id(n));
        let pref = 50 + 10 * u32::try_from(self.next(12)).unwrap();
        let tag = 0x0001_0000 + u32::try_from(self.next(4)).unwrap();
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(pref),
            PathAttribute::Communities(vec![tag]),
        ];
        if self.shape.control && self.next(2) == 0 {
            // Withhold the row from every client or one, or none.
            let to = [0, 1 + self.next(CLIENTS.into())][self.next(2)];
            let to = if to == 0 {
                0
            } else {
                64_600 + u32::try_from(to).unwrap()
            };
            attributes.push(PathAttribute::LargeCommunities(vec![
                rustbgpd_wire::LargeCommunity::new(CONTROL_ASN, 0, to),
            ]));
        }
        row.attributes = AttrSet::new(attributes);
        if n == LOCAL {
            row.origin_type = crate::route::RouteOrigin::Local;
            if (self.shape.blackholes && self.next(4) != 0)
                || (self.extra == Extra::Injected && self.next(2) == 0)
            {
                let tags = vec![tag, rustbgpd_wire::COMMUNITY_BLACKHOLE];
                let mut attributes = row.attributes.to_vec();
                attributes[3] = PathAttribute::Communities(tags);
                row.attributes = AttrSet::new(attributes);
            }
        } else {
            row.path_id = u32::try_from(self.next(2)).unwrap();
        }
        let mut attributes = row.attributes.to_vec();
        if self.shape.rs {
            attributes[1] = PathAttribute::AsPath(AsPath {
                segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![
                    64_600 + u32::from(n),
                ])],
            });
            let large = |f, at| rustbgpd_wire::LargeCommunity::new(65_000, f, at);
            let target = 64_600 + 1 + u32::try_from(self.next(6)).unwrap();
            let list = match self.next(6) {
                0 => vec![large(0, target)],
                1 => vec![large(0, 0)],
                2 => vec![large(0, 0), large(1, target)],
                3 => vec![large(101, target)],
                _ => vec![],
            };
            if !list.is_empty() {
                attributes.push(PathAttribute::LargeCommunities(list));
            }
        }
        if self.shape.otc && self.next(3) == 0 {
            attributes.push(PathAttribute::OnlyToCustomer(64_999));
        }
        row.attributes = AttrSet::new(attributes);
        if n == LOCAL && crate::manager::helpers::unicast_deferral_exempt(&row) {
            self.ours.insert(prefix);
        }
        row
    }

    async fn announce(&mut self, n: u8, count: usize) {
        let Some(session) = self.session(n) else {
            return;
        };
        let families = self
            .clients
            .iter()
            .find(|client| client.n == n)
            .map_or(BOTH.to_vec(), |client| client.families.clone());
        self.clock += 1;
        let mut announced: Vec<Route> = Vec::new();
        for _ in 0..count {
            let prefix = key(self.next(self.keys));
            let row = self.row(n, prefix);
            let known = |other: &Route| (other.prefix, other.path_id) == (prefix, row.path_id);
            if announced.iter().any(known) || !families.contains(&BOTH[slot_of(&prefix)]) {
                continue;
            }
            self.touch(prefix);
            self.input
                .entry(n)
                .or_default()
                .insert((prefix, row.path_id), row.clone());
            self.fresh(n, (prefix, row.path_id));
            announced.push(row);
        }
        self.log(|| format!("{n} announces {}", announced.len()));
        let changed: Vec<_> = announced.iter().map(|row| row.prefix).collect();
        self.send(routes(n, session, announced, vec![])).await;
        self.sent_changes(changed);
    }

    fn take_rows(&mut self, n: u8, count: usize) -> Vec<(Prefix, u32)> {
        let mut gone = Vec::new();
        for _ in 0..count {
            let held = self.input.get(&n).map_or(0, BTreeMap::len);
            if held == 0 {
                break;
            }
            let at = self.next(held);
            let rows = self.input.get_mut(&n).unwrap();
            let key = *rows.keys().nth(at).unwrap();
            rows.remove(&key);
            self.fresh(n, key);
            self.touch(key.0);
            gone.push(key);
        }
        gone
    }

    async fn withdraw(&mut self, n: u8, count: usize) {
        let Some(session) = self.session(n) else {
            return;
        };
        self.clock += 1;
        let gone = self.take_rows(n, count);
        self.log(|| format!("{n} withdraws {}", gone.len()));
        let changed: Vec<_> = gone.iter().map(|key| key.0).collect();
        self.send(routes(n, session, vec![], gone)).await;
        self.sent_changes(changed);
    }

    async fn local(&mut self) {
        self.clock += 1;
        if self.next(3) == 0 {
            let gone = self.take_rows(LOCAL, 3);
            self.delete_injected(gone).await;
            return;
        }
        let prefix = key(self.next(self.keys));
        let row = self.row(LOCAL, prefix);
        self.touch(prefix);
        let rows = self.input.entry(LOCAL).or_default();
        rows.insert((prefix, 0), row.clone());
        self.log(|| format!("local {prefix:?}"));
        self.send(inject(row)).await;
    }

    async fn delete_injected(&mut self, gone: Vec<(Prefix, u32)>) {
        for (prefix, path_id) in gone {
            let (reply, _) = oneshot::channel();
            self.send(RibUpdate::WithdrawInjected {
                prefix,
                path_id,
                allow_missing: true,
                owner: String::new(),
                override_owner: false,
                reply,
            })
            .await;
        }
    }

    async fn join(&mut self, n: u8) {
        // A session that is handled before a restart time that is over keeps
        // the routes.
        for _ in 0..200_000 {
            if self.expiring.is_empty() {
                break;
            }
            self.poll().await;
        }
        assert!(self.expiring.is_empty(), "{}", self.context);
        self.clock += 1;
        self.sessions += 1;
        let session = self.sessions;
        if n > CLIENTS {
            self.log(|| format!("{n} up"));
            self.senders.insert(n, session);
            self.restarting.remove(&n);
            self.restart_ends.remove(&n);
            self.session_up(n, &BOTH, false);
            self.settle_holds();
            for message in receive_only_waiter(id(n), session, &BOTH) {
                self.send(message).await;
            }
            self.meet_restart_time(n, None).await;
            return;
        }
        let families = match self.next(6) {
            0 => &BOTH[..1],
            1 => &BOTH[1..],
            _ => &BOTH[..],
        };
        let back = self.restarting.remove(&n);
        self.restart_ends.remove(&n);
        let families = back.as_deref().unwrap_or(families);
        let policy = (self.next(3) == 0).then(|| community_chain(0x0002_0000));
        let (out, rx) = mpsc::channel([1, 2, 64][self.next(3)]);
        let mut client = Client::new(n, session, rx, families);
        client.policy.clone_from(&policy);
        client.joined = self.clock;
        client.before = self.kept.get(&n).cloned().unwrap_or_default();
        client.changed = self.limits.contains_key(&n);
        client.kept = self.kept_by(n, families);
        self.session_up(n, families, false);
        self.log(|| format!("{n} joins {families:?} {}", policy.is_some()));
        self.settle_holds();
        client.joins_in(&self.holds);
        if families.len() == 2 && client.quiet_rows[0] != client.quiet_rows[1] {
            self.seen.joins_beside_a_hold += 1;
            let held = usize::from(client.quiet_rows[1]);
            let injected = self.input.get(&LOCAL).is_some_and(|rows| {
                rows.values().any(|row| {
                    slot_of(&row.prefix) == held
                        && crate::manager::helpers::unicast_deferral_exempt(row)
                })
            });
            self.seen.joins_beside_injected += usize::from(injected);
        }
        self.clients.push(client);
        for message in registration(n, session, out, self.shape, families, policy, true) {
            self.send(message).await;
        }
        self.meet_restart_time(n, None).await;
    }

    fn end_client(&mut self, n: u8, delete: bool) {
        if let Some(at) = self.clients.iter().position(|client| client.n == n) {
            let client = self.clients.remove(at);
            self.seen.received += client.received;
            let kept = client.end_session();
            if !delete {
                self.away.insert(n, kept);
            }
            // Any of them may still be on its way to the client.
            self.kept.insert(n, self.ours.clone());
        }
        self.senders.remove(&n);
    }

    async fn leave(&mut self, n: u8, delete: bool) {
        let Some(session_id) = self.session(n) else {
            return;
        };
        self.clock += 1;
        self.log(|| format!("{n} leaves, deleted {delete}"));
        self.end_client(n, delete);
        self.stale.remove(&n);
        for slot in 0..2 {
            self.refreshing.remove(&(n, slot));
        }
        for (prefix, _) in self.input.remove(&n).unwrap_or_default().into_keys() {
            self.touch(prefix);
        }
        self.clock += 1;
        for hold in &mut self.holds {
            hold.waiters.remove(&n);
        }
        self.settle_holds();
        self.send(RibUpdate::PeerDown {
            peer: id(n),
            session_id,
        })
        .await;
        if delete {
            self.deleted.insert(n);
            self.send(RibUpdate::PeerDeleted {
                peer: id(n),
                label: None,
                keep_series: false,
            })
            .await;
        }
    }

    async fn end_of_rib(&mut self, n: u8, family: Family) {
        let Some(session_id) = self.session(n) else {
            return;
        };
        self.clock += 1;
        self.log(|| format!("{n} sends End-of-RIB {family:?}"));
        self.sweep_stale(n, family);
        let hold = &mut self.holds[slot(family)];
        if hold.waiters.get(&n) == Some(&Wait::EndOfRib) {
            hold.waiters.insert(n, Wait::Done);
        }
        self.settle_holds();
        self.send(RibUpdate::EndOfRib {
            peer: id(n),
            session_id,
            afi: family.0,
            safi: family.1,
        })
        .await;
    }

    /// A second connection of a sending neighbor takes over and ends again:
    /// the first one is asked for a refresh, and the hold no longer keeps
    /// routes back for it.
    async fn failback(&mut self, n: u8) {
        let Some(&survivor) = self.senders.get(&n) else {
            return;
        };
        if self.stale.contains_key(&n) {
            return;
        }
        let winner = self.take_over(n, 0).await;
        for _ in 0..self.next(4) {
            self.poll().await;
        }
        self.clock += 1;
        self.session_up(n, &BOTH, true);
        self.settle_holds();
        self.send(RibUpdate::PeerDown {
            peer: id(n),
            session_id: winner,
        })
        .await;
        assert_eq!(self.senders[&n], survivor);
        self.begin_refresh(n).await;
    }

    /// The actor gets `turns` turns right before the message that starts the
    /// second session.
    async fn take_over(&mut self, n: u8, turns: usize) -> u64 {
        self.clock += 1;
        self.sessions += 1;
        let winner = self.sessions;
        self.log(|| format!("{n} falls back"));
        self.session_up(n, &BOTH, false);
        // The takeover drops what the first session sent.
        let gone: Vec<_> = self
            .input
            .remove(&n)
            .unwrap_or_default()
            .into_keys()
            .collect();
        for (slot, _) in BOTH.iter().enumerate() {
            let keys = gone.iter().map(|key| key.0);
            let keys = keys.filter(|key| slot_of(key) == slot);
            self.refreshing.entry((n, slot)).or_default().extend(keys);
        }
        for (prefix, _) in gone {
            self.touch(prefix);
        }
        for message in receive_only_waiter(id(n), winner, &BOTH) {
            if matches!(message, RibUpdate::PeerUp { .. }) {
                for _ in 0..turns {
                    self.poll().await;
                }
            }
            self.send(message).await;
        }
        winner
    }

    async fn begin_refresh(&mut self, n: u8) {
        for family in BOTH {
            self.send(RibUpdate::BeginRouteRefresh {
                peer: id(n),
                session_id: self.senders[&n],
                afi: family.0,
                safi: family.1,
            })
            .await;
        }
    }

    async fn end_refresh(&mut self, n: u8, family: Family) {
        let Some(gone) = self.refreshing.remove(&(n, slot(family))) else {
            return;
        };
        self.clock += 1;
        for prefix in gone {
            self.touch(prefix);
        }
        self.clock += 1;
        let hold = &mut self.holds[slot(family)];
        if hold.waiters.get(&n) == Some(&Wait::Refresh) {
            hold.waiters.insert(n, Wait::Done);
        }
        self.log(|| format!("{n} ends its refresh {family:?}"));
        self.settle_holds();
        self.send(RibUpdate::EndRouteRefresh {
            peer: id(n),
            session_id: self.senders[&n],
            afi: family.0,
            safi: family.1,
        })
        .await;
    }

    async fn answer<T>(&mut self, mut reply: oneshot::Receiver<T>) -> T {
        for _ in 0..50_000 {
            if let Ok(answer) = reply.try_recv() {
                return answer;
            }
            // Routes that the old or the new policy denies, between two pages.
            if self.extra == Extra::Denials && self.next(8) == 0 {
                let n = 1 + u8::try_from(self.next(PEERS.into())).unwrap();
                self.announce(n, 40).await;
            }
            self.poll().await;
            self.advance(Duration::from_millis(5)).await;
        }
        panic!("{}: a command was never answered", self.context);
    }

    /// The next reload's policy for the even clients and the odd ones, and
    /// after how many paced clients it goes back.
    fn next_policies(&mut self) -> (Option<PolicyChain>, Option<PolicyChain>, Option<usize>) {
        let policy = match self.next(4) {
            0 => None,
            tag => Some(community_chain(0x0002_0000 + u32::try_from(tag).unwrap())),
        };
        let policy = policy.map(|chain| {
            if self.extra == Extra::Denials {
                self.deny_some(chain)
            } else {
                chain
            }
        });
        let mut other = policy.clone();
        let mut undo = None;
        let mut policy = policy;
        if self.shape.deny {
            let bits = self.next(1 << 14);
            if policy.is_some() && self.next(3) != 0 {
                policy = Some(denying(
                    0x0002_0000 + u32::try_from(bits % 3).unwrap(),
                    bits,
                ));
            }
            if self.next(4) == 0 {
                other = Some(denying(0x0002_0005, bits >> 5));
            } else {
                other = policy.clone();
            }
            undo = (self.next(4) == 0).then(|| self.next(4));
        }
        (policy, other, undo)
    }

    /// Every client, or one, takes a new policy as a reload applies it.
    async fn reload(&mut self, only: Option<u8>) {
        let policies = self.next_policies();
        self.reload_to(only, policies).await;
    }

    async fn reload_to(
        &mut self,
        only: Option<u8>,
        (policy, other, undo): (Option<PolicyChain>, Option<PolicyChain>, Option<usize>),
    ) {
        self.clock += 1;
        self.seen.reloads += 1;
        let old: BTreeMap<u8, Option<PolicyChain>> = (self.clients.iter())
            .map(|client| (client.n, client.policy.clone()))
            .collect();
        let mut replacements = Vec::new();
        for client in &mut self.clients {
            if only.is_none_or(|n| n == client.n) {
                let policy = if client.n % 2 == 0 { &policy } else { &other };
                client.policy.clone_from(policy);
                client.changed = true;
                replacements.push(PeerExportPolicyReplacement {
                    peer: id(client.n),
                    export_policy: policy.clone(),
                    original_registration: None,
                });
            }
        }
        self.log(|| format!("reload {only:?} undo {undo:?} two {}", other != policy));
        if replacements.is_empty() {
            return;
        }
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: replacements.clone(),
            reply,
        })
        .await;
        let mut pending = match self.answer(response).await.unwrap() {
            ExportPolicyCohortOutcome::Committed => vec![],
            ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => peers,
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. } => {
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: replacements.clone(),
                    reply,
                })
                .await;
                self.answer(response).await.unwrap()
            }
            ExportPolicyCohortOutcome::Yielded { .. } => unreachable!("not prepared"),
        };
        let Some(moves) = undo else {
            self.apply_paced(&replacements, pending).await;
            return;
        };
        // The command fails after `moves` paced clients: all go back.
        self.seen.undone += 1;
        for _ in 0..moves {
            if pending.is_empty() {
                break;
            }
            let (reply, response) = oneshot::channel();
            let next = replacements.iter().filter(|r| pending.contains(&r.peer));
            self.send(RibUpdate::ApplyPacedExportPolicies {
                replacements: next.cloned().collect(),
                cost: Some(crate::update::PacedMemberCost {
                    recompute: Duration::from_secs(1),
                    pass_share: Duration::from_secs(1),
                }),
                reply,
            })
            .await;
            pending = self.answer(response).await.unwrap().pending;
        }
        self.log(|| format!("undo, {} left", pending.len()));
        for replacement in &mut replacements {
            let at = self.clients.iter_mut();
            let client = at.into_iter().find(|c| id(c.n) == replacement.peer);
            let client = client.expect("no client left");
            client.policy.clone_from(&old[&client.n]);
            replacement.export_policy.clone_from(&old[&client.n]);
        }
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements.clone(),
            reply,
        })
        .await;
        let pending = self.answer(response).await.unwrap();
        self.apply_paced(&replacements, pending).await;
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

    /// The best routes, the others or none.
    fn deny_some(&mut self, chain: PolicyChain) -> PolicyChain {
        let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
        deny.prefix = None;
        match self.next(3) {
            0 => deny.match_local_pref_ge = Some(110),
            1 => deny.match_local_pref_le = Some(110),
            _ => return chain,
        }
        let mut policies = chain.policies;
        policies[0].policy.entries.insert(0, deny);
        PolicyChain::from_named(policies)
    }

    /// Client `at` was sent no more prefixes than its limit, or than it had
    /// when that limit came. Routes that a looser limit lets through can arrive
    /// before its answer is read here, so until then that limit counts too.
    fn check_limits(&mut self, at: usize) {
        let client = &mut self.clients[at];
        let Some(limits) = self.limits.get(&client.n) else {
            return;
        };
        let sent = client.prefixes();
        for (slot, limit) in limits.iter().enumerate() {
            let Some(limit) = *limit else { continue };
            self.seen.limited_reads += 1;
            if sent[slot] <= client.most[slot].max(limit as usize) {
                continue;
            }
            let excess = format!(
                "{}: client {} was sent {} of {:?} with a limit of {limit}",
                self.context, client.n, sent[slot], BOTH[slot]
            );
            let looser = self.next_limits.as_ref().is_some_and(|next| {
                let next = next.get(&client.n).and_then(|next| next[slot]);
                next.is_none_or(|next| sent[slot] <= next as usize)
            });
            assert!(looser, "{excess}");
            self.past_old_limit.get_or_insert(excess);
        }
        client.most = sent;
    }

    async fn limit(&mut self, limits: BTreeMap<u8, [Option<u32>; 2]>) {
        let activate = self.prepare_limits(&limits).await;
        let response = self.send_limits(&limits, activate).await;
        let accepted = self.answer(response).await.is_ok() && activate;
        self.end_limits(limits, accepted);
    }

    async fn prepare_limits(&mut self, limits: &BTreeMap<u8, [Option<u32>; 2]>) -> bool {
        self.clock += 1;
        self.txn += 1;
        let rows: Vec<_> = limits
            .iter()
            .map(|(n, [v4, v6])| (id(*n), *v4, *v6))
            .collect();
        let (reply, response) = oneshot::channel();
        self.log(|| format!("limits {limits:?}"));
        self.send(RibUpdate::PrepareOutboundPrefixLimits {
            txn: self.txn,
            config: limit_config(&rows, &[]),
            reply,
        })
        .await;
        let prepared = self.answer(response).await;
        self.log(|| format!("   refused: {:?}", prepared.as_ref().err()));
        prepared.is_ok()
    }

    async fn send_limits(
        &mut self,
        limits: &BTreeMap<u8, [Option<u32>; 2]>,
        activate: bool,
    ) -> oneshot::Receiver<Result<(), String>> {
        for client in &mut self.clients {
            client.changed |= limits.contains_key(&client.n) || self.limits.contains_key(&client.n);
        }
        self.next_limits = activate.then(|| limits.clone());
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ApplyOutboundPrefixLimits {
            txn: self.txn,
            activate,
            reply,
        })
        .await;
        response
    }

    /// The answer to a change of the limits was read.
    fn end_limits(&mut self, limits: BTreeMap<u8, [Option<u32>; 2]>, accepted: bool) {
        self.next_limits = None;
        let past = self.past_old_limit.take();
        assert!(accepted || past.is_none(), "refused, but {past:?}");
        self.seen.past_old_limit += usize::from(past.is_some());
        self.limits_accepted.push(accepted);
        if accepted {
            self.seen.limits += 1;
            for client in &mut self.clients {
                if limits.get(&client.n) != self.limits.get(&client.n) {
                    client.is_limited();
                }
            }
            self.limits = limits;
        }
    }

    /// Routes of a neighbor nobody waits for, then a hold of one family or
    /// of both, before any client or after some.
    async fn start(&mut self) {
        self.join(5).await;
        self.announce(5, 60).await;
        for _ in 0..self.next(4) {
            let n = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
            if self.session(n).is_none() {
                self.join(n).await;
            }
        }
        let n = [2, 3, 7][self.next(3)];
        if self.session(n).is_none() {
            self.join(n).await;
        }
        self.announce(n, 60).await;
    }

    /// One family goes live, the other one waits with only injected routes.
    async fn start_injected(&mut self) {
        let before = self.next(3);
        for _ in 0..before {
            self.local().await;
        }
        self.join(7).await;
        let live = BOTH[self.next(2)];
        self.end_of_rib(7, live).await;
        for _ in 0..=self.next(4) {
            self.local().await;
        }
        self.join(5).await;
        self.announce(5, 60).await;
        for _ in 0..self.next(4) {
            let n = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
            if self.session(n).is_none() {
                self.join(n).await;
            }
            self.local().await;
        }
        self.announce(7, 60).await;
    }

    async fn step(&mut self) {
        if self.extra == Extra::Injected && self.next(4) == 0 {
            self.local().await;
        }
        let n = 1 + u8::try_from(self.next(PEERS.into())).unwrap();
        match self.next(24) {
            0..=6 => {
                for _ in 0..=self.next(5) {
                    self.poll().await;
                }
            }
            7..=9 => {
                let count = [1, 5, 40][self.next(3)];
                self.announce(n, count).await;
            }
            10 | 11 => {
                let count = [1, 6, 60][self.next(3)];
                self.withdraw(n, count).await;
            }
            12..=14 => match self.session(n) {
                None if !self.deleted.contains(&n) => self.join(n).await,
                Some(_) if self.next(4) == 0 => {
                    let delete = self.next(8) == 0;
                    self.leave(n, delete).await;
                }
                _ => {}
            },
            // One in three seeds keeps its holds longer.
            15 | 16 if self.next(3) != 0 || !self.shape.page.is_multiple_of(3) => {
                let family = BOTH[self.next(2)];
                if self.refreshing.contains_key(&(n, slot(family))) {
                    self.end_refresh(n, family).await;
                } else {
                    self.end_of_rib(n, family).await;
                }
            }
            17 => {
                if let Some(at) = self.clients.iter().position(|client| client.n == n) {
                    self.clients[at].parked ^= true;
                    self.clients[at].was_parked = true;
                }
            }
            18 => {
                let pick = self.next(2);
                let client = self.clients.iter_mut().find(|client| client.n == n);
                if let Some((session_id, family)) = client.map(|client| {
                    let family = client.families[pick % client.families.len()];
                    client.asked[slot(family)] += 1;
                    (client.session, family)
                }) {
                    self.log(|| format!("{n} asks for {family:?}"));
                    self.send(RibUpdate::RouteRefreshRequest {
                        queued: Arc::default(),
                        peer: id(n),
                        session_id,
                        afi: family.0,
                        safi: family.1,
                    })
                    .await;
                }
            }
            19 => {
                if n <= CLIENTS && self.session(n).is_some() {
                    self.log(|| format!("resend to {n}"));
                    self.resend(n).await;
                }
            }
            20 => {
                let only = (self.next(2) == 0).then_some(n);
                self.reload(only).await;
            }
            21 if self.shape.failback && n > CLIENTS => self.failback(n).await,
            22 if self.shape.local => self.local().await,
            22 if self.shape.limits => {
                let mut limits = self.limits.clone();
                if limits.remove(&n).is_none() {
                    let limit = |at: usize| [None, Some(5), Some(60)][at];
                    limits.insert(n, [limit(self.next(3)), limit(self.next(3))]);
                }
                self.limit(limits).await;
            }
            23 if self.next(3) == 0 => {
                let wait = [60, 1_500, 70_000][self.next(3)];
                self.advance(Duration::from_millis(wait)).await;
            }
            _ => {}
        }
    }

    /// The startup timer can end both holds on the way, and restart times end.
    async fn advance(&mut self, by: Duration) {
        tokio::time::advance(by).await;
        self.end_restart_times();
        if self.started.elapsed() >= Duration::from_mins(2) && !self.expired {
            self.expired = true;
            self.clock += 1;
            for hold in &mut self.holds {
                if !hold.released {
                    hold.waiters.clear();
                    hold.armed = true;
                    self.seen.expired += 1;
                }
            }
            self.log(|| "the timer expires".to_owned());
            self.settle_holds();
        }
    }
}

impl World {
    /// Sends `n` its whole table again. Even clients get the operator's
    /// command, which ends each family with a marker as a request does. Odd
    /// clients get the resend after a graceful shutdown toggle, without one.
    async fn resend(&mut self, n: u8) {
        let command = n.is_multiple_of(2);
        if let Some(client) = self.clients.iter_mut().find(|client| client.n == n) {
            client.owed = client.rows.keys().copied().collect();
            for family in client.families.iter().filter(|_| command) {
                client.asked[slot(*family)] += 1;
            }
        }
        let (reply, _) = oneshot::channel();
        let peer = id(n);
        self.send(if command {
            RibUpdate::OperatorRefreshOutbound { peer, reply }
        } else {
            let done = None;
            RibUpdate::RefreshPeerOutbound { peer, reply, done }
        })
        .await;
    }

    /// Every neighbor finishes, then the clients read until nothing moves.
    async fn finish(&mut self) {
        for n in 1..=PEERS {
            for family in BOTH {
                self.end_of_rib(n, family).await;
                self.end_refresh(n, family).await;
            }
        }
        if !self.limits.is_empty() {
            self.limit(BTreeMap::new()).await;
        }
        for client in &mut self.clients {
            client.parked = false;
        }
        let mut quiet = 0;
        for _ in 0..200_000 {
            let messages = |world: &Self| -> usize {
                let clients = world.clients.iter();
                clients.map(|client| client.messages).sum()
            };
            let before = messages(self);
            // A paged resend can go through many changes that this client is
            // not sent, so a poll without a message can still have work.
            let idle = self.poll().await;
            self.advance(Duration::from_millis(20)).await;
            quiet = if idle && before == messages(self) {
                quiet + 1
            } else {
                0
            };
            let ended = |client: &Client| client.ends.len() == client.families.len();
            // A release that sends nothing, as its only client is owed its
            // whole table, takes several quiet polls for each small page.
            if quiet > self.quiet.max(4_000 / self.shape.page) && self.clients.iter().all(ended) {
                return;
            }
            let state = self.clients.iter();
            let state = state.map(|client| (client.n, &client.ends, client.rows.len()));
            assert!(
                quiet < 20_000,
                "{}: a client waits for its End-of-RIB: {:?}",
                self.context,
                state.collect::<Vec<_>>()
            );
        }
        panic!("{}: the work never ended", self.context);
    }

    /// Nothing stays charged once every neighbor is gone.
    async fn empty(&mut self) {
        for n in 1..=PEERS {
            self.leave(n, true).await;
        }
        for _ in 0..3_000 {
            self.poll().await;
            self.advance(Duration::from_millis(20)).await;
        }
        for family in self.metrics.registry().gather() {
            if family.name() == "bgp_update_group_recovery_bytes" {
                let left = family.get_metric()[0].get_gauge().get_value();
                assert!(
                    left < 1_000.0,
                    "{}: {left} bytes stay charged",
                    self.context
                );
            }
        }
    }

    fn compare(&mut self) {
        let clients: Vec<_> = self
            .clients
            .iter()
            .map(|client| (client.n, client.families.clone(), client.policy.clone()))
            .collect();
        let (tx, mut rx) = mpsc::channel(BMP_EVENTS);
        let bmp = self.shape.monitored.then_some(tx);
        let (mut manager, expected) = reference_manager(&self.input, self.shape, &clients, bmp);
        let expected: Vec<_> = expected.iter().map(Client::table).collect();
        if let Some(events) = &mut self.bmp {
            // The routes of a neighbor that is still away are stale for BMP too.
            for (&n, families) in &self.restarting {
                let mut restart = gr_with_llgr(id(n), 4_000, families.clone(), vec![], 0);
                if let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut restart {
                    *session_id = 1;
                }
                manager.handle_update(restart);
                drain_source_departure(&mut manager);
            }
            read_monitored(events, &mut self.monitored, false);
            let mut told = BTreeMap::new();
            read_monitored(&mut rx, &mut told, false);
            let wrong: BTreeMap<_, _> = (told.keys().chain(self.monitored.keys()))
                .filter(|key| told.get(key) != self.monitored.get(key))
                .map(|key| (key, (self.monitored.get(key), told.get(key))))
                .collect();
            assert!(
                wrong.is_empty(),
                "{}: BMP: got, expected {wrong:?}",
                self.context
            );
            self.seen.monitored += told.len();
        }
        for (client, expected) in self.clients.iter().zip(&expected) {
            let got = client.table();
            let keys = expected.keys().chain(got.keys());
            let wrong: BTreeMap<_, _> = keys
                .filter(|key| got.get(key) != expected.get(key))
                .map(|key| (key, (got.get(key), expected.get(key))))
                .collect();
            assert!(
                wrong.is_empty(),
                "{}: client {} {:?}: got, expected {wrong:?}",
                self.context,
                client.n,
                client.families
            );
            assert!(
                client.owed.is_empty(),
                "{}: a resend to client {} left out {:?}",
                self.context,
                client.n,
                client.owed
            );
            self.seen.tables += 1;
            self.seen.rows += expected.len();
            self.seen.received += client.received;
        }
    }

    /// The fallbacks this history counted, by job and cause.
    fn fallbacks(&self, into: &mut BTreeMap<String, u64>) {
        for family in self.metrics.registry().gather() {
            if family.name() != "bgp_rib_paced_fallback_total" {
                continue;
            }
            for metric in family.get_metric() {
                let labels = metric.get_label().iter();
                let label: Vec<_> = labels.map(|pair| pair.value().to_string()).collect();
                let value = metric.get_counter().get_value();
                if value > 0.0 {
                    let count = into.entry(label.join("/")).or_default();
                    *count += format!("{value:.0}").parse::<u64>().unwrap();
                }
            }
        }
    }
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

/// Histories that kept a stale route when the release of one family deleted
/// the record of a client whose other family was still going out in pages, and
/// one (25) that finds a withdrawal sweep that stops after its first page.
const LITTLE_ROOM: [u64; 8] = [21, 25, 322, 795, 871, 1024, 1191, 1235];

/// Histories that found a planted defect no early history finds: a policy move
/// that holds no rows back (64), or moves a client without a record of sent
/// routes with the others (193 and 291), a paced table that ignores a release
/// (328 and 666), and pages that send or forget a held family's routes (the
/// rest).
const FOUND: [u64; 8] = [64, 193, 291, 328, 638, 652, 666, 739];

// A long run chooses the histories itself: HOLD_FIRST=1000 HOLD_SEEDS=3000
// cargo test --release -p rustbgpd-rib --lib random_holds_match
#[tokio::test(start_paused = true)]
async fn random_holds_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    match setting("HOLD_SEEDS", 0) {
        0 => run((0..60).chain(FOUND), None, false, Extra::Nothing).await,
        count => run(first..first + count, None, false, Extra::Nothing).await,
    };
}

/// The same with injected routes that change all the time, beside a family
/// that waits and has no other route yet. Many of them pass the hold.
#[tokio::test(start_paused = true)]
async fn random_holds_with_injected_routes() {
    let first = setting("HOLD_FIRST", 0);
    let seen = run(
        first..first + setting("HOLD_SEEDS", 60),
        None,
        false,
        Extra::Injected,
    )
    .await;
    assert!(seen.joins_beside_injected > 0 && seen.injected_rows > 0);
}

/// The same with the policies and controls of
/// [`random_holds_with_route_controls`].
#[tokio::test(start_paused = true)]
async fn random_holds_with_injected_routes_and_controls() {
    let first = setting("HOLD_FIRST", 0);
    // In seed 6,695 routes change between the end of a client's pass and its
    // marker, which waits for a full writer, while another client moves.
    let chosen = [6_695].into_iter().filter(|_| first == 0);
    let seeds = (first..first + setting("HOLD_SEEDS", 60)).chain(chosen);
    let seen = run(seeds, None, true, Extra::Injected).await;
    assert!(seen.joins_beside_injected > 0);
}

/// The same with room for only a few dozen routes in each client's record.
/// The long run, in release mode, is `HOLD_SEEDS=1300 cargo test --release
/// -p rustbgpd-rib --lib random_holds_with_little_record_room`.
#[tokio::test(start_paused = true)]
async fn random_holds_with_little_record_room() {
    let first = setting("HOLD_FIRST", 0);
    let limit = usize::try_from(setting("HOLD_LIMIT", 3_000)).unwrap();
    let seeds = first..first + setting("HOLD_SEEDS", 20);
    run(seeds.chain(LITTLE_ROOM), Some(limit), false, Extra::Nothing).await;
}

/// Histories in which the old policy of a reload denies a route right after a
/// page compared it.
const DENIED_BETWEEN_PAGES: [u64; 3] = [288, 795, 3836];

/// The same with policies that deny routes. A client can still be owed denied
/// paths when a hold starts or ends, and when it moves again.
#[tokio::test(start_paused = true)]
async fn random_holds_and_denials_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    let seeds = first..first + setting("HOLD_SEEDS", 40);
    run(
        seeds.chain(DENIED_BETWEEN_PAGES),
        None,
        false,
        Extra::Denials,
    )
    .await;
}

/// The same with policies that deny routes and are taken back, injected
/// blackholes, control communities, OTC, and a client that some routes do not
/// fit.
#[tokio::test(start_paused = true)]
async fn random_holds_with_route_controls() {
    let first = setting("HOLD_FIRST", 0);
    let limit = usize::try_from(setting("HOLD_LIMIT", 0)).unwrap();
    let seeds = first..first + setting("HOLD_SEEDS", 60);
    run(seeds, (limit > 0).then_some(limit), true, Extra::Nothing).await;
}

async fn run(
    seeds: impl Iterator<Item = u64>,
    record_limit: Option<usize>,
    controls: bool,
    extra: Extra,
) -> Seen {
    let steps = setting("HOLD_STEPS", 160);
    let work = |name: &str| {
        crate::manager::slice_timing::group_work()
            .get(name)
            .copied()
            .unwrap_or(0)
    };
    let names = [
        "paged_initial_replays",
        "initial_replay_reconciles",
        "release_fanout",
        "denial_event_entries",
    ];
    let before = names.map(work);
    let mut causes = BTreeMap::new();
    let mut all = Seen::default();
    let mut count = 0;
    for seed in seeds {
        count += 1;
        let mut world = World::new(seed, record_limit, controls);
        world.extra = extra;
        // Some routes arrive before the first hold, some clients inside it.
        if extra == Extra::Injected {
            world.start_injected().await;
        } else {
            world.start().await;
        }
        for _ in 0..steps {
            world.step().await;
        }
        world.finish().await;
        world.compare();
        world.fallbacks(&mut causes);
        if extra != Extra::Denials {
            world.empty().await;
        }
        let seen = std::mem::take(&mut world.seen);
        all.ends += seen.ends;
        all.stable_rows += seen.stable_rows;
        all.joins_beside_a_hold += seen.joins_beside_a_hold;
        all.joins_beside_injected += seen.joins_beside_injected;
        all.injected_rows += seen.injected_rows;
        all.restarted_holds += seen.restarted_holds;
        all.expired += seen.expired;
        all.reloads += seen.reloads;
        all.limits += seen.limits;
        all.limited_reads += seen.limited_reads;
        all.monitored += seen.monitored;
        all.tables += seen.tables;
        all.rows += seen.rows;
        all.received += seen.received;
        all.undone += seen.undone;
        if extra == Extra::Denials {
            all.denials += world.compare_denials().await;
        }
    }
    let did: Vec<_> = names
        .iter()
        .zip(before)
        .map(|(name, before)| (*name, work(name) - before))
        .collect();
    eprintln!("{count} seeds: {all:?}; {did:?}; fallbacks {causes:?}");
    if extra == Extra::Denials {
        assert!(all.denials > 0 && did[3].1 > 0);
    }
    all
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Move {
    Clean,
    Batch,
    Paced,
    Single,
}

impl World {
    /// Give `n` no export policy, with one of the commands a reload sends.
    /// Whether the batch handed it back.
    async fn drop_policy(&mut self, n: u8, how: Move) -> bool {
        self.clock += 1;
        let client = self.clients.iter_mut().find(|client| client.n == n);
        let client = client.expect("a connected client");
        client.policy = None;
        client.changed = true;
        let replacements = vec![PeerExportPolicyReplacement {
            peer: id(n),
            export_policy: None,
            original_registration: None,
        }];
        match how {
            Move::Clean => {
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::ReplacePeerExportPolicies {
                    preparation: None,
                    replacements,
                    reply,
                })
                .await;
                let outcome = self.answer(response).await.unwrap();
                assert!(matches!(
                    outcome,
                    ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. }
                ));
            }
            Move::Batch => {
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: replacements.clone(),
                    reply,
                })
                .await;
                let pending = self.answer(response).await.unwrap();
                let handed_back = !pending.is_empty();
                self.apply_paced(&replacements, pending).await;
                return handed_back;
            }
            Move::Paced => self.apply_paced(&replacements, vec![id(n)]).await,
            Move::Single => {
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::ReplacePeerExportPolicy {
                    peer: id(n),
                    expected_registration: None,
                    export_policy: None,
                    reply,
                })
                .await;
                self.answer(response).await.unwrap();
            }
        }
        false
    }

    /// Turns with time between them, for clients that a timer serves.
    async fn pass(&mut self, turns: usize) {
        for _ in 0..turns {
            self.poll().await;
            self.advance(Duration::from_millis(20)).await;
        }
    }

    /// Turns until no client was sent anything for two seconds, which is longer
    /// than any timer that a client can wait for here.
    async fn settle(&mut self) {
        let messages = |world: &Self| -> usize {
            let clients = world.clients.iter();
            clients.map(|client| client.messages).sum()
        };
        let mut quiet = 0;
        for _ in 0..10_000 {
            let before = messages(self);
            let idle = self.poll().await;
            self.advance(Duration::from_millis(20)).await;
            let nothing = idle && before == messages(self);
            quiet = if nothing { quiet + 1 } else { 0 };
            if quiet == 100 {
                return;
            }
        }
        panic!("{}: the clients are still sent routes", self.context);
    }

    /// `n` connects as a client that reads everything.
    async fn connect(&mut self, n: u8, families: &[Family], policy: Option<PolicyChain>) {
        self.clock += 1;
        self.sessions += 1;
        let (out, rx) = mpsc::channel(64);
        let mut client = Client::new(n, self.sessions, rx, families);
        client.policy.clone_from(&policy);
        client.joined = self.clock;
        self.session_up(n, families, false);
        self.settle_holds();
        client.joins_in(&self.holds);
        self.clients.push(client);
        for message in registration(n, self.sessions, out, self.shape, families, policy, true) {
            self.send(message).await;
        }
        for _ in 0..50 {
            self.poll().await;
        }
    }
}

// The first client of a group has no record of sent routes when it connects in
// a hold. A policy change that puts it in a group from before the hold, whose
// table is complete, still sends it no held route until the release. The reads
// in `World::poll` fail on one that comes early.
#[tokio::test(start_paused = true)]
async fn a_policy_move_in_a_hold_sends_no_held_route() {
    for how in [Move::Batch, Move::Paced, Move::Single, Move::Clean] {
        for (kind, families, ipv6_held) in [
            (Kind::Plain, &BOTH[..1], false),
            (Kind::Plain, &BOTH[..1], true),
            (Kind::Plain, &BOTH[..], false),
            (Kind::Plain, &BOTH[..], true),
            (Kind::PerClientBest, &BOTH[..], false),
        ] {
            let mut world = World::new(4, None, false);
            world.shape.kinds = [kind; 3];
            world.context = format!("{how:?} {kind:?} {families:?} IPv6 held {ipv6_held}");
            // The group without a policy has its table before the hold.
            world.connect(5, families, None).await;
            world.announce(5, 60).await;
            world
                .connect(2, &BOTH[..1], Some(community_chain(0x0002_0001)))
                .await;
            world
                .connect(6, families, Some(community_chain(0x0002_0002)))
                .await;
            if ipv6_held {
                world
                    .connect(3, &BOTH[1..], Some(community_chain(0x0002_0003)))
                    .await;
            }
            world.drop_policy(6, how).await;
            for _ in 0..50 {
                world.poll().await;
            }
            assert!(world.holds[0].holds_rows(), "{}", world.context);
            if matches!(how, Move::Clean) {
                world.drop_policy(6, Move::Batch).await;
            }
            world.withdraw(5, 20).await;
            world.finish().await;
            world.compare();
            assert!(world.seen.rows > 0, "{}", world.context);
        }
    }
}

// A client with a maximum gets the rest of the table as soon as the maximum is
// removed. Here it reads those routes before the answer to the removal is read,
// which the manager had given by then. A refused change sends nothing.
#[tokio::test(start_paused = true)]
async fn a_removed_limit_can_send_before_its_answer_is_read() {
    let mut world = World::new(4, None, false);
    world.shape.kinds = [Kind::Plain; 3];
    let limits = |limit| BTreeMap::from([(5, [Some(5), None]), (6, [Some(limit), None])]);
    world.limit(limits(200)).await;
    for n in [5, 6] {
        world.connect(n, &BOTH, None).await;
    }
    for n in [5, 6] {
        world.announce(n, 60).await;
    }
    world.settle().await;
    let sent = |world: &World| [0, 1].map(|at| world.clients[at].prefixes()[0]);
    let [limited, all] = sent(&world);
    assert_eq!(limited, 5);
    assert!(all > 5);

    // Client 6 has more than its new maximum, so client 5 keeps its own.
    world.limit(BTreeMap::from([(6, [Some(5), None])])).await;
    world.settle().await;
    assert_eq!(sent(&world), [5, all]);

    let none = BTreeMap::new();
    assert!(world.prepare_limits(&none).await);
    let mut response = world.send_limits(&none, true).await;
    for _ in 0..1_000 {
        if sent(&world)[0] > 5 {
            break;
        }
        world.poll().await;
        world.advance(Duration::from_millis(20)).await;
    }
    assert!(sent(&world)[0] > 5, "client 5 gets no more routes");
    let answer = response.try_recv();
    let answer = answer.expect("the routes came before the answer was given");
    world.end_limits(none, answer.is_ok());
    assert_eq!(world.seen.past_old_limit, 1);
    assert_eq!(world.limits_accepted, [true, false, true]);
}

// A second connection that takes over starts the hold again. The routes of the
// first one are withdrawn before that, also if the actor waited for the message
// that starts the session. From then on, a client keeps the route that another
// neighbor withdraws until the release.
#[tokio::test(start_paused = true)]
async fn a_takeover_withdraws_before_the_hold_starts_again() {
    for kind in [Kind::Plain, Kind::PerClientBest, Kind::AddPath] {
        let mut world = World::new(4, None, false);
        world.shape.kinds = [kind; 3];
        world.context = format!("{kind:?}");
        world.connect(5, &BOTH, None).await;
        for n in [7, 8] {
            world.join(n).await;
        }
        for family in BOTH {
            world.end_of_rib(8, family).await;
        }
        world.failback(7).await;
        for n in [7, 8] {
            world.announce(n, 60).await;
        }
        world.pass(200).await;
        let sent_by = |world: &World, n| {
            let row = |row: &&String| row.starts_with(&format!("{} ", id(n)));
            world.clients[0].rows.values().filter(row).count()
        };
        for hold in &world.holds {
            assert!(!hold.holds_rows() && hold.holds_marker(), "{kind:?}");
        }
        assert!(sent_by(&world, 7) > 0, "{kind:?}");
        let session = world.take_over(7, 200).await;
        world.senders.insert(7, session);
        world.pass(200).await;
        assert_eq!(world.clients[0].quiet_rows, [true; 2], "{kind:?}");
        assert_eq!(sent_by(&world, 7), 0, "{kind:?}");
        let held = sent_by(&world, 8);
        world.withdraw(8, 20).await;
        world.pass(200).await;
        assert_eq!(sent_by(&world, 8), held, "{kind:?}");
        for family in BOTH {
            world.end_of_rib(7, family).await;
        }
        world.finish().await;
        world.compare();
        assert!(sent_by(&world, 8) < held, "{kind:?}");
    }
}

// A reload in a hold keeps the shared move, whether or not the hold keeps a
// route from the client. Its live family has the new policy before the release.
#[tokio::test(start_paused = true)]
async fn a_policy_move_in_a_hold_stays_shared() {
    for (kind, held_route) in [
        (Kind::Plain, false),
        (Kind::Plain, true),
        (Kind::PerClientBest, true),
    ] {
        let mut world = World::new(4, None, false);
        world.shape.kinds = [kind; 3];
        world
            .connect(5, &BOTH[..=usize::from(held_route)], None)
            .await;
        world.announce(5, 60).await;
        world.connect(3, &BOTH[1..], None).await;
        assert!(world.holds[1].holds_rows() && !world.holds[0].holds_rows());
        let policy = Some(community_chain(0x0002_0002));
        world.connect(6, &BOTH, policy).await;
        assert!(!world.drop_policy(6, Move::Batch).await);
        for _ in 0..50 {
            world.poll().await;
        }
        assert!(world.holds[1].holds_rows());
        let client = world.clients.iter().find(|client| client.n == 6).unwrap();
        assert!(!client.rows.is_empty());
        for (key, row) in &client.rows {
            assert!(!row.contains("131074"), "{key:?} has the old policy");
        }
        world.finish().await;
        world.compare();
    }
}

impl World {
    /// Connect a client and leave its first table waiting.
    async fn start_first_table(&mut self, n: u8) {
        self.clock += 1;
        self.sessions += 1;
        let policy = (self.next(2) == 0).then(|| community_chain(0x0002_0000));
        let policy = policy.filter(|_| self.shape.kind(n) == Kind::Plain);
        let (out, rx) = mpsc::channel([1, 2, 64, 64][self.next(4)]);
        let mut client = Client::new(n, self.sessions, rx, &BOTH);
        client.policy.clone_from(&policy);
        client.joined = self.clock;
        self.session_up(n, &BOTH, false);
        self.settle_holds();
        client.joins_in(&self.holds);
        self.clients.push(client);
        for message in registration(n, self.sessions, out, self.shape, &BOTH, policy, true) {
            self.send(message).await;
        }
        for family in BOTH {
            self.end_of_rib(n, family).await;
        }
    }

    /// One family is out, the other is held, and clients connect. The hold
    /// ends while their first tables are still going out in pages, and rows of
    /// both families keep changing before, between and behind those pages.
    async fn release_beside_first_tables(&mut self) {
        let held = self.next(2);
        self.context = format!("{} held {held}", self.context);
        for n in [7, 8] {
            self.join(n).await;
            self.end_of_rib(n, BOTH[1 - held]).await;
        }
        for _ in 0..6 {
            for n in [7, 8] {
                self.announce(n, 60).await;
            }
        }
        // The groups' tables are there before the clients that matter.
        for n in [5, 6] {
            let policy = (n == 6).then(|| community_chain(0x0002_0000));
            let policy = policy.filter(|_| self.shape.kind(n) == Kind::Plain);
            self.connect(n, &BOTH, policy).await;
        }
        for n in [1, 2, 3, 4] {
            self.start_first_table(n).await;
        }
        for n in [1, 2, 3, 4] {
            let count = [0, 3, 30][self.next(3)];
            self.announce(n, count).await;
        }
        for _ in 0..self.next(20) {
            self.poll().await;
        }
        // Whatever a release does, it does not end a resend.
        if self.shape.blackholes && self.next(3) == 0 {
            let client = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
            self.resend(client).await;
            for _ in 0..self.next(6) {
                self.poll().await;
            }
        }
        // Without a failback the hold ends here. With one its rows go out, a
        // second one stops the release, and later its rows go out again.
        let again = self.next(3) == 0;
        if again {
            self.end_of_rib(8, BOTH[held]).await;
            self.failback(7).await;
        } else {
            for n in [7, 8] {
                self.end_of_rib(n, BOTH[held]).await;
            }
        }
        let busy = 1 + self.next(8);
        for step in 0..60 {
            if again && step == 2 {
                self.failback(8).await;
            } else if again && step == 20 {
                for n in [7, 8] {
                    self.end_refresh(n, BOTH[held]).await;
                }
            }
            for _ in 0..=self.next(6) {
                self.poll().await;
            }
            if self.next(8) >= busy {
                continue;
            }
            let n = 7 + u8::try_from(self.next(2)).unwrap();
            let client = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
            match self.next(16) {
                0..=6 => {
                    let count = [1, 1, 2, 20][self.next(4)];
                    self.announce(n, count).await;
                }
                7..=9 => {
                    let count = [1, 1, 3, 20][self.next(4)];
                    self.withdraw(n, count).await;
                }
                10 => self.announce(client, 10).await,
                11 => self.withdraw(client, 1).await,
                12 => {
                    if let Some(client) = self.clients.iter_mut().find(|c| c.n == client) {
                        client.parked ^= true;
                        client.was_parked = true;
                    }
                }
                13 if self.next(2) == 0 => {
                    self.resend(client).await;
                }
                14 if self.next(3) == 0 && !self.shape.kinds.contains(&Kind::PerClientBest) => {
                    self.reload(Some(client)).await;
                }
                15 if !again && self.shape.stale != Some(n) && self.next(3) == 0 => {
                    self.leave(n, false).await;
                    self.join(n).await;
                }
                _ => {}
            }
            if self.shape.blackholes {
                self.control(client).await;
            }
        }
    }

    /// Something other than a neighbor's route, in half of the steps.
    async fn control(&mut self, client: u8) {
        match self.next(16) {
            0..=3 => self.local().await,
            4 if self.shape.limits => {
                let limit = [None, Some(20), Some(200)][self.next(3)];
                self.limit(BTreeMap::from([(client, [limit; 2])])).await;
            }
            5 | 6 => {
                let family = BOTH[self.next(2)];
                let asking = self.clients.iter_mut().find(|c| c.n == client);
                let Some(session_id) = asking.map(|asking| {
                    asking.asked[slot(family)] += 1;
                    asking.session
                }) else {
                    return;
                };
                self.send(RibUpdate::RouteRefreshRequest {
                    queued: Arc::default(),
                    peer: id(client),
                    session_id,
                    afi: family.0,
                    safi: family.1,
                })
                .await;
            }
            7 if self.shape.kind(client) == Kind::Plain && self.next(2) == 0 => {
                self.reload(Some(client)).await;
            }
            8 if self.shape.stale.is_none()
                && self.refreshing.is_empty()
                && self.holds.iter().all(|hold| hold.released) =>
            {
                let n = 7 + u8::try_from(self.next(2)).unwrap();
                let Some(session) = self.senders.remove(&n) else {
                    return;
                };
                self.log(|| format!("{n} leaves long-lived stale routes"));
                self.clock += 1;
                for (prefix, _) in self.input.get(&n).cloned().unwrap_or_default().into_keys() {
                    self.touch(prefix);
                }
                self.clock += 1;
                self.shape.stale = Some(n);
                self.send(long_lived_stale(n, session)).await;
            }
            _ => {}
        }
    }
}

/// The same with denied, withheld and rejected routes, injected blackholes,
/// limits, refreshes and policy changes.
#[tokio::test(start_paused = true)]
async fn random_releases_beside_a_first_table_with_route_controls() {
    let first = setting("HOLD_FIRST", 0);
    for seed in first..first + setting("HOLD_SEEDS", 60) {
        let limit = [None, None, None, Some(4_000)][usize::try_from(seed % 4).unwrap()];
        let mut world = World::shaped(seed, limit, |shape, pick| {
            shape.kinds = match pick(3) {
                0 => [Kind::Plain; 3],
                1 => [Kind::PerClientBest; 3],
                _ => [Kind::Plain, Kind::PerClientBest, Kind::Plain],
            };
            shape.reflector = false;
            shape.threshold = 1;
            shape.build = [1, usize::MAX][pick(2)];
            shape.page = 2 + pick(6);
            shape.blackholes = true;
            shape.rs = pick(3) == 0;
            shape.otc = pick(4) == 0;
            shape.reject = pick(3) == 0;
            shape.deny = pick(2) == 0;
            shape.limits = pick(3) == 0;
        });
        world.release_beside_first_tables().await;
        world.finish().await;
        world.compare();
        world.compare_denials().await;
    }
}

#[tokio::test(start_paused = true)]
async fn random_releases_beside_a_first_table_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    for seed in first..first + setting("HOLD_SEEDS", 60) {
        let limit = [None, None, None, Some(4_000)][usize::try_from(seed % 4).unwrap()];
        let mut world = World::shaped(seed, limit, |shape, pick| {
            shape.kinds = match pick(3) {
                0 => [Kind::Plain; 3],
                1 => [Kind::PerClientBest; 3],
                _ => [Kind::Plain, Kind::PerClientBest, Kind::Plain],
            };
            shape.control = pick(3) == 0;
            shape.reflector = false;
            shape.threshold = 1;
            shape.build = [1, usize::MAX][pick(2)];
            shape.page = 2 + pick(6);
        });
        world.release_beside_first_tables().await;
        world.finish().await;
        world.compare();
    }
}

impl World {
    /// The denied routes the manager keeps for each client, too.
    async fn compare_denials(&mut self) -> usize {
        self.tx = mpsc::channel(1).0;
        let manager = tokio::time::timeout(Duration::from_secs(9), &mut self.actor).await;
        let manager = manager.expect("the actor ends with its input");
        let clients: Vec<_> = self
            .clients
            .iter()
            .map(|client| (client.n, client.families.clone(), client.policy.clone()))
            .collect();
        let (expected, _) = reference_manager(&self.input, self.shape, &clients, None);
        let mut count = 0;
        for (n, ..) in clients {
            let [got, expected] =
                [&manager, &expected].map(|manager| retained_policy_rejection_keys(manager, id(n)));
            assert_eq!(
                got, expected,
                "{}: denied routes of client {n}",
                self.context
            );
            count += got.len();
        }
        count
    }

    /// `count` neighboring prefixes of `n`'s table, the lowest ones half the
    /// time: those the next pages start with.
    async fn withdraw_run(&mut self, n: u8, count: usize) {
        self.clock += 1;
        let held: Vec<_> = self.input.entry(n).or_default().keys().copied().collect();
        let at = [0, self.next(held.len().max(1))][self.next(2)];
        let gone: Vec<_> = held.into_iter().skip(at).take(count).collect();
        for key in &gone {
            self.input.get_mut(&n).unwrap().remove(key);
            self.touch(key.0);
        }
        let session = self.session(n).unwrap();
        self.send(routes(n, session, vec![], gone)).await;
    }

    /// Clients whose whole table goes out again, or whose first one starts
    /// again, while rows come, change and go on both sides of the pages.
    async fn resend_beside_churn(&mut self) {
        for n in [7, 8] {
            self.join(n).await;
            for family in BOTH {
                self.end_of_rib(n, family).await;
            }
        }
        for n in [7, 8] {
            let count = [5, 20, 60][self.next(3)];
            self.announce(n, count).await;
        }
        let deny = self.next(3);
        for n in 1..=CLIENTS {
            self.clock += 1;
            self.sessions += 1;
            // A per-client-best table with a policy does not go out in pages.
            let policy = (self.shape.kind(n) == Kind::Plain).then(|| {
                let mut policy = community_chain(0x0002_0000).policies[0].policy.clone();
                if deny != 0 {
                    let mut entry = policy.entries[0].clone();
                    entry.action = rustbgpd_policy::PolicyAction::Deny;
                    entry.match_local_pref_le = Some([0, 60, 110][deny]);
                    policy.entries.insert(0, entry);
                }
                PolicyChain::new(vec![policy])
            });
            let (out, rx) = mpsc::channel([1, 2, 64][self.next(3)]);
            let families = [&BOTH[..], &BOTH[..], &BOTH[..1]][self.next(3)];
            let mut client = Client::new(n, self.sessions, rx, families);
            client.policy.clone_from(&policy);
            client.joined = self.clock;
            self.session_up(n, families, false);
            self.settle_holds();
            self.clients.push(client);
            for message in registration(n, self.sessions, out, self.shape, families, policy, true) {
                self.send(message).await;
            }
            for family in BOTH {
                self.end_of_rib(n, family).await;
            }
        }
        for step in 0..80 {
            for _ in 0..self.next(6) {
                self.poll().await;
            }
            let n = 7 + u8::try_from(self.next(2)).unwrap();
            let client = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
            match self.next(12) {
                0..=2 => {
                    let count = [1, 3, 30, 60][self.next(4)];
                    self.announce(n, count).await;
                }
                3..=5 => {
                    let count = [1, 4, 12, 40][self.next(4)];
                    self.withdraw_run(n, count).await;
                }
                6 => self.announce(client, 6).await,
                7 => self.withdraw_run(client, 2).await,
                8 => {
                    let client = &mut self.clients[usize::from(client - 1)];
                    client.parked ^= true;
                    client.was_parked = true;
                }
                9 if self.shape.limits && step % 3 == 0 => {
                    let limit = [None, Some(20), Some(200)][self.next(3)];
                    self.limit(BTreeMap::from([(client, [limit; 2])])).await;
                }
                _ => {
                    self.resend(client).await;
                }
            }
        }
    }
}

fn resend_world(seed: u64) -> World {
    let limit = [None, None, Some(1_000), Some(4_000)][usize::try_from(seed % 4).unwrap()];
    World::shaped(seed, limit, |shape, pick| {
        shape.kinds = match pick(3) {
            0 => [Kind::Plain; 3],
            1 => [Kind::PerClientBest; 3],
            _ => [Kind::Plain, Kind::PerClientBest, Kind::Plain],
        };
        shape.control = pick(3) == 0;
        shape.reflector = false;
        shape.threshold = 1;
        shape.build = [1, usize::MAX][pick(2)];
        shape.page = 2 + pick(5);
    })
}

#[tokio::test(start_paused = true)]
async fn random_resends_beside_churn_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    // In seed 11,230 routes change between the end of a client's pass and
    // its marker, which waits for a full writer.
    let chosen = [11_230].into_iter().filter(|_| first == 0);
    for seed in (first..first + setting("HOLD_SEEDS", 60)).chain(chosen) {
        let mut world = resend_world(seed);
        world.resend_beside_churn().await;
        world.finish().await;
        world.compare();
        world.compare_denials().await;
    }
}

/// The histories above notice a marker that comes before a route that changed
/// between the join and the end of the pass.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "at End-of-RIB")]
async fn a_marker_before_the_last_routes_of_a_pass_is_noticed() {
    for seed in 0..60 {
        let mut world = resend_world(seed);
        world.extra = Extra::EarlyMarker;
        world.resend_beside_churn().await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Beside {
    Move(Move),
    Limit,
    Resend,
    Refresh,
    SecondHold,
    /// A client connects while the other family is out: its first table
    /// starts, and the rest of the release sends that table back.
    FirstTable,
    SecondFamily,
    TimerExpires,
}

impl World {
    /// Clients connect, then both senders bring rows into the hold. Clients
    /// from before the hold have an empty record and share the release's
    /// list. Neighbors 1 to 4 are awaited, so the first of them starts it.
    async fn waiting_clients(&mut self, clients: &[(u8, &[Family])], batches: usize) {
        for &(n, families) in clients {
            let policy = (self.next(3) == 0).then(|| community_chain(0x0002_0000));
            let policy = policy.filter(|_| self.shape.kind(n) == Kind::Plain);
            self.connect(n, families, policy).await;
        }
        self.join(7).await;
        self.join(8).await;
        for &(n, _) in clients {
            for family in BOTH {
                self.end_of_rib(n, family).await;
            }
        }
        for _ in 0..batches {
            for n in [7, 8] {
                self.announce(n, 60).await;
            }
        }
        for _ in 0..50 {
            self.poll().await;
        }
        assert!(self.holds.iter().all(Hold::holds_rows));
        assert!(self.clients.iter().all(|client| client.rows.is_empty()));
    }

    /// End the hold of `family` and stop once a client has its first rows.
    async fn halfway(&mut self, family: Family) {
        for n in [7, 8] {
            self.end_of_rib(n, family).await;
        }
        let before = self.clients[0].received;
        while self.clients[0].received == before {
            self.poll().await;
        }
        let sent = self.clients[0].received - before;
        assert!(sent < KEYS / 4, "{}: {sent} rows at once", self.context);
    }

    async fn beside(&mut self, event: Beside) {
        match event {
            Beside::Move(how) => {
                if matches!(how, Move::Clean) {
                    self.reload(None).await;
                } else {
                    self.drop_policy(6, how).await;
                }
            }
            Beside::Limit => {
                self.limit(BTreeMap::from([(6, [Some(9), Some(9)])])).await;
            }
            Beside::Resend => {
                let (reply, _) = oneshot::channel();
                self.send(RibUpdate::RefreshPeerOutbound {
                    peer: id(6),
                    reply,
                    done: None,
                })
                .await;
            }
            Beside::Refresh => {
                let client = self.clients.iter_mut().find(|client| client.n == 6);
                let client = client.unwrap();
                client.asked[0] += 1;
                let session_id = client.session;
                self.send(RibUpdate::RouteRefreshRequest {
                    queued: Arc::default(),
                    peer: id(6),
                    session_id,
                    afi: V4.0,
                    safi: V4.1,
                })
                .await;
            }
            Beside::SecondHold => self.failback(8).await,
            Beside::FirstTable => self.start_first_table(1).await,
            Beside::SecondFamily => {
                for n in [7, 8] {
                    self.end_of_rib(n, V6).await;
                }
            }
            Beside::TimerExpires => self.advance(Duration::from_mins(2)).await,
        }
    }
}

/// Each event in the middle of a release that shares its list, alone and
/// beside changes of listed and unlisted keys.
#[tokio::test(start_paused = true)]
async fn events_beside_a_shared_list_match_a_new_manager() {
    for event in [
        Beside::Move(Move::Clean),
        Beside::Move(Move::Batch),
        Beside::Move(Move::Paced),
        Beside::Move(Move::Single),
        Beside::Limit,
        Beside::Resend,
        Beside::Refresh,
        Beside::SecondHold,
        Beside::FirstTable,
        Beside::SecondFamily,
        Beside::TimerExpires,
    ] {
        for (seed, families) in [(1, &BOTH[..1]), (2, &BOTH[..1]), (3, &BOTH), (4, &BOTH)] {
            for other_first in [false, true] {
                let mut world = World::shaped(seed, None, |shape, _| {
                    shape.kinds = [Kind::Plain; 3];
                    shape.reflector = false;
                    shape.threshold = 1;
                    shape.build = 1;
                    shape.page = 2;
                });
                world.context = format!("{event:?} {families:?} {other_first} {}", world.context);
                world
                    .waiting_clients(&[(5, families), (6, families), (2, families)], 6)
                    .await;
                if other_first {
                    for n in [7, 8] {
                        world.end_of_rib(n, V6).await;
                    }
                    for _ in 0..400 {
                        world.poll().await;
                    }
                }
                let staged = event == Beside::SecondHold;
                if staged {
                    // The rows go out while one sender still owes a refresh.
                    world.failback(7).await;
                    world.announce(8, 60).await;
                }
                let before = list_keys();
                world.halfway(V4).await;
                assert!(other_first && families.len() == 2 || list_keys() > before);
                world.beside(event).await;
                for count in [0, 3, 12] {
                    world.announce(7, count).await;
                    world.withdraw(8, count).await;
                    world.poll().await;
                }
                world.finish().await;
                world.compare();
            }
        }
    }
}

/// The replacement session starts between pages of the second family.
#[tokio::test(start_paused = true)]
async fn random_reconnects_in_the_second_release_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    for seed in first..first + setting("HOLD_SEEDS", 16) {
        let mut world = World::shaped(seed, None, |shape, _| {
            shape.kinds = [Kind::Plain; 3];
            shape.reflector = false;
            shape.threshold = 1;
            shape.build = 1;
            shape.page = 2;
        });
        world.waiting_clients(&[(5, &BOTH), (6, &BOTH)], 6).await;
        let [one, two] = if seed.is_multiple_of(2) {
            [V4, V6]
        } else {
            [V6, V4]
        };
        for n in [7, 8] {
            world.end_of_rib(n, one).await;
        }
        for _ in 0..400 {
            world.poll().await;
        }
        world.halfway(two).await;
        world.leave(6, false).await;
        world.join(6).await;
        for _ in 0..3 {
            let [a, b] = [[7, 8], [8, 7]][world.next(2)];
            world.announce(a, 12).await;
            world.withdraw(b, 8).await;
            world.reload(Some(6)).await;
        }
        world.finish().await;
        world.compare();
    }
}

fn list_keys() -> usize {
    let work = crate::manager::slice_timing::group_work();
    work.get("release_list_keys").copied().unwrap_or(0)
}

/// Clients of all kinds wait in the hold of one or both families. While the
/// release goes to them in small pages, anything can happen.
#[tokio::test(start_paused = true)]
async fn random_shared_releases_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    let (mut shared, mut count) = (0, 0);
    let mut causes = BTreeMap::new();
    live_family::LINKS.set([0; 3]);
    for seed in first..first + setting("HOLD_SEEDS", 60) {
        let limit = [None, None, None, Some(6_000)][usize::try_from(seed % 4).unwrap()];
        let mut world = World::shaped(seed, limit, |shape, pick| {
            shape.page = 2 + pick(12);
            shape.failback = true;
            shape.control = pick(4) == 0;
            shape.blackholes = pick(3) == 0;
            shape.local |= shape.blackholes;
            shape.deny = pick(3) == 0;
        });
        let families = [&BOTH[..1], &BOTH[1..], &BOTH[..]];
        // An awaited neighbor without a family would end that hold early.
        let clients = [5, 6, 1, 2, 3, 4].map(|n| {
            let family = if n > 4 { world.next(3) } else { 2 };
            (n, families[family])
        });
        let clients = &clients[..2 + world.next(5)];
        let batches = 1 + world.next(5);
        let before = list_keys();
        world.waiting_clients(clients, batches).await;
        let family = BOTH[world.next(2)];
        for n in [7, 8] {
            world.end_of_rib(n, family).await;
        }
        for _ in 0..setting("HOLD_STEPS", 50) {
            for _ in 0..world.next(3) {
                world.poll().await;
            }
            world.step().await;
        }
        world.finish().await;
        world.compare();
        world.fallbacks(&mut causes);
        shared += usize::from(list_keys() > before);
        count += 1;
    }
    eprintln!("{shared} of {count} histories shared a list; fallbacks {causes:?}");
    let [linked, _, left] = live_family::LINKS.get();
    eprintln!("{linked} turns with two lists, {left} times one outlived the other");
    assert!(linked > 0 && left > 0, "{linked} {left}");
    assert!(shared * 4 > count * 3, "{shared} of {count}");
}

/// Loc-RIB rows a policy move of client 6 reads to learn whether its new table
/// can have a held route. IPv4 waits and has routes from before the hold. With
/// `table_in_use` IPv6 waits too.
async fn rows_read_for_a_move(families: &[Family], table_in_use: bool) -> usize {
    let read = || {
        let work = crate::manager::slice_timing::group_work();
        work.get("held_policy_exposed").copied().unwrap_or(0)
    };
    let mut world = World::new(4, None, false);
    world.shape.kinds = [Kind::Plain; 3];
    let policy = |tag: u32| Some(community_chain(0x0002_0000 + tag));
    world.connect(5, &BOTH, policy(1)).await;
    world.announce(5, 60).await;
    world.connect(2, &BOTH[..1], policy(2)).await;
    if table_in_use {
        world.connect(1, families, None).await;
    }
    world.connect(6, families, policy(3)).await;
    let held = [0, 1].map(|slot| world.holds[slot].holds_rows());
    assert_eq!(held, [true, table_in_use], "client 1 has both families");
    let before = read();
    assert!(!world.drop_policy(6, Move::Batch).await);
    let rows = read() - before;
    for _ in 0..50 {
        world.poll().await;
    }
    world.finish().await;
    world.compare();
    rows
}

#[tokio::test(start_paused = true)]
async fn a_move_of_clients_without_a_held_family_does_not_look_for_held_routes() {
    assert_eq!(rows_read_for_a_move(&BOTH[1..], false).await, 0);
    // A client that has the family needs the answer.
    assert_ne!(rows_read_for_a_move(&BOTH, false).await, 0);
}

// The group that client 1 is in was built in the hold, without a held route.
#[tokio::test(start_paused = true)]
async fn a_move_to_a_table_in_use_does_not_read_the_loc_rib() {
    assert_eq!(rows_read_for_a_move(&BOTH, true).await, 0);
}
