//! Export-policy reloads whose cohort includes members still in their initial
//! replay. Only a successful paged commit can include a joiner that finished
//! cleanly during the build. Fallbacks leave it for its own command.
//!
//! Each case sends the peer manager's messages, in its order, to the real
//! actor, and polls it one turn at a time. Its validity (setup, the replays,
//! every member's exact routes, one End-of-RIB behind the whole table) is
//! judged apart from its required work, so a build that is not paged fails
//! only its required work. These are work counts, not times.

#![expect(
    clippy::large_futures,
    reason = "each case is one future, and stays on its own stack"
)]

use super::super::eor_grace::grace;
use super::super::exportability::MockExactExportEncoder;
use super::super::lifecycle::{test_peer_up, test_routes_received};
use super::commit_source_retirement::RS_ASN;
use super::*;
use crate::manager::{DIRTY_RESYNC_INTERVAL, GROUP_TABLE_BUILD_ROW, slice_timing};
use crate::update::{NeighborRibSnapshot, PeerExportPolicyRestoreReceipt, RibSummaryQuery};
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::task::Poll;

const OLD: u32 = 0xFDE8_2101;
const NEW: u32 = 0xFDE8_2102;
/// Above the 10,000-row production thresholds for paced reloads and replays.
const ROWS: u32 = 12_288;
/// `0:65000`, "do not announce to AS 65000", which every member is in.
const SUPPRESS_MEMBERS: u32 = 65_000;

/// Source, path ID, next hop, `LOCAL_PREF` and communities of each held route.
type Wire = BTreeMap<Prefix, (PeerId, u32, IpAddr, u32, Vec<u32>)>;

/// What happens between two pages of the ready members' build.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Event {
    Quiet,
    /// The joiner reads the rest of its table. Its replay ends.
    ReplayEnds,
    /// The same, for a joiner whose End-of-RIB a restart window withholds.
    MarkerWithheld,
    /// The joiner's proof cannot admit a new route. It falls back to dirty,
    /// and still owes its End-of-RIB.
    JoinerFallsBack,
    JoinerReplaced,
    JoinerDeleted,
    ReadyGone,
    ReadyDeparts,
    ReadyReplaced,
    /// The ready member at this place missed a change. The resync tick moves
    /// it into a paced reconcile, which its full writer then parks.
    ReadyReconciles(usize),
    /// One changed and one withdrawn route.
    Routes,
    /// The peer manager stops waiting for the reply, then rolls back.
    ReplyClosed,
    /// 8,192 new routes in one message. Its chunks interleave with the
    /// build's pages, which repair them.
    Burst,
    /// An outbound prefix limit for the first ready member. Its prepare and
    /// apply wait behind the build, so the limits the commit reads are the
    /// ones it accepted.
    LimitChange,
    /// The routes' source goes down.
    SourceDeparts,
    /// New VRP and ASPA tables.
    Validation,
    /// The private member goes down. Its departure withdraws its route and
    /// frees its private table in pages.
    PrivateDeparts,
}
use Event::{
    Burst, JoinerDeleted, JoinerFallsBack, JoinerReplaced, LimitChange, MarkerWithheld,
    PrivateDeparts, Quiet, ReadyDeparts, ReadyGone, ReadyReconciles, ReadyReplaced, ReplayEnds,
    ReplyClosed, Routes, SourceDeparts, Validation,
};

/// How a joiner waits, other than for its held replay page.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Joiner {
    /// It keeps a replay page live, like a slow writer.
    Parked,
    /// It reads nothing, and its writer fills.
    Full,
}

/// The actor's state at the top of a loop.
#[derive(Clone, Default)]
struct Turn {
    accepted: bool,
    replaying: Vec<PeerId>,
    dirty: Vec<PeerId>,
    /// Members still owed an End-of-RIB.
    owed: Vec<PeerId>,
    sessions: HashMap<PeerId, u64>,
    /// Messages not handled yet, and the part of them the actor has received
    /// and kept, at the queue's head or in the window beside it.
    backlog: [usize; 2],
    /// Members moved on the shared delta so far.
    shared: usize,
    /// The first joiner's live summary row.
    row: Option<NeighborRibSnapshot>,
    /// Whole-table resyncs and synchronously built rows so far.
    work: [usize; 2],
    limited: usize,
    /// A departure job is live.
    departing: bool,
}

thread_local! {
    /// The latest loop, and the first and last ones of the accepted build.
    static TURNS: RefCell<[Option<Turn>; 3]> = RefCell::default();
    /// Whole-table resyncs and synchronously built rows in the turn that
    /// ended the first accepted build.
    static COMMIT: std::cell::Cell<Option<[usize; 2]>> = const { std::cell::Cell::new(None) };
    /// A message waited behind a live departure job before any build.
    static BEHIND_DEPARTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn watch(manager: &RibManager) {
    let mut peers: Vec<_> = manager.outbound_peers.keys().copied().collect();
    peers.sort_unstable();
    let all = |held: &dyn Fn(PeerId) -> bool| peers.iter().copied().filter(|&p| held(p)).collect();
    let turn = Turn {
        accepted: manager.accepted_reload_build(),
        replaying: all(&|peer| manager.is_initial_member_replay(peer)),
        dirty: all(&|peer| manager.dirty_peers.contains(&peer)),
        owed: all(&|peer| manager.eor.owes_peer(peer)),
        sessions: manager.outbound_session_ids.clone(),
        backlog: [manager.primary_backlog(), manager.parked.len()]
            .map(|queued| queued + manager.first_group_deferred_intents.len()),
        shared: manager
            .policy_transition_stats
            .batched_authoritative_shared_members,
        row: (peers.contains(&joiner(0))).then(|| manager.neighbor_rib_snapshot(joiner(0))),
        work: [manager.adj_rib_out_commit_stats.resync_builds, work()[1]],
        limited: manager.outbound_prefix_limits.len(),
        departing: manager.source_departure.is_some(),
    };
    if turn.departing && turn.backlog[0] > 0 && !turn.accepted {
        BEHIND_DEPARTURE.set(true);
    }
    TURNS.with_borrow_mut(|[latest, first, last]| {
        if let Some(previous) = latest.as_ref().filter(|t| t.accepted && !turn.accepted)
            && COMMIT.get().is_none()
        {
            let [resyncs, rows] = previous.work;
            COMMIT.set(Some([turn.work[0] - resyncs, turn.work[1] - rows]));
        }
        if turn.accepted {
            first.get_or_insert_with(|| turn.clone());
            *last = Some(turn.clone());
        }
        *latest = Some(turn);
    });
}

fn latest() -> Turn {
    TURNS.with_borrow(|turns| turns[0].clone().unwrap_or_default())
}

/// Private reload pages and synchronously built rows so far.
fn work() -> [usize; 2] {
    let built = slice_timing::checkpoints();
    [
        crate::manager::first_group_build::authoritative_reload_build_pages(),
        built.get(GROUP_TABLE_BUILD_ROW).copied().unwrap_or(0),
    ]
}

/// Nonzero clean-transition outcomes and paced fallbacks (cause/job).
fn metrics(metrics: &BgpMetrics) -> BTreeMap<String, f64> {
    let mut all = BTreeMap::new();
    for family in metrics.registry().gather() {
        let name = family.name();
        if name == "bgp_rib_paced_fallback_total" || name == "bgp_rib_policy_transition_total" {
            for metric in family.get_metric() {
                let labels = metric.get_label().iter();
                let labels: Vec<_> = labels.map(|l| l.value().to_owned()).collect();
                all.insert(labels.join("/"), metric.get_counter().get_value());
            }
        }
    }
    all.retain(|_, value| *value > 0.0);
    all
}

fn row(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0xC633_0000 + (index << 8)), 24)
}

/// Row count, old and new policies, and how many rows those policies tag.
struct Table {
    rows: u32,
    policies: [PolicyChain; 2],
    tagged: u32,
    /// The last rows, which carry `LOCAL_PREF` 50 and which both policies deny.
    denied: u32,
}

impl Table {
    fn all_rows(rows: u32) -> Self {
        let policies = [OLD, NEW].map(community_chain);
        Self {
            rows,
            policies,
            tagged: rows,
            denied: 0,
        }
    }

    /// Both policies deny the last `denied` rows and tag every other one. The
    /// denials are stable across the reload.
    fn denials(rows: u32, denied: u32) -> Self {
        let policies = [OLD, NEW].map(|tag| {
            let mut deny = deny_statement(row(0));
            deny.prefix = None;
            deny.match_local_pref_le = Some(50);
            let permit = community_chain(tag).policies.remove(0).policy.entries;
            let entries = [vec![deny], permit].concat();
            let default_action = PolicyAction::Deny;
            PolicyChain::new(vec![Policy {
                entries,
                default_action,
            }])
        });
        Self {
            rows,
            policies,
            tagged: rows,
            denied,
        }
    }

    /// Only row 0 differs, so the shared delta cannot supply a row that a
    /// partial replay is missing.
    fn one_row(rows: u32) -> Self {
        let policies = [OLD, NEW].map(|tag| {
            let mut first = deny_statement(row(0));
            first.action = PolicyAction::Permit;
            first.modifications.communities_add.push(tag);
            let (entries, default_action) = (vec![first], PolicyAction::Permit);
            PolicyChain::new(vec![Policy {
                entries,
                default_action,
            }])
        });
        Self {
            rows,
            policies,
            tagged: 1,
            denied: 0,
        }
    }

    fn is_denied(&self, index: u32) -> bool {
        index >= self.rows - self.denied
    }

    /// What a member holds under the policy that adds `tag`.
    fn wire(&self, tag: u32, rs: Option<u32>) -> Wire {
        let source = peer_v4(OVERLAP_SOURCE);
        let tags = |i| if i < self.tagged { vec![tag] } else { vec![] };
        (0..self.rows)
            .filter(|&i| (rs.is_none() || i != 1) && !self.is_denied(i))
            .map(|i| (Prefix::V4(row(i)), (source, 0, source.addr(), 100, tags(i))))
            .collect()
    }
}

struct Feed {
    peer: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    wire: Wire,
    /// Routes announced, routes withdrawn and End-of-RIB markers.
    sent: [usize; 3],
    /// What the member held at its End-of-RIB.
    at_marker: Wire,
    /// A joiner's replay page, kept with its operation like a slow writer.
    held: Option<OutboundRouteUpdate>,
    /// This member's writer is full and reads nothing.
    full: bool,
    /// Every prefix ever announced to this member.
    seen: BTreeSet<Prefix>,
}

impl Feed {
    fn new(peer: PeerId, rx: mpsc::Receiver<OutboundRouteUpdate>) -> Self {
        Self {
            peer,
            rx,
            wire: Wire::new(),
            sent: [0; 3],
            at_marker: Wire::new(),
            held: None,
            full: false,
            seen: BTreeSet::new(),
        }
    }

    fn fold(&mut self, update: &OutboundRouteUpdate) {
        assert!(update.next_hop_override.iter().all(Option::is_none));
        for (prefix, _) in update.unicast_withdrawals() {
            self.wire.remove(prefix);
            self.sent[1] += 1;
        }
        for r in update.announce.iter() {
            if update.announce_source_exclusion != Some(r.peer) {
                let tags = r.communities().to_vec();
                let value = (r.peer, r.path_id, r.next_hop, r.local_pref(), tags);
                self.wire.insert(r.prefix, value);
                self.seen.insert(r.prefix);
                self.sent[0] += 1;
            }
        }
        if !update.end_of_rib.is_empty() {
            self.sent[2] += update.end_of_rib.len();
            self.at_marker.clone_from(&self.wire);
        }
    }

    fn read(&mut self) {
        while self.held.is_none()
            && !self.full
            && let Ok(update) = self.rx.try_recv()
        {
            self.fold(&delivered(update));
        }
    }
}

/// Members register on an empty table, then one source sends every row. For
/// RS-control members, row 1 carries a control community that suppresses it.
fn fleet(table: &Table, n: usize, rs: Option<u32>) -> (RibManager, Vec<Feed>) {
    let (mut manager, peers, outputs) =
        direct_clean_transition_fixture(&table.policies[0], n, 0, None, rs);
    manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
    manager.advance_pending_initial_registration();
    assert!(manager.pending_initial_registrations.is_empty());
    let outputs = peers.into_iter().zip(outputs);
    let mut feeds: Vec<_> = outputs.map(|(peer, rx)| Feed::new(peer, rx)).collect();
    for first in (0..table.rows).step_by(1024) {
        let page = first..table.rows.min(first + 1024);
        let page = page.map(|index| {
            let lp = if table.is_denied(index) { 50 } else { 100 };
            let mut route = make_route_with_lp(row(index), OVERLAP_SOURCE, lp);
            if rs.is_some() && index == 1 {
                let mut attributes: Vec<_> = route.attributes.iter().cloned().collect();
                attributes.push(PathAttribute::Communities(vec![SUPPRESS_MEMBERS]));
                route.attributes = AttrSet::new(attributes);
            }
            route
        });
        churn_fixture_source(&mut manager, page.collect(), vec![]);
        feeds.iter_mut().for_each(Feed::read);
    }
    assert_eq!(manager.loc_rib.len(), table.rows as usize);
    for feed in &mut feeds {
        feed.sent = [0; 3];
    }
    (manager, feeds)
}

fn session(peer: PeerId, id: u64, policy: &PolicyChain, rs: Option<u32>) -> (Vec<RibUpdate>, Feed) {
    let (output, rx) = mpsc::channel(8);
    let mut up = test_peer_up(peer, id, output);
    let RibUpdate::PeerUp {
        export_policy,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *export_policy = Some(policy.clone());
    (*is_ebgp, *route_reflector_client) = (false, true);
    let encoder = super::super::super::permissive_test_exact_export_encoder();
    let mut messages = vec![
        RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: id,
            encoder,
        },
        up,
    ];
    if rs.is_some() {
        messages.insert(
            0,
            RibUpdate::SetPeerRsControl {
                peer,
                session_id: id,
                rs_control_asn: rs,
            },
        );
    }
    (messages, Feed::new(peer, rx))
}

/// An ungrouped member with a peer-specific policy.
fn private() -> PeerId {
    peer_v4(Ipv4Addr::new(10, 42, 2, 1))
}

fn private_down() -> RibUpdate {
    RibUpdate::PeerDown {
        peer: private(),
        session_id: 0,
    }
}

fn joiner(n: usize) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 42, 1, u8::try_from(n + 1).unwrap()))
}

/// Advance the replays, and hold the page that brings this member to `rows`.
fn hold_page(manager: &mut RibManager, mut feed: Feed, rows: usize) -> Feed {
    for _ in 0..1024 {
        manager.advance_pending_initial_registration();
        feed.held = feed.rx.try_recv().ok();
        if let Some(page) = feed.held.take() {
            feed.fold(&page);
            if feed.wire.len() >= rows {
                feed.held = Some(page);
                return feed;
            }
        }
        // A page that was sent lets its member take another turn.
        manager.wake_initial_member_replay();
    }
    panic!("{} stopped at {} rows", feed.peer, feed.wire.len());
}

/// Register joiner `n` and hold the replay page that brings it to `rows`.
fn join(manager: &mut RibManager, case: &Case, n: usize, rows: usize) -> Feed {
    let (up, feed) = session(joiner(n), 0, &case.table.policies[0], case.rs);
    if case.event == MarkerWithheld {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: feed.peer,
            session_id: 0,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: vec![],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
    }
    for message in up {
        manager.handle_update(message);
    }
    let mut feed = hold_page(manager, feed, rows);
    if case.joiner == Joiner::Full {
        let page = feed.held.take().unwrap();
        feed.fold(&page);
        feed.full = true;
        for _ in 0..64 {
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
        }
    }
    feed
}

/// Every authoritative command's reply, as the members it handed back.
enum Reply {
    Batch(oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>),
    Restore(
        oneshot::Receiver<
            Result<Vec<PeerExportPolicyRestoreReceipt>, crate::update::RibCommandError>,
        >,
    ),
}

impl Reply {
    fn poll(&mut self) -> Option<Vec<PeerId>> {
        match self {
            Self::Batch(rx) => rx.try_recv().ok().map(Result::unwrap),
            Self::Restore(rx) => rx.try_recv().ok().map(|receipts| {
                // Receipts are newest first.
                let receipts = receipts.unwrap().into_iter().rev();
                let deferred = receipts
                    .filter(|r| matches!(r, PeerExportPolicyRestoreReceipt::Deferred { .. }));
                deferred.map(|r| r.peer()).collect()
            }),
        }
    }
}

type LimitReplies = (
    oneshot::Receiver<Result<(), Vec<crate::update::OutboundPrefixLimitViolation>>>,
    oneshot::Receiver<Result<(), String>>,
);

struct Run {
    tx: mpsc::Sender<RibUpdate>,
    actor: std::pin::Pin<Box<dyn Future<Output = RibManager>>>,
    feeds: Vec<Feed>,
    /// Every target, in the caller's order. A deleted one stays listed.
    targets: Vec<PeerId>,
    /// The limit change's prepare and apply replies.
    limits: Vec<LimitReplies>,
}

/// Send one command and poll the actor until its reply.
macro_rules! command {
    ($run:ident, $command:ident { $($field:ident: $value:expr),* }) => {{
        let (reply, mut response) = oneshot::channel();
        $run.send(RibUpdate::$command { $($field: $value,)* reply });
        $run.until(stringify!($command), |_| response.try_recv().ok()).await.unwrap()
    }};
}

impl Run {
    fn send(&self, message: RibUpdate) {
        self.tx.try_send(message).unwrap();
    }

    /// Poll the actor one turn at a time until `done` returns a value.
    async fn until<T>(&mut self, step: &str, mut done: impl FnMut(&[Feed]) -> Option<T>) -> T {
        let polls = poll_fn(|cx| {
            assert!(self.actor.as_mut().poll(cx).is_pending());
            self.feeds.iter_mut().for_each(Feed::read);
            done(&self.feeds).map_or(Poll::Pending, Poll::Ready)
        });
        let result = tokio::time::timeout(Duration::from_secs(60), polls).await;
        // A held page must keep its session's replay from sending another.
        let mut held = self.feeds.iter().filter(|feed| feed.held.is_some());
        assert!(held.all(|feed| feed.rx.is_empty()), "{step}");
        result.unwrap_or_else(|_| panic!("{step} timed out"))
    }

    /// Each session's accepted policy reaches the RIB before any batch.
    fn accept_policy(&self, policy: &PolicyChain) {
        for &peer in &self.targets {
            let (session_id, export_policy) = (0, Some(policy.clone()));
            self.send(RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id,
                export_policy,
            });
        }
    }

    /// The peer manager's messages before its authoritative command. Returns
    /// whether the clean transition committed.
    async fn clean(&mut self, policy: &PolicyChain) -> bool {
        use crate::update::ExportPolicyCohortOutcome::Committed;

        let (peer, export_policy) = (self.targets[0], || Some(policy.clone()));
        let _preparation = command! { self, PrepareExportPolicyDestination {
            preparation: None, peer: peer, export_policy: export_policy()
        } };
        self.accept_policy(policy);
        let replacements = batch_replacements(&self.targets, policy);
        let outcome = command! { self, ReplacePeerExportPolicies { preparation: None, replacements: replacements } };
        if outcome == Committed {
            return true;
        }
        let export_policy = export_policy();
        self.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer,
            export_policy,
            prepared_batch: None,
        });
        false
    }

    fn batch(&self, policy: &PolicyChain, restore: bool) -> Reply {
        let replacements = batch_replacements(&self.targets, policy);
        if restore {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            Reply::Restore(response)
        } else {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            Reply::Batch(response)
        }
    }

    /// Give each member handed back its own command. Returns whether every
    /// command settled its member.
    async fn paced(&mut self, deferred: &[PeerId], policy: &PolicyChain, restore: bool) -> bool {
        let mut settled = true;
        for &peer in deferred {
            let replacements = batch_replacements(&[peer], policy);
            let outcome = if restore {
                command! { self, RestorePacedExportPolicies {
                    replacements: replacements, cost: None
                } }
            } else {
                command! { self, ApplyPacedExportPolicies {
                    replacements: replacements, cost: None
                } }
            };
            let done = outcome.applied + outcome.skipped.len();
            settled &= (done, outcome.pending) == (1, vec![]);
        }
        settled
    }

    fn change_limit(&mut self, peer: PeerId, rows: u32) {
        let mut config = crate::update::OutboundPrefixLimitConfig::default();
        let limit = crate::update::OutboundPrefixLimitPair {
            ipv4: std::num::NonZeroU32::new(4 * rows),
            ipv6: None,
        };
        config.neighbors.insert(peer.endpoint().unwrap(), limit);
        let (reply, prepared) = oneshot::channel();
        let (txn, activate) = (1, true);
        self.send(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply });
        let (reply, applied) = oneshot::channel();
        self.send(RibUpdate::ApplyOutboundPrefixLimits {
            txn,
            activate,
            reply,
        });
        self.limits.push((prepared, applied));
    }

    /// Apply the event to the member at `place`, and any route change to
    /// `wire`. Returns the reply of a rollback it starts.
    fn apply(&mut self, case: &Case, place: usize, wire: &mut Wire) -> Option<Reply> {
        let (peer, new) = (self.feeds[place].peer, &case.table.policies[1]);
        let down = RibUpdate::PeerDown {
            peer,
            session_id: 0,
        };
        let source = peer_v4(OVERLAP_SOURCE);
        match case.event {
            Quiet => {}
            // Each session's old policy again, then the rollback's batch.
            ReplyClosed => {
                self.accept_policy(&case.table.policies[0]);
                return Some(self.batch(&case.table.policies[0], true));
            }
            ReplayEnds | MarkerWithheld => self.feeds[place].held = None,
            JoinerFallsBack => {
                // The joiner's prepared proof has no slot for a new prefix.
                let index = case.table.rows;
                let value = (source, 0, source.addr(), 100, vec![]);
                wire.insert(Prefix::V4(row(index)), value);
                let route = make_route_with_lp(row(index), OVERLAP_SOURCE, 100);
                self.send(test_routes_received(source, vec![route]));
                self.feeds.iter_mut().for_each(|feed| feed.held = None);
            }
            // An old session's channel closes before its queued end is read.
            JoinerReplaced | ReadyReplaced => {
                let (up, feed) = session(peer, 1, new, case.rs);
                self.feeds[place] = feed;
                self.send(down);
                for message in up {
                    self.send(message);
                }
            }
            ReadyGone | ReadyDeparts => {
                drop(self.feeds.remove(place));
                self.send(down);
            }
            JoinerDeleted => {
                drop(self.feeds.remove(place));
                self.send(down);
                let (label, keep_series) = (None, false);
                self.send(RibUpdate::PeerDeleted {
                    peer,
                    label,
                    keep_series,
                });
            }
            Burst => {
                let rows = case.table.rows..case.table.rows + 8192;
                let routes = rows.map(|index| {
                    let value = (source, 0, source.addr(), 100, vec![]);
                    wire.insert(Prefix::V4(row(index)), value);
                    make_route_with_lp(row(index), OVERLAP_SOURCE, 100)
                });
                self.send(test_routes_received(source, routes.collect()));
            }
            LimitChange => self.change_limit(peer, case.table.rows),
            SourceDeparts => {
                wire.clear();
                self.send(RibUpdate::PeerDown {
                    peer: source,
                    session_id: 0,
                });
            }
            PrivateDeparts => self.send(private_down()),
            Validation => {
                let vrps = rustbgpd_rpki::RpkiTableUpdate {
                    table: Arc::new(rustbgpd_rpki::VrpTable::new(vec![])),
                    delta: None,
                };
                let aspas = rustbgpd_rpki::AspaTableUpdate {
                    table: Arc::new(rustbgpd_rpki::AspaTable::new(vec![])),
                    changed_customer_asns: None,
                };
                self.send(RibUpdate::ValidationTables {
                    update: rustbgpd_rpki::ValidationTableUpdate {
                        vrps: Some(vrps),
                        aspas: Some(aspas),
                    },
                    admission: None,
                });
            }
            Routes | ReadyReconciles(_) => {
                // Both routes are ones a joiner has already been sent.
                let sent = self.feeds.iter().find(|feed| feed.held.is_some());
                let sent = sent.unwrap_or(&self.feeds[place]).wire.keys().copied();
                let sent: Vec<_> = sent.take(2).collect();
                let Prefix::V4(changed) = sent[0] else {
                    unreachable!()
                };
                let route = make_route_with_lp(changed, OVERLAP_SOURCE, 150);
                let mut update = test_routes_received(source, vec![route]);
                if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
                    withdrawn.push((sent[1], 0));
                }
                wire.get_mut(&sent[0]).unwrap().3 = 150;
                wire.remove(&sent[1]);
                self.send(update);
            }
        }
        None
    }

    /// `peer`'s operator summary, whether it was read during the build, and
    /// the live row in the same loop.
    async fn summary(
        &mut self,
        lane: &mpsc::Sender<RibSummaryQuery>,
        peer: PeerId,
    ) -> (NeighborRibSnapshot, bool, NeighborRibSnapshot) {
        let (reply, mut rows) = oneshot::channel();
        lane.try_send(RibSummaryQuery::NeighborRibSnapshots {
            peers: vec![peer],
            comparison: None,
            include_retained: crate::RetainedRows::None,
            reply,
        })
        .unwrap();
        self.until("summary", |_| {
            let (read, turn) = (rows.try_recv().ok()?.snapshots.remove(0), latest());
            Some((read, turn.accepted, turn.row.unwrap()))
        })
        .await
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent dimension of one case"
)]
struct Case {
    ready: usize,
    /// The joiners' places among the targets. Without one, the peer manager
    /// sends only the authoritative command.
    joiners: &'static [usize],
    event: Event,
    table: Table,
    /// A member that has its whole table, and whose paced reconcile is
    /// already resending it when the commands arrive. It owes no End-of-RIB.
    reconciling: Option<usize>,
    /// The reconciling member's rewind is still pending at acceptance.
    rewind: bool,
    joiner: Joiner,
    /// RS control, with one row suppressed toward every member.
    rs: Option<u32>,
    /// The private member goes down before the commands, and its departure
    /// job is still freeing its private table when they arrive.
    depart_first: bool,
    /// The batch is itself a rollback's, to a policy no group holds.
    restore: bool,
    /// Roll back after the batch replies and before its handed-back members'
    /// commands. [`ReplyClosed`] always rolls back.
    rollback: bool,
}

fn case(ready: usize, joiners: &'static [usize], event: Event) -> Case {
    Case {
        ready,
        joiners,
        event,
        table: Table::one_row(ROWS),
        reconciling: None,
        rewind: false,
        joiner: Joiner::Parked,
        rs: None,
        depart_first: false,
        restore: false,
        rollback: event == ReplyClosed,
    }
}

#[derive(Debug)]
struct Outcome {
    case: String,
    /// Failed validity checks. An empty list is a valid case.
    invalid: Vec<&'static str>,
    pages: usize,
    /// Synchronous rows up to the batch's reply, and in the case.
    built: [usize; 2],
    /// Reload-build fallbacks when the batch replied, or before a rollback.
    reload: Vec<String>,
    metrics: BTreeMap<String, f64>,
    /// The event took effect, and a later build page followed it.
    landed: bool,
    /// Whole-table resyncs and synchronously built rows in the turn that
    /// ended the first accepted build.
    commit: Option<[usize; 2]>,
    /// Limited members at the build's last turn, and at the end.
    limited: [usize; 2],
    /// A command waited behind a live departure job, and whether one was
    /// still live when the build was accepted.
    behind_departure: bool,
    departing_at_entry: Option<bool>,
    /// Pages of a departure's private tables.
    private_pages: u64,
    /// Each target's export-denial history entries at the end.
    denials: Vec<usize>,
    /// Members handed back, and members moved on the shared delta.
    deferred: Vec<PeerId>,
    shared: usize,
    joined: Vec<PeerId>,
    others: Vec<PeerId>,
}

#[expect(clippy::too_many_lines, reason = "one reload, checked in order")]
async fn run(case: Case) -> Outcome {
    let Case {
        ready,
        joiners,
        event,
        ref table,
        reconciling,
        rewind,
        joiner: _,
        rs,
        depart_first,
        restore,
        rollback,
    } = case;
    let [old, new] = &table.policies;
    let mut wire = table.wire(if rollback { OLD } else { NEW }, rs);
    let (mut manager, mut feeds) = fleet(table, ready.max(1), rs);
    // The first ready member also originates a route. Every surviving
    // writer must see exactly one withdrawal, including after a group move.
    let leaves = matches!(event, ReadyGone | ReadyDeparts | ReadyReplaced);
    if leaves {
        let peer = feeds[0].peer;
        let IpAddr::V4(addr) = peer.addr() else {
            unreachable!()
        };
        let prefix = row(table.rows + 1);
        manager.handle_update(test_routes_received(
            peer,
            vec![make_route_with_lp(prefix, addr, 100)],
        ));
        while manager.process_next_route_chunk() {}
        feeds.iter_mut().for_each(Feed::read);
        assert!(
            feeds[1..]
                .iter()
                .all(|f| f.wire.contains_key(&Prefix::V4(prefix)))
        );
    }
    if event == MarkerWithheld {
        manager = manager.with_eor_grace(grace(&[joiner(0)]));
    }
    // An ungrouped member that holds the whole table in its private
    // Adj-RIB-Out and announces one route of its own, which its departure
    // withdraws.
    let departs = event == PrivateDeparts || depart_first;
    let private_feed = departs.then(|| {
        let (up, mut feed) = session(private(), 0, &peer_context_chain(), None);
        for message in up {
            manager.handle_update(message);
        }
        for _ in 0..1024 {
            manager.advance_pending_initial_registration();
            if manager.loc_rib.first_table_open(private()) || manager.resync_tick_pending() {
                manager.resync_dirty_peers_bounded();
            }
            feed.read();
            if !manager.pending_initial_registrations.contains(&private())
                && !manager.loc_rib.first_table_open(private())
                && !manager.resync_tick_pending()
            {
                break;
            }
        }
        let IpAddr::V4(addr) = private().addr() else {
            unreachable!()
        };
        let route = make_route_with_lp(row(table.rows + 1), addr, 100);
        manager.handle_update(test_routes_received(private(), vec![route]));
        while manager.process_next_route_chunk() {}
        feeds.iter_mut().for_each(Feed::read);
        feed
    });
    // Capture baseline metrics after private setup finishes.
    let registered = metrics(&manager.metrics);
    // A joiner whose replay ends during the build starts near its end.
    let near = if matches!(event, ReplayEnds | MarkerWithheld | ReadyDeparts) {
        table.rows as usize / 4 * 3
    } else {
        1
    };
    let joining = (0..joiners.len()).map(|n| join(&mut manager, &case, n, near));
    let joining: Vec<_> = joining.collect();
    if event == JoinerFallsBack {
        // Every proof keeps what it holds, and none can grow.
        let bytes = manager.pending_group_admitted.bytes();
        manager.pending_group_admitted.set_test_daemon_limit(bytes);
    }
    if ready == 0 {
        // Leave only the joiners in the group.
        let (peer, session_id) = (feeds.remove(0).peer, 0);
        manager.handle_update(RibUpdate::PeerDown { peer, session_id });
    }
    for (&place, feed) in joiners.iter().zip(joining) {
        feeds.insert(place, feed);
    }
    let behind = match event {
        ReadyReconciles(place) => Some((place, 8)),
        _ => reconciling.map(|place| (place, 10)),
    };
    if let Some((place, changes)) = behind {
        // Eight changes fill this member's writer. It misses two more. Each
        // change cancels the one before it.
        feeds[place].full = true;
        for n in 0..changes {
            let route = make_route_with_lp(row(2), OVERLAP_SOURCE, 101 - n % 2);
            churn_fixture_source(&mut manager, vec![route], vec![]);
            feeds.iter_mut().for_each(Feed::read);
        }
    }
    if let Some(place) = reconciling {
        let mut feed = feeds.remove(place);
        feed.full = false;
        feed.read();
        manager.resync_dirty_peers_bounded();
        assert!(manager.is_initial_member_replay(feed.peer));
        if !rewind {
            feed = hold_page(&mut manager, feed, 1);
        }
        feeds.insert(place, feed);
    }
    let targets: Vec<_> = feeds.iter().map(|feed| feed.peer).collect();
    let (joined, others): (Vec<_>, Vec<_>) =
        (targets.iter()).partition(|&&peer| (0..joiners.len()).any(|n| joiner(n) == peer));
    let source = manager.grouped_member_of(targets[0]);
    let registry = manager.metrics.clone();
    let mut invalid = Vec::new();
    let mut check = |name, ok: bool| invalid.extend((!ok).then_some(name));
    let grouped = |&peer: &PeerId| manager.grouped_member_of(peer) == source;
    let idle = manager.dirty_peers.is_empty() && metrics(&registry) == registered;
    check(
        "setup",
        source.is_some() && targets.iter().all(grouped) && idle,
    );
    if departs {
        let held = manager
            .adj_ribs_out
            .get(&private())
            .map_or(0, AdjRibOut::len);
        let own = Prefix::V4(row(table.rows + 1));
        // A joiner's held replay has not reached it.
        let sent = |feed: &&Feed| feed.wire.contains_key(&own);
        let mut ready = feeds
            .iter()
            .filter(|feed| !(0..joiners.len()).any(|n| joiner(n) == feed.peer));
        check(
            "private member",
            manager.grouped_member_of(private()).is_none()
                && held >= table.rows as usize
                && ready.all(|feed| sent(&feed)),
        );
    }

    TURNS.take();
    COMMIT.take();
    BEHIND_DEPARTURE.take();
    manager.actor_turn_check = Some(watch);
    let (summaries, summary_rx) = mpsc::channel(1);
    manager = manager.with_summary_queries(summary_rx);
    let before = work();
    let (tx, rx) = mpsc::channel(128);
    manager.rx = rx;
    let actor = Box::pin(manager.run_actor());
    let mut run = Run {
        tx,
        actor,
        feeds,
        targets,
        limits: Vec::new(),
    };
    if depart_first {
        run.send(private_down());
    }
    // A rollback's batch has no clean transition before it.
    if restore || (joiners.is_empty() && reconciling.is_none()) {
        run.accept_policy(new);
    } else {
        check("clean transition refused", !run.clean(new).await);
    }
    let partial = |feed: &Feed| {
        let waits = (feed.held.is_some() && feed.rx.is_empty()) || feed.full;
        let stopped = waits && feed.sent[2] == 0;
        !joined.contains(&feed.peer) || (stopped && feed.wire.len() < table.rows as usize - 1)
    };
    check("unfinished", run.feeds.iter().all(partial));

    let pages = || work()[0] - before[0];
    if event == ReadyGone {
        run.apply(&case, 0, &mut wire);
    }
    let during = !matches!(event, Quiet | ReadyGone);
    let mut response = Some(run.batch(new, restore));
    // An event waits for the first page. A synchronous batch replies first.
    let build = run.until("build", |_| match response.as_mut().unwrap().poll() {
        None => (during && pages() > 0).then_some(None),
        reply => Some(reply),
    });
    let mut reply = build.await;
    let (mut landed, mut queued, mut restoring) = (false, 0, None);
    if during {
        let affected = match event {
            ReadyDeparts | ReadyReplaced => others[0],
            ReadyReconciles(place) => run.targets[place],
            _ => joined[0],
        };
        let place = |peer| run.targets.iter().position(|&t| t == peer).unwrap();
        let (place, other) = (place(affected), place(*others.last().unwrap()));
        let [announced, withdrawn, _] = run.feeds[other].sent;
        if event == ReadyDeparts && !joined.is_empty() {
            // A queued departure blocks further replay. Land it between
            // the joiner's marker and publication instead.
            let rider = run.feeds.iter().position(|f| f.peer == joined[0]).unwrap();
            run.feeds[rider].held = None;
            run.until("join before departure", |feeds| {
                (feeds[rider].sent[2] == 1).then_some(())
            })
            .await;
            check("departure before commit", latest().accepted);
        }
        restoring = run.apply(&case, place, &mut wire);
        if restoring.is_some() {
            response = None;
        }
        if matches!(
            event,
            JoinerReplaced
                | JoinerDeleted
                | ReadyDeparts
                | ReadyReplaced
                | ReplyClosed
                | LimitChange
                | SourceDeparts
                | PrivateDeparts
                | Validation
        ) {
            queued = run.tx.max_capacity() - run.tx.capacity();
        }
        if reply.is_none() {
            if matches!(event, ReadyReconciles(_)) {
                let dirty = |_: &[Feed]| latest().dirty.contains(&affected).then_some(());
                run.until("a missed change", dirty).await;
                tokio::time::advance(DIRTY_RESYNC_INTERVAL).await;
            }
            // See the effect on a real channel, or in the actor's next loop.
            let effect = run.until("event", |feeds| {
                let turn = latest();
                let owed = turn.owed.contains(&affected);
                let dirty = turn.dirty.contains(&affected);
                let replaying = turn.replaying.contains(&affected);
                let complete = || feeds[place].wire.len() == wire.len();
                let seen = match event {
                    ReplayEnds => !replaying && !owed && complete(),
                    MarkerWithheld => !replaying && owed && complete(),
                    JoinerFallsBack => !replaying && owed && dirty && !complete(),
                    ReadyReconciles(_) => replaying && !dirty,
                    Routes => feeds[other].sent[..2] == [announced + 1, withdrawn + 1],
                    Burst => feeds[other].sent[0] >= announced + 8192,
                    // The actor has received the first message and kept it.
                    _ => turn.backlog[1] > 0,
                };
                reply = response.as_mut().and_then(Reply::poll);
                (seen || reply.is_some() || !turn.accepted).then(|| (seen, pages()))
            });
            let (seen, at) = effect.await;
            if seen && event == ReplayEnds {
                // Summaries read during a live reload are its entry's rows.
                let (read, accepted, live) = run.summary(&summaries, affected).await;
                let entry = TURNS.with_borrow(|turns| turns[1].clone().unwrap().row);
                let counts = [read.advertised_count, live.advertised_count];
                check("summary read during the build", accepted);
                check("entry summary", Some(read.clone()) == entry);
                check(
                    "not flagged",
                    !read.outbound_resync.advertised_count_pending,
                );
                check(
                    "summary count",
                    counts[0] < counts[1] && counts[1] == wire.len(),
                );
                // Commands that arrive after the marker but before the
                // commit still observe the published policy in FIFO order.
                if rollback {
                    run.accept_policy(old);
                    restoring = Some(run.batch(old, true));
                } else if !restore && rs.is_none() {
                    run.change_limit(affected, table.rows);
                }
                queued = run.tx.max_capacity() - run.tx.capacity();
            }
            run.until("commit", |_| {
                reply = reply.take().or_else(|| response.as_mut()?.poll());
                (reply.is_some() || (response.is_none() && !latest().accepted)).then_some(())
            })
            .await;
            landed = seen && at < pages();
        }
    }
    let (pages, replied) = (pages(), work()[1] - before[1]);
    let reload = metrics(&registry).into_keys();
    let reload = reload.filter(|k| k.contains("reload_build")).collect();
    let deferred = reply.clone().unwrap_or_default();
    let [handled, entry, last] = TURNS.with_borrow(Clone::clone);
    let departing_at_entry = entry.as_ref().map(|turn| turn.departing);
    let before_commit = last.clone().or(handled.clone()).unwrap_or_default();
    let handled = entry.clone().or(handled).unwrap_or_default();
    let replaying = joined.iter().all(|t| handled.replaying.contains(t));
    check("replaying when handled", replaying);
    let mut back = before_commit.replaying.iter();
    check(
        "replaying at the commit, not handed back",
        reply.is_none() || back.all(|t| deferred.contains(t)),
    );
    if let Some((entry, last)) = entry.zip(last) {
        // No queued session event or policy command is handled while the
        // build is accepted. The actor has received the first and kept it,
        // and all of them still wait, in the queue or in the window beside
        // it, at the top of the build's last turn.
        let held = last.backlog[0] >= queued && (queued == 0 || last.backlog[1] > 0);
        check("queue held", held && entry.sessions == last.sessions);
        let owed = |t| last.owed.contains(t);
        let state = match event {
            MarkerWithheld => owed(&joined[0]),
            JoinerFallsBack => owed(&joined[0]) && last.dirty.contains(&joined[0]),
            ReadyReconciles(place) => last.replaying.contains(&run.targets[place]),
            Quiet | Routes | ReplyClosed => joined.iter().all(owed),
            _ => true,
        };
        check("state at the commit", state);
    }
    // The next loop sees what the batch moved.
    run.until("next loop", |_| Some(())).await;
    let shared = latest().shared;
    // No partial replay took the shared delta on its channel.
    let mut held = run.feeds.iter().filter(|feed| feed.held.is_some());
    check("shared delta", held.all(|feed| feed.rx.is_empty()));
    if rollback {
        let mut receipts = restoring.unwrap_or_else(|| {
            run.accept_policy(old);
            run.batch(old, true)
        });
        let back = run.until("restore", |_| receipts.poll()).await;
        check("paced restore", run.paced(&back, old, true).await);
    } else {
        check("paced apply", run.paced(&deferred, new, restore).await);
    }
    for feed in &mut run.feeds {
        feed.held = None;
        feed.full = false;
    }
    if event == MarkerWithheld {
        // The delta came first, and the marker still waits for its window.
        let place = run.targets.iter().position(|t| t == &joined[0]).unwrap();
        run.until("delta", |feeds| (feeds[place].wire == wire).then_some(()))
            .await;
        check("marker withheld", run.feeds[place].sent[2] == 0);
        tokio::time::advance(Duration::from_secs(10)).await;
    }
    for (mut prepared, mut applied) in std::mem::take(&mut run.limits) {
        // The actor can yield between the two replies.
        let prepare = run
            .until("limit prepare", |_| prepared.try_recv().ok())
            .await;
        let apply = run.until("limit apply", |_| applied.try_recv().ok()).await;
        check("limit change", prepare.is_ok() && apply.is_ok());
    }
    let replaced = matches!(event, JoinerReplaced | ReadyReplaced).then(|| {
        if event == JoinerReplaced {
            joined[0]
        } else {
            others[0]
        }
    });
    let markers = |peer| usize::from(joined.contains(&peer) || replaced == Some(peer));
    let ended = |feeds: &[Feed]| feeds.iter().all(|feed| feed.sent[2] >= markers(feed.peer));
    run.until("End-of-RIB", |feeds| ended(feeds).then_some(()))
        .await;
    let exact = |feeds: &[Feed]| feeds.iter().all(|feed| feed.wire == wire);
    run.until("exact routes", |feeds| exact(feeds).then_some(()))
        .await;
    // The last changed route can arrive before the reconcile's proof sweep
    // and denial retirement finish. Keep the actor live through both.
    if reconciling.is_some() || matches!(event, ReadyReconciles(_)) {
        run.until("reconcile finished", |_| {
            latest().replaying.is_empty().then_some(())
        })
        .await;
    }
    if event == ReplayEnds {
        let (read, accepted, live) = run.summary(&summaries, joined[0]).await;
        check("live summary", !accepted && read == live);
        check("final count", read.advertised_count == wire.len());
    }
    drop(run.tx);
    let manager = run.actor.await;

    let group = manager.grouped_member_of(run.feeds[0].peer);
    let deleted = event == JoinerDeleted;
    let registered = |t| manager.outbound_peers.contains_key(t);
    // When the last member moved, rollback recreates the old group, not
    // necessarily its numeric ID. Check the table's actual policy instead.
    let policy = if rollback { old } else { new };
    check(
        "final state",
        group.is_some_and(|gid| manager.group_ribs[&gid].export_chain.as_ref() == Some(policy))
            && manager.dirty_peers.is_empty(),
    );
    check("deleted", joined.iter().all(|t| registered(t) != deleted));
    if leaves {
        check(
            "session replaced or removed",
            registered(&others[0]) == (event == ReadyReplaced),
        );
        for feed in run.feeds.iter().filter(|f| others[1..].contains(&f.peer)) {
            check("one source withdrawal", feed.sent[1] == 1);
        }
    }
    for feed in &mut run.feeds {
        feed.read();
        let peer = feed.peer;
        check("exact wire", feed.wire == wire);
        check("one End-of-RIB", feed.sent[2] == markers(peer));
        // The marker follows every route of the initial table.
        if event == ReadyDeparts && joined.contains(&peer) {
            let extra = Prefix::V4(row(table.rows + 1));
            check(
                "source present at marker",
                feed.at_marker.remove(&extra).is_some(),
            );
            check("withdrawn after marker", feed.sent[1] == 1);
        }
        let initial = feed.at_marker.keys().eq(wire.keys());
        // The departure's withdrawals can follow the marker.
        let departed = matches!(event, SourceDeparts | PrivateDeparts);
        check(
            "End-of-RIB order",
            markers(peer) == 0 || initial || departed,
        );
        let moved = manager.grouped_member_of(peer) == group;
        let session = manager.live_sessions[&peer].last().unwrap();
        let current = manager.export_policy_for(peer) == Some(policy)
            && session.export_policy.as_ref() == Some(policy);
        check(
            "final member",
            moved && current && !manager.is_initial_member_replay(peer),
        );
        if event == MarkerWithheld && joined.contains(&peer) {
            check("End-of-RIB after the delta", feed.at_marker == wire);
        }
        let denied = (0..table.rows).filter(|&i| table.is_denied(i));
        let mut denied = denied.map(|i| Prefix::V4(row(i)));
        check(
            "denied rows never sent",
            !denied.any(|p| feed.seen.contains(&p)),
        );
    }
    drop(private_feed);
    let denials = run.feeds.iter().map(|feed| {
        let denied = manager.recorded_denials(feed.peer);
        denied.values().map(|bucket| bucket.iter().count()).sum()
    });
    let denials = denials.collect();
    let units = crate::manager::tests::histogram_sample_counts_by_label(
        &registry,
        "bgp_rib_actor_work_duration_seconds",
        "work_unit",
    );
    let private_pages = units.get("source_departure_private").copied();
    let last = TURNS
        .with_borrow(|turns| turns[2].clone())
        .unwrap_or_default();
    let limited = [last.limited, manager.outbound_prefix_limits.len()];
    Outcome {
        case: format!(
            "ready={ready} joiners={joiners:?} {:?} reconciling={reconciling:?} rewind={rewind} \
             rows={} tagged={} denied={} event={event:?} rs={rs:?} depart_first={depart_first} \
             restore={restore} rollback={rollback}",
            case.joiner, table.rows, table.tagged, table.denied
        ),
        invalid,
        pages,
        built: [replied, work()[1] - before[1]],
        reload,
        metrics: metrics(&registry),
        landed,
        commit: COMMIT.get(),
        limited,
        behind_departure: BEHIND_DEPARTURE.get(),
        departing_at_entry,
        private_pages: private_pages.unwrap_or(0),
        denials,
        deferred,
        shared,
        joined,
        others,
    }
}

impl Outcome {
    /// The ready members' build was paged, and nothing canceled it.
    fn paged(&self) -> bool {
        self.pages > 0 && self.built[0] == 0 && self.reload.is_empty()
    }

    /// The batch handed back exactly `back`. Every other target moved on the
    /// shared delta.
    fn split(&self, back: &[PeerId]) -> bool {
        let all = self.joined.len() + self.others.len();
        self.deferred == back && self.shared == all - back.len()
    }

    fn counted(&self, fallback: &str) -> bool {
        self.metrics.get(fallback) == Some(&1.0)
    }
}

type Rules = Vec<(&'static str, bool)>;

/// Judge every case's validity before any required result.
fn judge(cases: &[(Outcome, Rules)]) {
    let invalid = cases.iter().filter(|(o, _)| !o.invalid.is_empty());
    let invalid: Vec<_> = invalid
        .map(|(o, _)| format!("\n{}: {o:?}", o.case))
        .collect();
    assert!(invalid.is_empty(), "INVALID cases:{}", invalid.concat());
    let unmet = cases.iter().filter_map(|(outcome, rules)| {
        let unmet: Vec<_> = rules.iter().filter(|(_, met)| !met).collect();
        (!unmet.is_empty()).then(|| format!("\n{unmet:?} {outcome:?}"))
    });
    let unmet: Vec<_> = unmet.collect();
    let (count, total) = (unmet.len(), cases.len());
    assert!(count == 0, "{count} of {total} UNMET:{}", unmet.concat());
}

/// The joiner's place, the number of ready members, the table and what the
/// policy changes do not matter. The ready members' build is paged, no row is
/// built and no table resynced in the turn that moves them, and the joiner is
/// handed back.
async fn joiner_places(table: fn(u32) -> Table) {
    let mut cases = Vec::new();
    let places: [(usize, &[usize]); 6] = [
        (8, &[0]),
        (8, &[4]),
        (8, &[8]),
        (32, &[0]),
        (32, &[16]),
        (32, &[32]),
    ];
    for (rows, places) in [(ROWS, &places[..]), (2 * ROWS, &places[1..2])] {
        for &(ready, joiners) in places {
            let table = table(rows);
            let o = run(Case {
                table,
                ..case(ready, joiners, Quiet)
            })
            .await;
            let rules = vec![
                ("paged", o.paged() && o.built == [0, 0]),
                ("commit turn", o.commit == Some([0, 0])),
                (
                    "clean refusal",
                    o.counted("ineligible_shape/clean_transition"),
                ),
                ("split", o.split(&o.joined)),
            ];
            cases.push((o, rules));
        }
    }
    judge(&cases);
}

#[tokio::test(start_paused = true)]
async fn a_joiner_does_not_make_the_build_synchronous() {
    joiner_places(Table::all_rows).await;
}

#[tokio::test(start_paused = true)]
async fn a_joiner_does_not_make_a_one_row_change_synchronous() {
    joiner_places(Table::one_row).await;
}

/// None of these events cancels the ready members' build.
///
/// - A completed join shares the delta unless its End-of-RIB is withheld.
/// - The joiner falls back to dirty (`initial_replay/daemon_limit`):
///   continue. The commit turn does not resync it.
/// - Its channel closes ahead of a replacement or a deletion: continue. The
///   session events queue behind the build, and the actor handles them after
///   the commit.
/// - A route change and a withdrawal: continue. Both repair the build.
#[tokio::test(start_paused = true)]
async fn joiner_and_route_events_do_not_cancel_the_build() {
    let mut cases = Vec::new();
    let events = [
        ReplayEnds,
        MarkerWithheld,
        JoinerFallsBack,
        JoinerReplaced,
        JoinerDeleted,
        Routes,
    ];
    for event in events {
        let o = run(case(8, &[4], event)).await;
        let fallback = event != JoinerFallsBack || o.counted("daemon_limit/initial_replay");
        let mut rules = vec![
            ("paged", o.paged()),
            ("landed", o.landed),
            (
                "split",
                o.split(if event == ReplayEnds { &[] } else { &o.joined }),
            ),
            ("fallback", fallback),
        ];
        if event == ReplayEnds {
            rules.push(("limit waits after replay", o.limited == [0, 1]));
        }
        if matches!(
            event,
            ReplayEnds | MarkerWithheld | JoinerFallsBack | Routes
        ) {
            rules.push(("commit turn", o.commit == Some([0, 0])));
        }
        cases.push((o, rules));
    }
    judge(&cases);
}

/// Eight joiners fall back to dirty during the build. The commit turn hands
/// all of them back and resyncs none.
#[tokio::test(start_paused = true)]
async fn eight_dirty_joiners_cost_the_commit_turn_nothing() {
    let o = run(case(8, &[0, 1, 2, 3, 4, 5, 6, 7], JoinerFallsBack)).await;
    let rules = vec![
        ("paged", o.paged()),
        ("commit turn", o.commit == Some([0, 0])),
        ("split", o.split(&o.joined)),
    ];
    judge(&[(o, rules)]);
}

/// A prefix-limit change, the source's departure, and new VRP and ASPA tables
/// all wait behind the build and run after its commit. The build reads the
/// limits, sessions and validation tables it accepted. The limit's prepare
/// and apply both wait: no member is limited at the build's last turn.
#[tokio::test(start_paused = true)]
async fn held_events_wait_for_the_commit() {
    let mut cases = Vec::new();
    for event in [LimitChange, SourceDeparts, Validation] {
        let o = run(case(8, &[4], event)).await;
        let mut rules = vec![
            ("paged", o.paged()),
            ("landed", o.landed),
            ("split", o.split(&o.joined)),
        ];
        if event == LimitChange {
            rules.push(("limit waits", o.limited == [0, 1]));
        }
        cases.push((o, rules));
    }
    judge(&cases);
}

/// The exemplar departs before admission or closes between pages. Its
/// queued session end runs after the commit, ahead of its own command.
#[tokio::test(start_paused = true)]
async fn a_departing_exemplar_preserves_the_other_members_pages() {
    let mut cases = Vec::new();
    let joined = run(case(8, &[4], ReadyDeparts)).await;
    let rules = vec![
        ("between pages", joined.landed),
        ("paged", joined.paged()),
        ("completed join shared", joined.split(&joined.others[..1])),
    ];
    cases.push((joined, rules));
    for k in [8, 32] {
        for restore in [false, true] {
            for event in [ReadyGone, ReadyDeparts, ReadyReplaced] {
                let o = run(Case {
                    restore,
                    ..case(k + 1, &[], event)
                })
                .await;
                let back = if event == ReadyGone {
                    &[]
                } else {
                    &o.others[..1]
                };
                let rules = vec![
                    ("between pages", event == ReadyGone || o.landed),
                    ("paged", o.paged() && o.built == [0, 0]),
                    ("survivors", o.shared == k && o.deferred == back),
                ];
                cases.push((o, rules));
            }
        }
    }
    judge(&cases);
}

#[tokio::test(start_paused = true)]
async fn replacing_a_ready_member_or_repairing_a_burst_hands_the_joiner_back() {
    let all_ready = run(case(8, &[], ReadyReplaced)).await;
    let joined = run(case(8, &[4], ReadyReplaced)).await;
    let same = joined.built == all_ready.built && joined.reload == all_ready.reload;
    let mut cases: Vec<_> = [all_ready, joined]
        .into_iter()
        .map(|o| {
            // The replacement takes the new table and one End-of-RIB
            // (checked by run), not the delta against the old writer.
            let mut back = vec![o.others[0]];
            back.extend(&o.joined);
            let rules = vec![
                ("paged", o.paged()),
                ("landed", o.landed),
                ("same result", same),
                ("split", o.split(&back)),
            ];
            (o, rules)
        })
        .collect();
    let o = run(case(8, &[4], Burst)).await;
    let rules = vec![
        ("paged", o.paged()),
        ("landed", o.landed),
        ("split", o.split(&o.joined)),
    ];
    cases.push((o, rules));
    judge(&cases);
}

/// A ready member that enters a paced reconcile during the build, with or
/// without a joiner, and whether or not it's the build's exemplar: continue.
/// Its own command redirects the reconcile to the published group. If it
/// was the last ready member, the build aborts (`reload_build/source_changed`)
/// and the member still needs the ordinary `group_changed` fallback.
#[tokio::test(start_paused = true)]
async fn a_ready_member_can_enter_a_reconcile_during_the_build() {
    let mut cases = Vec::new();
    for (ready, joiners, place) in [
        (8, &[4][..], 0),
        (8, &[0], 1),
        (8, &[4], 6),
        (8, &[], 0),
        (1, &[1], 0),
    ] {
        let o = run(case(ready, joiners, ReadyReconciles(place))).await;
        let mut rules = vec![("landed", o.landed)];
        if ready == 1 {
            rules.push(("canceled", o.counted("source_changed/reload_build")));
        } else {
            let back = o.deferred.len() == joiners.len() + 1;
            rules.push(("paged", o.paged()));
            rules.push(("split", back && o.split(&o.deferred)));
        }
        rules.push((
            "resync",
            if ready == 1 {
                o.counted("group_changed/grouped_resync")
            } else {
                !o.metrics.contains_key("group_changed/grouped_resync")
            },
        ));
        cases.push((o, rules));
    }
    judge(&cases);
}

/// A member already in a paced reconcile owes no End-of-RIB, so the replay
/// check is what refuses it the clean transition as `ineligible_shape`. The
/// others' build is still paged, and the batch hands that member back,
/// whether or not the reconcile's rewind is still pending at acceptance.
#[tokio::test(start_paused = true)]
async fn a_member_already_in_a_reconcile_is_handed_back() {
    let mut cases = Vec::new();
    for rewind in [false, true] {
        for place in [0, 4, 7] {
            let o = run(Case {
                reconciling: Some(place),
                rewind,
                ..case(8, &[], Quiet)
            })
            .await;
            let back = [o.others[place]];
            let rules = vec![
                (
                    "clean refusal",
                    o.counted("ineligible_shape/clean_transition"),
                ),
                ("paged", o.paged()),
                ("split", o.split(&back)),
                (
                    "no one-turn resync",
                    !o.metrics.contains_key("group_changed/grouped_resync"),
                ),
            ];
            cases.push((o, rules));
        }
    }
    judge(&cases);
}

/// A joiner parked on a live page, one whose writer is full, and one that
/// falls back to dirty, first, in the middle and last. Each is handed back.
#[tokio::test(start_paused = true)]
async fn joiner_states_and_places() {
    let mut cases = Vec::new();
    for (joiner, event) in [
        (Joiner::Parked, Quiet),
        (Joiner::Full, Quiet),
        (Joiner::Parked, JoinerFallsBack),
    ] {
        for place in [&[0][..], &[4], &[8]] {
            let o = run(Case {
                joiner,
                ..case(8, place, event)
            })
            .await;
            let rules = vec![
                ("paged", o.paged()),
                ("commit turn", o.commit == Some([0, 0])),
                ("split", o.split(&o.joined)),
            ];
            cases.push((o, rules));
        }
    }
    judge(&cases);
}

/// Two joiners, and one ready member with a joiner ahead of it, still page
/// the build. With every member replaying, no member can use the table, so
/// none is built and there is no build fallback.
#[tokio::test(start_paused = true)]
async fn a_paged_build_needs_one_ready_member() {
    let two = run(case(8, &[0, 5], Quiet)).await;
    let one = run(case(1, &[0], Quiet)).await;
    let none = run(case(0, &[0, 1], Quiet)).await;
    let mut cases: Vec<_> = [two, one]
        .into_iter()
        .map(|o| {
            let rules = vec![("paged", o.paged()), ("split", o.split(&o.joined))];
            (o, rules)
        })
        .collect();
    let refused = none.pages == 0 && none.built[0] == 0 && none.reload.is_empty();
    let rules = vec![("refused", refused), ("split", none.split(&none.joined))];
    cases.push((none, rules));
    judge(&cases);
}

/// RS-control cohorts use the paged build under its existing key and family
/// rules. The joiner's rows also pass through its own control communities.
#[tokio::test(start_paused = true)]
async fn an_rs_control_cohort_pages_past_a_joiner() {
    let mut cases = Vec::new();
    for (joiners, event) in [(&[0], Quiet), (&[4], Quiet), (&[4], ReplayEnds)] {
        let rs = Some(RS_ASN);
        let o = run(Case {
            rs,
            ..case(8, joiners, event)
        })
        .await;
        let back: &[PeerId] = if event == ReplayEnds { &[] } else { &o.joined };
        let rules = vec![("paged", o.paged()), ("split", o.split(back))];
        cases.push((o, rules));
    }
    judge(&cases);
}

/// A rollback may itself share a completed join, or undo one that already
/// moved. A restore queued behind a live replay leaves that replay in place.
#[tokio::test(start_paused = true)]
async fn a_rollback_restores_the_ready_members_and_the_joiner() {
    let mut cases = Vec::new();
    for (joiners, event, restore, rollback) in [
        (&[0], Quiet, true, false),
        (&[4], Quiet, true, false),
        (&[4], ReplayEnds, true, false),
        (&[4], Quiet, false, true),
        (&[4], ReplayEnds, false, true),
        (&[4], ReplyClosed, false, true),
    ] {
        let o = run(Case {
            restore,
            rollback,
            ..case(8, joiners, event)
        })
        .await;
        let mut rules = vec![("paged", o.paged())];
        if rollback && event != ReplayEnds {
            // Its policy never changed, so its replay only continues.
            let aborted = o.metrics.keys().any(|k| k.contains("initial_replay"));
            rules.push(("the joiner's replay continues", !aborted));
        }
        if event == ReplyClosed {
            rules.push(("landed", o.landed));
        } else if event == ReplayEnds {
            rules.push(("completed join shared", o.landed && o.split(&[])));
        } else {
            rules.push(("split", o.split(&o.joined)));
        }
        cases.push((o, rules));
    }
    judge(&cases);
}

/// The departure of an ungrouped member that holds the whole table in its
/// private Adj-RIB-Out, with a joiner in the cohort. During the build: the
/// departure waits for the commit, and its job then frees the private table
/// in pages. Before the commands: they wait behind its job, and the build is
/// accepted after the job ends. Either way the build is paged and the joiner
/// handed back.
#[tokio::test(start_paused = true)]
async fn a_private_departure_does_not_cancel_the_build() {
    let during = run(case(8, &[4], PrivateDeparts)).await;
    let before = run(Case {
        depart_first: true,
        ..case(8, &[4], Quiet)
    })
    .await;
    let cases: Vec<_> = [(during, false), (before, true)]
        .into_iter()
        .map(|(o, first)| {
            let order = if first {
                o.behind_departure && o.departing_at_entry == Some(false)
            } else {
                o.landed
            };
            let rules = vec![
                ("paged", o.paged()),
                ("commit turn", o.commit == Some([0, 0])),
                ("split", o.split(&o.joined)),
                ("private pages", o.private_pages >= 2),
                ("order", order),
            ];
            (o, rules)
        })
        .collect();
    judge(&cases);
}

/// Denials that both policies make, with a joiner in the cohort. The joiner,
/// not the denials, refuses the clean transition. The others' build is
/// paged, no member is ever sent a denied row, and every member keeps its
/// denial history.
#[tokio::test(start_paused = true)]
async fn stable_denials_and_a_joiner() {
    let mut cases = Vec::new();
    for joiners in [&[0][..], &[4], &[8]] {
        let o = run(Case {
            table: Table::denials(ROWS, 8),
            ..case(8, joiners, Quiet)
        })
        .await;
        let refusal = o.counted("ineligible_shape/clean_transition")
            && !o
                .metrics
                .contains_key("inventory_rejected/clean_transition");
        let rules = vec![
            ("paged", o.paged() && o.built == [0, 0]),
            ("commit turn", o.commit == Some([0, 0])),
            ("clean refusal", refusal),
            ("split", o.split(&o.joined)),
            ("denial history", o.denials.iter().all(|&n| n == 8)),
        ];
        cases.push((o, rules));
    }
    judge(&cases);
}

mod direct;
