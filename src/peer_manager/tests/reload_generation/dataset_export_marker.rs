//! The dataset step returns every dependent's `pending_export_apply` to its
//! value from before the step, unless the result is ambiguous. `RESULT:`
//! messages check that rule; `FIXTURE:` messages mean a case did not reach
//! the return it covers.
use super::*;

mod dataset_empty_dispatch;
mod owed_export;
mod unconfirmed_export;

use std::fmt::Write as _;

use crate::peer_manager::policy::DatasetRefreshFailure;
use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_rib::{OutboundRouteUpdate, RibCommandError};
use rustbgpd_transport::PeerCommandError;
use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4Prefix, Origin, PathAttribute, Prefix};

/// The direct tests' dependents, in step order: import and export, export
/// only, import only, import and export.
const DEPENDENTS: [&str; 4] = ["10.0.0.2", "10.0.0.9", "10.0.0.12", "2001:db8::3"];
const EXPORTS: [bool; 4] = [true, true, false, true];
const IMPORTS: [bool; 4] = [true, false, true, true];
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;

fn addr(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Settled,
    Rejected,
    Ambiguous,
}

/// How the RIB treats the export re-evaluation a row fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dispatch {
    Closed,
    Full,
    FreedAtDeadline,
    NotFound,
    Internal,
    FailedPrecondition,
    ResourceExhausted,
    Dropped,
}

impl Dispatch {
    const ALL: [Self; 8] = [
        Self::Closed,
        Self::Full,
        Self::FreedAtDeadline,
        Self::NotFound,
        Self::Internal,
        Self::FailedPrecondition,
        Self::ResourceExhausted,
        Self::Dropped,
    ];

    /// The re-evaluation is never sent.
    fn blocks(self) -> bool {
        matches!(self, Self::Closed | Self::Full | Self::FreedAtDeadline)
    }

    fn outcome(self) -> (Kind, &'static str) {
        match self {
            Self::Closed => (
                Kind::Rejected,
                "dataset export RIB unavailable before dispatch",
            ),
            Self::Full | Self::FreedAtDeadline => (
                Kind::Rejected,
                "dataset export RIB capacity deadline before dispatch",
            ),
            Self::NotFound => (
                Kind::Rejected,
                "dataset export re-evaluation: scripted absence",
            ),
            Self::Internal | Self::FailedPrecondition | Self::ResourceExhausted => (
                Kind::Ambiguous,
                "dataset export re-evaluation: scripted failure",
            ),
            Self::Dropped => (
                Kind::Ambiguous,
                "dataset export RIB dropped acknowledgement",
            ),
        }
    }

    /// Answer a re-evaluation that was sent.
    fn answer(self, reply: oneshot::Sender<Result<(), RibCommandError>>) {
        let failure = "scripted failure".to_string();
        let error = match self {
            Self::NotFound => RibCommandError::not_found("scripted absence"),
            Self::Internal => RibCommandError::Internal(failure),
            Self::FailedPrecondition => RibCommandError::FailedPrecondition(
                rustbgpd_rib::injection_lease::LeaseConflict::KeyUnowned,
                failure,
            ),
            Self::ResourceExhausted => RibCommandError::ResourceExhausted(
                rustbgpd_rib::update::InjectionLimit::Owners,
                failure,
            ),
            Self::Dropped => return,
            Self::Closed | Self::Full | Self::FreedAtDeadline => {
                panic!("FIXTURE: {self:?} must not be sent")
            }
        };
        let _ = reply.send(Err(error));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshFailure {
    SendFailed,
    Unsupported,
    ReplyDropped,
    TimedOut,
}

/// One return of the dataset step, in source order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Unmanaged(usize),
    FirstGone,
    FirstNoRouteRefresh,
    FirstStale,
    FirstNoProof,
    DownExport(Dispatch),
    DownExportGone,
    DownExportUp,
    Batch(Dispatch),
    Refresh(usize, RefreshFailure),
    LastGone(usize),
    LastUp(usize),
    Settled { down: bool },
    NoDependents,
}

fn rows() -> Vec<Row> {
    let mut rows = vec![
        Row::Unmanaged(A),
        Row::Unmanaged(D),
        Row::FirstGone,
        Row::FirstNoRouteRefresh,
        Row::FirstStale,
        Row::FirstNoProof,
    ];
    rows.extend(Dispatch::ALL.map(Row::DownExport));
    rows.extend([Row::DownExportGone, Row::DownExportUp]);
    rows.extend(Dispatch::ALL.map(Row::Batch));
    rows.extend([
        Row::Refresh(A, RefreshFailure::SendFailed),
        Row::Refresh(D, RefreshFailure::SendFailed),
        Row::Refresh(A, RefreshFailure::Unsupported),
        Row::Refresh(A, RefreshFailure::ReplyDropped),
        Row::Refresh(D, RefreshFailure::ReplyDropped),
        Row::Refresh(A, RefreshFailure::TimedOut),
        Row::LastGone(A),
        Row::LastGone(D),
        Row::LastUp(B),
        Row::LastUp(C),
        Row::LastUp(D),
        Row::Settled { down: false },
        Row::Settled { down: true },
        Row::NoDependents,
    ]);
    rows
}

struct Expected {
    kind: Kind,
    error: String,
    /// Export re-evaluations sent, in order.
    evaluations: Vec<Vec<usize>>,
    /// State queries each session received from the step.
    queries: [u32; 4],
    /// Dependents asked for a Route Refresh.
    refreshed: Vec<usize>,
    /// Dependents whose import marker, clear before the step, is set after.
    import_owed: Vec<usize>,
    /// Dependents the step reached when it armed the markers.
    armed: usize,
}

/// Fail the next Route Refresh, including the retry after a missing answer.
fn fail_refresh(session: &GenerationSessionCounters, error: PeerCommandError) {
    let mut failures = session.refresh_failures.lock().unwrap();
    if matches!(
        error,
        PeerCommandError::ReplyDropped | PeerCommandError::TimedOut { .. }
    ) {
        failures.push_back(error.clone());
    }
    failures.push_back(error);
}

impl Row {
    #[expect(
        clippy::too_many_lines,
        reason = "one table states what every return of the step must leave"
    )]
    fn expected(self) -> Expected {
        let all = || vec![vec![A, B, D]];
        let imports = || vec![A, C, D];
        let named =
            |index: usize, text: &str| format!("dataset dependent {}{text}", DEPENDENTS[index]);
        let (kind, error, evaluations, queries, refreshed, import_owed) = match self {
            Self::Unmanaged(index) => (
                Kind::Ambiguous,
                named(index, " is no longer managed"),
                vec![],
                [0; 4],
                vec![],
                if index == A { vec![] } else { vec![A, C] },
            ),
            Self::FirstGone => (
                Kind::Ambiguous,
                named(B, " session is gone"),
                vec![],
                [1, 1, 0, 0],
                vec![],
                imports(),
            ),
            Self::FirstNoRouteRefresh => (
                Kind::Ambiguous,
                named(A, " has no Route Refresh capability"),
                vec![],
                [1, 0, 0, 0],
                vec![],
                imports(),
            ),
            Self::FirstStale => (
                Kind::Ambiguous,
                named(B, " retains 3 stale routes"),
                vec![],
                [1, 1, 0, 0],
                vec![],
                imports(),
            ),
            Self::FirstNoProof => (
                Kind::Ambiguous,
                "the RIB manager is unavailable".to_string(),
                vec![],
                [1, 1, 0, 0],
                vec![],
                imports(),
            ),
            Self::DownExport(dispatch) | Self::Batch(dispatch) => {
                let (kind, error) = dispatch.outcome();
                let sent = if matches!(self, Self::Batch(_)) {
                    all()
                } else {
                    vec![vec![B]]
                };
                (
                    kind,
                    error.to_string(),
                    if dispatch.blocks() { vec![] } else { sent },
                    [1; 4],
                    vec![],
                    imports(),
                )
            }
            Self::DownExportGone => (
                Kind::Ambiguous,
                named(B, " session is gone"),
                vec![vec![B]],
                [1, 2, 1, 1],
                vec![],
                imports(),
            ),
            Self::DownExportUp => (
                Kind::Rejected,
                named(B, " established during down-peer export settlement"),
                vec![vec![B]],
                [1, 2, 1, 1],
                vec![],
                imports(),
            ),
            Self::Refresh(index, failure) => (
                match failure {
                    RefreshFailure::ReplyDropped => Kind::Ambiguous,
                    // A timed-out request was withdrawn: the session keeps
                    // its routes, and the unwind asks again.
                    _ => Kind::Rejected,
                },
                format!("dataset import refresh {}: ", DEPENDENTS[index]),
                all(),
                [1; 4],
                if index == A { vec![A] } else { imports() },
                imports(),
            ),
            Self::LastGone(index) => (
                Kind::Ambiguous,
                named(index, " session is gone"),
                all(),
                if index == A { [2, 1, 1, 1] } else { [2; 4] },
                imports(),
                if index == A { imports() } else { vec![D] },
            ),
            Self::LastUp(index) => {
                let (evaluations, queries, refreshed, import_owed) = match index {
                    B => (
                        vec![vec![B], vec![A, D]],
                        [2, 3, 1, 1],
                        imports(),
                        vec![C, D],
                    ),
                    C => (all(), [2, 2, 2, 1], vec![A, D], vec![C, D]),
                    _ => (vec![vec![D], vec![A, B]], [2, 2, 2, 3], vec![A, C], vec![D]),
                };
                (
                    Kind::Rejected,
                    named(index, " established during refresh settlement"),
                    evaluations,
                    queries,
                    refreshed,
                    import_owed,
                )
            }
            Self::Settled { down: false } => (
                Kind::Settled,
                String::new(),
                all(),
                [2; 4],
                imports(),
                vec![],
            ),
            Self::Settled { down: true } => (
                Kind::Settled,
                String::new(),
                vec![vec![B], vec![A, D]],
                [2, 3, 2, 2],
                vec![A, D],
                vec![],
            ),
            Self::NoDependents => (
                Kind::Settled,
                String::new(),
                vec![vec![]],
                [0; 4],
                vec![],
                vec![],
            ),
        };
        Expected {
            kind,
            error,
            evaluations,
            queries,
            refreshed,
            import_owed,
            armed: match self {
                Self::Unmanaged(index) => index,
                Self::NoDependents => 0,
                _ => DEPENDENTS.len(),
            },
        }
    }

    /// Script the sessions for the step: each has already answered the
    /// preflight, and their state queries count from there.
    fn script(self, harness: &GenerationHarness) {
        use SessionState::{Established, Idle};
        let session = |index: usize| &harness.counters[&addr(DEPENDENTS[index])];
        let states = |index: usize, states: &[SessionState]| {
            session(index).states.lock().unwrap().extend(states);
        };
        let gone_at = |index: usize, query: u32| {
            let asked = session(index).state_queries.load(Ordering::SeqCst);
            session(index)
                .drop_state_after
                .store(asked + query, Ordering::SeqCst);
        };
        match self {
            Self::FirstGone => gone_at(B, 1),
            Self::FirstNoRouteRefresh => session(A).no_route_refresh.store(true, Ordering::SeqCst),
            Self::FirstStale | Self::FirstNoProof | Self::DownExport(_) => states(B, &[Idle]),
            Self::DownExportGone => {
                states(B, &[Idle]);
                gone_at(B, 2);
            }
            Self::DownExportUp => states(B, &[Idle, Established]),
            Self::Refresh(index, failure) => {
                let error = match failure {
                    RefreshFailure::SendFailed => {
                        PeerCommandError::SendFailed("scripted writer rejection".to_string())
                    }
                    RefreshFailure::Unsupported => PeerCommandError::RouteRefreshUnsupported,
                    RefreshFailure::ReplyDropped => PeerCommandError::ReplyDropped,
                    RefreshFailure::TimedOut => PeerCommandError::TimedOut {
                        operation: "scripted refresh",
                        deadline: Duration::from_millis(500),
                    },
                };
                fail_refresh(session(index), error);
            }
            Self::LastGone(index) => gone_at(index, 2),
            // An import-only dependent has no query after its own export.
            Self::LastUp(C) => states(C, &[Idle, Established]),
            Self::LastUp(index) => states(index, &[Idle, Idle, Established]),
            Self::Settled { down: true } => {
                states(B, &[Idle]);
                states(C, &[Idle]);
            }
            Self::Unmanaged(_)
            | Self::Batch(_)
            | Self::Settled { down: false }
            | Self::NoDependents => {}
        }
    }
}

/// What the scripted RIB saw.
#[derive(Default)]
struct RibLog {
    evaluations: Mutex<Vec<Vec<PeerId>>>,
    /// The slot a waiting re-evaluation needs was freed at its deadline.
    freed: AtomicBool,
}

/// Serve one row's RIB commands. Never returns: the step's result ends it.
/// The caller polls this before the step, so a slot freed at the deadline
/// reaches the waiting reservation before its timeout is checked.
async fn serve_row(
    row: Row,
    tx: mpsc::Sender<RibUpdate>,
    mut rx: mpsc::Receiver<RibUpdate>,
    log: &RibLog,
) {
    fn block(dispatch: Dispatch, tx: &mpsc::Sender<RibUpdate>, rx: &mut mpsc::Receiver<RibUpdate>) {
        if dispatch == Dispatch::Closed {
            rx.close();
        } else if dispatch.blocks() {
            let (reply, _) = oneshot::channel();
            tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
        }
    }
    let failing = match row {
        Row::Batch(dispatch) => {
            block(dispatch, &tx, &mut rx);
            Some(dispatch)
        }
        Row::DownExport(dispatch) => Some(dispatch),
        Row::FirstNoProof => {
            rx.close();
            None
        }
        _ => None,
    };
    let mut blocked = matches!(row, Row::Batch(dispatch) if dispatch.blocks());
    while !blocked {
        let Some(command) = rx.recv().await else {
            return std::future::pending::<()>().await;
        };
        match command {
            RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                // The proof before the down dependent's own re-evaluation.
                if let Row::DownExport(dispatch) = row
                    && dispatch.blocks()
                {
                    block(dispatch, &tx, &mut rx);
                    blocked = true;
                }
                let _ = reply.send(if row == Row::FirstStale { 3 } else { 0 });
            }
            RibUpdate::ReevaluatePeerExportPolicies { peers, reply, .. } => {
                log.evaluations.lock().unwrap().push(peers);
                match failing {
                    Some(dispatch) => dispatch.answer(reply),
                    None => {
                        let _ = reply.send(Ok(()));
                    }
                }
            }
            _ => panic!("FIXTURE: unexpected RIB command"),
        }
    }
    if failing == Some(Dispatch::FreedAtDeadline) {
        tokio::time::sleep(RIB_REPLY_TIMEOUT).await;
        rx.try_recv().expect("FIXTURE: the mailbox was full");
        log.freed.store(true, Ordering::SeqCst);
    }
    std::future::pending::<()>().await;
}

fn direct_fixture() -> RsFixture {
    let fixture = dataset_generation_fixture();
    let toml = std::fs::read_to_string(&fixture.config_path).unwrap()
        + &format!(
            "\n[[neighbors]]\naddress = \"{}\"\nremote_asn = 65012\n\
             import_policy_chain = [\"members-out\"]\n",
            DEPENDENTS[C]
        );
    std::fs::write(&fixture.config_path, toml).unwrap();
    fixture
}

/// Run `row` on markers that start as `start`, and return every marker that
/// ended wrong.
#[expect(
    clippy::too_many_lines,
    reason = "one row keeps its setup, its proof of the return it reached, and its marker check together"
)]
async fn run_row(row: Row, start: [bool; 4], forward: bool) -> Vec<String> {
    let name = format!("start={start:?} forward={forward} {row:?}");
    let fixture = direct_fixture();
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let keys = DEPENDENTS.map(|dependent| key(addr(dependent)));
    let rib_peers = keys.clone().map(|peer| harness.mgr.rib_peer_of(&peer));
    let (candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    let mut dependents = harness
        .mgr
        .prepare_dataset_dependents(&candidate, &prepared.changed_names(), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(dependents.len(), DEPENDENTS.len(), "FIXTURE: {name}");
    if row == Row::NoDependents {
        dependents.clear();
    }
    let rollback = prepared.publish();
    let (swaps, _rollback) = if forward {
        (Some(rollback.swaps()), Some(rollback))
    } else {
        rollback.restore();
        (None, None)
    };
    for (peer, marker) in keys.iter().zip(start) {
        let managed = harness.mgr.peers.get_mut(peer).unwrap();
        managed.pending_export_apply = marker;
    }
    if let Row::Unmanaged(index) = row {
        harness.mgr.peers.remove(&keys[index]).unwrap();
    }
    row.script(&harness);
    let sessions = DEPENDENTS.map(|dependent| Arc::clone(&harness.counters[&addr(dependent)]));
    let asked = sessions
        .each_ref()
        .map(|session| session.state_queries.load(Ordering::SeqCst));

    let log = RibLog::default();
    let (tx, rx) = mpsc::channel(1);
    harness.mgr.rib_tx = tx.clone();
    let step = async {
        let result = harness
            .mgr
            .refresh_dataset_generation_dependents(
                &dependents,
                swaps,
                OperatorReadAdmission::Served,
            )
            .await;
        // Read in the poll that returned, before the RIB runs again.
        (result, log.freed.load(Ordering::SeqCst))
    };
    let (result, freed) = tokio::select! {
        biased;
        () = serve_row(row, tx, rx, &log) => unreachable!("FIXTURE: the RIB ended"),
        done = step => done,
    };

    let expected = row.expected();
    let (kind, error) = match &result {
        Ok(()) => (Kind::Settled, ""),
        Err(DatasetRefreshFailure::Rejected(error)) => (Kind::Rejected, error.as_str()),
        Err(DatasetRefreshFailure::Ambiguous(error)) => (Kind::Ambiguous, error.as_str()),
    };
    assert_eq!(kind, expected.kind, "FIXTURE: {name}: {error}");
    assert!(
        error.contains(&expected.error) && error.is_empty() == expected.error.is_empty(),
        "FIXTURE: {name}: {error}"
    );
    let evaluations: Vec<Vec<usize>> = log
        .evaluations
        .lock()
        .unwrap()
        .iter()
        .map(|peers| {
            peers
                .iter()
                .map(|peer| rib_peers.iter().position(|known| known == peer).unwrap())
                .collect()
        })
        .collect();
    assert_eq!(evaluations, expected.evaluations, "FIXTURE: {name}");
    let mut queries = [0; 4];
    let mut refreshed = Vec::new();
    for (index, session) in sessions.iter().enumerate() {
        queries[index] = session.state_queries.load(Ordering::SeqCst) - asked[index];
        if session.route_refreshes.load(Ordering::SeqCst) > 0 {
            refreshed.push(index);
        }
    }
    assert_eq!(queries, expected.queries, "FIXTURE: {name}");
    assert_eq!(refreshed, expected.refreshed, "FIXTURE: {name}");
    assert_eq!(
        freed,
        matches!(
            row,
            Row::DownExport(Dispatch::FreedAtDeadline) | Row::Batch(Dispatch::FreedAtDeadline)
        ),
        "FIXTURE: {name}: the slot must be free before the step returns"
    );

    let mut wrong = Vec::new();
    let mut ended = Vec::new();
    for (index, peer) in keys.iter().enumerate() {
        let Some(managed) = harness.mgr.peers.get(peer) else {
            continue;
        };
        ended.push((DEPENDENTS[index], managed.pending_export_apply));
        let armed = kind == Kind::Ambiguous && EXPORTS[index] && index < expected.armed;
        if managed.pending_export_apply != (start[index] || armed) {
            wrong.push(format!(
                "{name} ({kind:?}): {} export marker is {}",
                DEPENDENTS[index], managed.pending_export_apply
            ));
        }
        assert!(
            IMPORTS[index] || !managed.pending_refresh,
            "FIXTURE: {name}"
        );
        if managed.pending_refresh != expected.import_owed.contains(&index) {
            wrong.push(format!(
                "{name} ({kind:?}): {} import marker is {}",
                DEPENDENTS[index], managed.pending_refresh
            ));
        }
    }
    println!("RESULT: {name}: {kind:?} {error:?} export markers {ended:?}");
    harness.shutdown().await;
    wrong
}

/// Every return, in both the forward call and the restoring call.
async fn run_rows(start: [bool; 4]) {
    let mut wrong = Vec::new();
    for row in rows() {
        for forward in [true, false] {
            wrong.extend(Box::pin(run_row(row, start, forward)).await);
        }
    }
    assert!(
        wrong.is_empty(),
        "RESULT: only an ambiguous dataset step may change an export marker:\n{}",
        wrong.join("\n")
    );
}

#[tokio::test(start_paused = true)]
async fn direct_start_false() {
    run_rows([false; 4]).await;
}

#[tokio::test(start_paused = true)]
async fn direct_start_true() {
    run_rows([true; 4]).await;
}

#[tokio::test(start_paused = true)]
async fn direct_start_mixed() {
    run_rows([true, false, true, false]).await;
}

/// One neighbor of the real-RIB fixture. A peer that is up and has an export
/// policy is registered with the RIB.
#[derive(Clone, Copy)]
struct Member {
    address: &'static str,
    export: Option<&'static str>,
    import: bool,
    up: bool,
}

const fn member(
    address: &'static str,
    export: Option<&'static str>,
    import: bool,
    up: bool,
) -> Member {
    Member {
        address,
        export,
        import,
        up,
    }
}

const MOVED: Option<&str> = Some("moved");
const KEPT: Option<&str> = Some("kept");
/// Changes with a reload like `MOVED` but reads no dataset, so contents that
/// change beside it are still published in place.
const PLAIN: Option<&str> = Some("plain");
/// The up, export-only targets: one export pair.
const PAIR: [&str; 3] = ["10.0.1.1", "10.0.1.2", "10.0.1.3"];
/// An up non-target whose own Route Refresh a case can fail.
const REFRESHED: &str = "10.0.2.5";
/// An up export-only non-target.
const SLOW: &str = "10.0.2.1";
/// Dependents that each case can bring up mid-step: import only, export only.
const RISES: &str = "10.0.3.1";
const EXPORT_RISES: &str = "10.0.3.2";
/// Not a dependent. Its session replacement can fail after the dataset step.
const REPLACED: &str = "10.0.4.1";

const MEMBERS: [Member; 13] = [
    member(PAIR[0], PLAIN, false, true),
    member(PAIR[1], PLAIN, false, true),
    member(PAIR[2], PLAIN, false, true),
    member("10.0.1.4", PLAIN, false, false),
    member("10.0.1.5", PLAIN, false, true),
    member("10.0.1.6", PLAIN, false, false),
    member(SLOW, KEPT, false, true),
    member("10.0.2.2", KEPT, false, false),
    member(REFRESHED, KEPT, true, true),
    member("10.0.2.6", KEPT, true, false),
    member(RISES, None, true, true),
    member(EXPORT_RISES, KEPT, false, true),
    member(REPLACED, None, false, true),
];

/// Why a generation fails after it publishes the dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    None,
    /// A down peer is up after its own export re-evaluation.
    ExportRises,
    /// The peer's Route Refresh fails.
    Refresh,
    /// The peer's session is too busy to take the Route Refresh in time.
    RefreshTimesOut,
    /// A down peer is up at the final check.
    Rises,
    /// A session replacement fails after the dataset step returned `Ok`.
    AfterOk,
}

impl Failure {
    fn error(self) -> &'static str {
        match self {
            Self::None => "",
            Self::ExportRises => {
                "dataset dependent 10.0.3.2 established during down-peer export settlement"
            }
            Self::Refresh | Self::RefreshTimesOut => "dataset import refresh 10.0.2.5: ",
            Self::Rises => "dataset dependent 10.0.3.1 established during refresh settlement",
            Self::AfterOk => "injected reconfigure failure for 10.0.4.1",
        }
    }
}

/// What one registered client holds and was ever sent.
struct Client {
    outbound: mpsc::Receiver<OutboundRouteUpdate>,
    routes: BTreeMap<Prefix, Option<u32>>,
    sent: BTreeSet<(Prefix, Option<u32>)>,
}

impl Client {
    fn drain(&mut self) {
        while let Ok(update) = self.outbound.try_recv() {
            for (prefix, _) in update.shared_withdraw.iter().chain(&update.withdraw) {
                self.routes.remove(prefix);
            }
            for route in update.announce.iter() {
                self.routes.insert(route.prefix, route.med_attr());
                self.sent.insert((route.prefix, route.med_attr()));
            }
        }
    }
}

/// Origin 64500 is in both dataset contents, 64999 only in the candidate's.
const ALLOWED: Prefix = Prefix::V4(Ipv4Prefix {
    addr: Ipv4Addr::new(198, 51, 100, 0),
    len: 24,
});
const CANDIDATE_ONLY: Prefix = Prefix::V4(Ipv4Prefix {
    addr: Ipv4Addr::new(203, 0, 113, 0),
    len: 24,
});
const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 50));

fn source_route(prefix: Prefix, origin: u32) -> rustbgpd_rib::Route {
    let mut route = crate::test_support::route_from_peer(
        prefix,
        SOURCE,
        rustbgpd_rib::RouteOrigin::Ebgp,
        0,
        SOURCE,
    );
    route.attributes = rustbgpd_rib::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65050, origin])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 50)),
    ]);
    route
}

/// The generation harness on a real RIB actor, with two routes in its table
/// and one client per registered peer.
struct RealRib {
    fixture: RsFixture,
    prior: Config,
    live: Arc<rustbgpd_policy::datasets::DatasetHandle>,
    members: Vec<Member>,
    harness: Box<GenerationHarness>,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib: tokio::task::JoinHandle<()>,
    clients: BTreeMap<IpAddr, Client>,
    /// The policy and dataset commands the manager sent the RIB.
    commands: GenerationPolicyCommands,
    _source: mpsc::Receiver<OutboundRouteUpdate>,
}

impl RealRib {
    fn write(fixture: &RsFixture, members: &[Member], med: u32) {
        let allowed = |policy: &str, med: u32| {
            format!(
                "policy {policy} {{\n\
                   term allowed {{ if route.origin-as in members {{ set med {med}; accept }} }}\n\
                   term rest {{ reject }}\n}}\n"
            )
        };
        std::fs::write(
            fixture.dir.path().join("members.rpol"),
            format!(
                "dataset asn-set members\n{}{}{}\
                 policy plain {{\n\
                   term allowed {{ if route.prefix == {ALLOWED} {{ set med {med}; accept }} }}\n\
                   term rest {{ reject }}\n}}\n",
                allowed("moved", med),
                allowed("kept", 5),
                allowed("guard", 1)
            ),
        )
        .unwrap();
        let mut toml = format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
             [global.telemetry]\nlog_format = \"json\"\n\n\
             [policy]\nrpol_files = [{:?}]\n\n\
             [policy.datasets.members]\npath = \"members.list\"\n",
            fixture.dir.path().join("members.rpol").to_str().unwrap()
        );
        for (asn, member) in (65002_u32..).zip(members) {
            let _ = write!(
                toml,
                "\n[[neighbors]]\naddress = \"{}\"\nremote_asn = {asn}\n",
                member.address
            );
            if let Some(export) = member.export {
                let _ = writeln!(toml, "export_policy_chain = [\"{export}\"]");
            }
            if member.import {
                toml += "import_policy_chain = [\"guard\"]\n";
            }
        }
        fixture.write_toml(&toml);
    }

    async fn start(failure: Failure) -> Self {
        let mut members = MEMBERS.to_vec();
        for member in &mut members {
            member.up &= !(failure == Failure::ExportRises && member.address == EXPORT_RISES
                || failure == Failure::Rises && member.address == RISES);
        }
        let mut rig = Self::start_with(members).await;
        rig.fail(failure);
        rig
    }

    async fn start_with(members: Vec<Member>) -> Self {
        Self::with_sessions(members, generation_session).await
    }

    async fn with_sessions(
        members: Vec<Member>,
        session: impl Fn(IpAddr) -> (PeerHandle, Arc<GenerationSessionCounters>),
    ) -> Self {
        let mut rig = Self::registered(members, session).await;
        let wrong = rig.differences_from_old("start", |_| false).await;
        assert!(wrong.is_empty(), "FIXTURE: {wrong:?}");
        rig
    }

    async fn registered(
        members: Vec<Member>,
        session: impl Fn(IpAddr) -> (PeerHandle, Arc<GenerationSessionCounters>),
    ) -> Self {
        let fixture = RsFixture::new();
        std::fs::write(fixture.dir.path().join("members.list"), "64500\n").unwrap();
        Self::write(&fixture, &members, 10);
        let prior = fixture.load();
        let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
        let mut harness = Box::new(GenerationHarness::with_sessions(&prior, None, session));
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(256);
        let rib = tokio::spawn(
            rustbgpd_rib::RibManager::new(
                rib_rx,
                mpsc::channel(1).1,
                None,
                None,
                harness.mgr.metrics.clone(),
            )
            .run(),
        );
        harness.rib.abort();
        harness.mgr.rib_tx = rib_tx.clone();
        let (commands, _relay) = record_generation_policy_commands(&mut harness);

        let source = PeerId::from_addr(SOURCE);
        let (source_up, source_rx) = generation_peer_up(source, 9001, None);
        rib_tx.send(source_up).await.unwrap();
        let mut clients = BTreeMap::new();
        for member in &members {
            let address = addr(member.address);
            if !member.up {
                harness.counters[&address]
                    .states
                    .lock()
                    .unwrap()
                    .push_back(SessionState::Idle);
            } else if member.export.is_some() {
                let peer_key = key(address);
                let peer = harness.mgr.rib_peer_of(&peer_key);
                let managed = &harness.mgr.peers[&peer_key];
                let session_id = managed.session_id();
                rib_tx
                    .send(RibUpdate::SetPeerExportEncoder {
                        peer,
                        session_id,
                        encoder: Arc::new(crate::test_support::AnyExport),
                    })
                    .await
                    .unwrap();
                let (peer_up, outbound) =
                    generation_peer_up(peer, session_id, managed.export_policy.clone());
                managed
                    .handle()
                    .rib_registration_state()
                    .send_test_lifecycle(&rib_tx, peer_up)
                    .await
                    .unwrap();
                clients.insert(
                    address,
                    Client {
                        outbound,
                        routes: BTreeMap::new(),
                        sent: BTreeSet::new(),
                    },
                );
            }
        }
        rib_tx
            .send(RibUpdate::RoutesReceived {
                peer: source,
                session_id: 9001,
                announced: vec![
                    source_route(ALLOWED, 64500),
                    source_route(CANDIDATE_ONLY, 64999),
                ],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        Self {
            fixture,
            prior,
            live,
            members,
            harness,
            rib_tx,
            rib,
            clients,
            commands,
            _source: source_rx,
        }
    }

    /// Script the sessions so the generation fails as `failure` describes.
    fn fail(&mut self, failure: Failure) {
        let rises = [
            SessionState::Idle,
            SessionState::Idle,
            SessionState::Established,
        ];
        let script = |address: &str| {
            let mut states = self.harness.counters[&addr(address)].states.lock().unwrap();
            states.clear();
            states.extend(rises);
        };
        match failure {
            Failure::None => {}
            Failure::ExportRises => script(EXPORT_RISES),
            Failure::Rises => script(RISES),
            Failure::RefreshTimesOut => self.fail_refresh(PeerCommandError::TimedOut {
                operation: "send_route_refresh",
                deadline: Duration::from_millis(500),
            }),
            Failure::Refresh => self.fail_refresh(PeerCommandError::SendFailed(
                "scripted writer rejection".to_string(),
            )),
            Failure::AfterOk => {
                self.harness
                    .mgr
                    .inject_reconfigure_failures
                    .insert(key(addr(REPLACED)), 0);
            }
        }
    }

    fn fail_refresh(&self, error: PeerCommandError) {
        fail_refresh(&self.harness.counters[&addr(REFRESHED)], error);
    }

    /// The candidate with `moved` at `med` and new dataset contents.
    fn candidate(&self, med: u32) -> (Config, PreparedDatasetGeneration) {
        Self::write(&self.fixture, &self.members, med);
        prepare_dataset_candidate(&self.fixture, &self.prior)
    }

    async fn reload(&mut self, med: u32, failure: Failure) -> ReloadGenerationOutcome {
        let (mut candidate, prepared) = self.candidate(med);
        if failure == Failure::AfterOk {
            let replaced = self.members.len() - 1;
            assert_eq!(
                self.members[replaced].address, REPLACED,
                "FIXTURE: replaced peer"
            );
            candidate.neighbors[replaced].hold_time = Some(60);
        }
        let actions = plan_reload_peer_actions(&self.prior, &candidate).unwrap();
        Box::pin(
            self.harness
                .mgr
                .apply_reload_generation(candidate, actions, prepared),
        )
        .await
    }

    fn marker(&self, address: &str) -> bool {
        self.harness.mgr.peers[&key(addr(address))].pending_export_apply
    }

    fn set_export_markers(&mut self, marker: bool) {
        for member in self.members.iter().filter(|member| member.export.is_some()) {
            self.harness
                .mgr
                .peers
                .get_mut(&key(addr(member.address)))
                .unwrap()
                .pending_export_apply = marker;
        }
    }

    /// Wait until the RIB has done its queued and timed work, then read what
    /// every client was sent.
    async fn read_clients(&mut self) {
        for _ in 0..2 {
            let (reply, answer) = oneshot::channel();
            self.rib_tx
                .send(RibUpdate::QueryLocRibCount { reply })
                .await
                .unwrap();
            answer.await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        for client in self.clients.values_mut() {
            client.drain();
        }
    }

    /// Every way the manager, the sessions, the RIB and the clients differ
    /// from the prior configuration, and every marker that isn't `marker`.
    async fn differences_from_old(
        &mut self,
        when: &str,
        marker: impl Fn(&Member) -> bool,
    ) -> Vec<String> {
        self.read_clients().await;
        let mut wrong = Vec::new();
        for resolved in self.prior.resolved_neighbors().unwrap() {
            let address = resolved.transport_config.remote_addr.ip();
            let member = self
                .members
                .iter()
                .find(|member| addr(member.address) == address)
                .unwrap();
            let mut check = |same: bool, what: String| {
                if !same {
                    wrong.push(format!("{when}: {address}: {what}"));
                }
            };
            let peer_key = key(address);
            let managed = &self.harness.mgr.peers[&peer_key];
            check(
                managed.pending_export_apply == marker(member),
                format!("export marker is {}", managed.pending_export_apply),
            );
            check(
                managed.export_policy == resolved.export_policy,
                "manager export policy isn't OLD".to_string(),
            );
            check(
                managed.import_policy == resolved.import_policy,
                "manager import policy isn't OLD".to_string(),
            );
            let session = &self.harness.counters[&address];
            check(
                session.export_installs.load(Ordering::SeqCst) == 0
                    || *session.installed_export.lock().unwrap() == resolved.export_policy,
                "session export policy isn't OLD".to_string(),
            );
            check(
                session.import_installs.load(Ordering::SeqCst) == 0
                    || *session.installed_import.lock().unwrap() == resolved.import_policy,
                "session import policy isn't OLD".to_string(),
            );
            let Some(client) = self.clients.get(&address) else {
                continue;
            };
            let installed =
                rib_installed_export_chain(&self.rib_tx, self.harness.mgr.rib_peer_of(&peer_key))
                    .await;
            check(
                installed
                    == resolved
                        .export_policy
                        .as_ref()
                        .map(PolicyChain::compiled_shared),
                "RIB export policy isn't OLD".to_string(),
            );
            let med = if member.export == KEPT { 5 } else { 10 };
            check(
                client.routes == BTreeMap::from([(ALLOWED, Some(med))]),
                format!("client holds {:?}", client.routes),
            );
        }
        wrong
    }

    /// The forward policy step reached the RIB before the unwind, and the
    /// candidate data reached the clients if `data`.
    fn assert_moved_forward(&self, data: bool) {
        for peer in PAIR {
            assert_eq!(
                self.harness.export_installs(peer),
                2,
                "FIXTURE: {peer} is installed NEW, then OLD"
            );
            assert!(
                self.clients[&addr(peer)]
                    .sent
                    .contains(&(ALLOWED, Some(20))),
                "FIXTURE: the RIB exported NEW to {peer}"
            );
        }
        for (address, client) in &self.clients {
            let reads =
                |member: &Member| addr(member.address) == *address && member.export != PLAIN;
            assert_eq!(
                client
                    .sent
                    .iter()
                    .any(|(prefix, _)| *prefix == CANDIDATE_ONLY),
                data && self.members.iter().any(reads),
                "FIXTURE: {address}: candidate dataset contents"
            );
        }
    }

    fn policy_commands(&self) -> Vec<Vec<IpAddr>> {
        self.commands
            .lock()
            .unwrap()
            .iter()
            .filter(|(kind, _)| *kind == "replace")
            .map(|(_, peers)| peers.clone())
            .collect()
    }

    async fn shutdown(self) {
        Box::pin(self.harness.shutdown()).await;
        self.rib.abort();
    }
}

// Complete the real preparation before losing its acknowledgement. A
// refusal at the first session then prevents any cohort from adopting it.
#[tokio::test(start_paused = true)]
async fn timed_out_prepare_cannot_export_a_previous_dataset_generation() {
    Box::pin(check_unanswered_prepare(true)).await;
}

#[tokio::test(start_paused = true)]
async fn dropped_prepare_cannot_export_a_previous_dataset_generation() {
    Box::pin(check_unanswered_prepare(false)).await;
}

async fn check_unanswered_prepare(timeout: bool) {
    use rustbgpd_policy::{datasets::DatasetData, sets::AsnSet};

    let mut rig = RealRib::start_with(PAIR.map(|p| member(p, MOVED, false, true)).to_vec()).await;
    let (candidate, _) = rig.candidate(20);
    let targets: Vec<_> = candidate
        .resolved_neighbors()
        .unwrap()
        .into_iter()
        .map(|resolved| ResolvedPeerPolicy {
            address: resolved.transport_config.remote_addr.ip(),
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: resolved.export_policy,
        })
        .collect();
    let target = targets[0].export_policy.clone().unwrap();
    rig.harness.counters[&targets[0].address]
        .reject_export_updates
        .store(1, Ordering::SeqCst);
    let (relay, mut rx) = mpsc::channel(8);
    let rib = std::mem::replace(&mut rig.harness.mgr.rib_tx, relay);
    let observer = tokio::spawn(async move {
        let Some(RibUpdate::PrepareExportPolicyDestination {
            peer,
            preparation,
            export_policy,
            mut reply,
        }) = rx.recv().await
        else {
            panic!("expected preparation")
        };
        let (confirmed, completed) = oneshot::channel();
        rib.send(RibUpdate::PrepareExportPolicyDestination {
            peer,
            preparation,
            export_policy,
            reply: confirmed,
        })
        .await
        .unwrap();
        completed.await.unwrap().unwrap();
        if timeout {
            reply.closed().await;
        }
        drop(reply);
        while let Some(update) = rx.recv().await {
            assert!(!matches!(
                update,
                RibUpdate::ReplacePeerExportPolicies { .. }
            ));
            rib.send(update).await.unwrap();
        }
    });
    let error = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot(targets)
        .await
        .unwrap_err();
    assert!(
        error.contains("injected export-policy apply failure"),
        "{error}"
    );
    rig.harness.mgr.rib_tx = rig.rib_tx.clone();
    observer.await.unwrap();

    // The new client is the first on the candidate policy. It must get
    // exactly the newly permitted prefix, not the one from Prepare.
    rig.live
        .refresh(DatasetData::Asn(AsnSet::new([64999])))
        .unwrap();
    let peer = PeerId::from_addr(addr(SLOW));
    rig.rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 77,
            encoder: Arc::new(crate::test_support::AnyExport),
        })
        .await
        .unwrap();
    let (up, outbound) = generation_peer_up(peer, 77, Some(target));
    rig.rib_tx.send(up).await.unwrap();
    rig.clients.insert(
        addr(SLOW),
        Client {
            outbound,
            routes: BTreeMap::new(),
            sent: BTreeSet::new(),
        },
    );
    rig.read_clients().await;
    assert_eq!(
        rig.clients[&addr(SLOW)].sent,
        BTreeSet::from([(CANDIDATE_ONLY, Some(20))]),
        "timeout={timeout}"
    );
    rig.shutdown().await;
}

fn assert_no_differences(case: &str, wrong: &[String]) {
    println!("RESULT: {case}: differences {wrong:?}");
    assert!(
        wrong.is_empty(),
        "RESULT: {case} must leave the prior policy, routes and markers:\n{}",
        wrong.join("\n")
    );
}

async fn compensated(failure: Failure) {
    let mut rig = RealRib::start(failure).await;
    let outcome = rig.reload(20, failure).await;
    println!(
        "RESULT: {failure:?}: {outcome:?} policy commands {:?}",
        rig.policy_commands()
    );
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
            if error.contains(failure.error())),
        "RESULT: {failure:?}: a clean failure must compensate: {outcome:?}"
    );
    let pin = rig.live.pin();
    assert_eq!((pin.generation, pin.data.records()), (3, 1));
    let wrong = rig
        .differences_from_old(&format!("{failure:?}"), |_| false)
        .await;
    rig.assert_moved_forward(failure != Failure::ExportRises);
    assert_no_differences(&format!("{failure:?}"), &wrong);
    rig.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn real_rib_forward_rejection_then_unwind() {
    for failure in [
        Failure::ExportRises,
        Failure::Refresh,
        Failure::RefreshTimesOut,
        Failure::Rises,
    ] {
        Box::pin(compensated(failure)).await;
    }
}

/// A dependent works through a burst of long import turns. One such turn
/// must not fail the reload, and above all not the undo of the reload, after
/// which the daemon stops.
#[tokio::test(start_paused = true)]
async fn real_rib_busy_dependent_is_asked_again() {
    let mut rig = RealRib::start(Failure::None).await;
    let session = Arc::clone(&rig.harness.counters[&addr(REFRESHED)]);
    session.long_turns.store(2, Ordering::SeqCst);
    let outcome = rig.reload(20, Failure::None).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "RESULT: {outcome:?}"
    );
    assert_eq!(session.long_turns.load(Ordering::SeqCst), 1);
    let requests = session.route_refreshes.load(Ordering::SeqCst);
    assert_eq!(requests, 2, "one withdrawn, one answered");
    assert!(!rig.harness.mgr.peers[&key(addr(REFRESHED))].pending_refresh);
    rig.shutdown().await;
}

/// The time one busy neighbor's refresh request needs is not taken from the
/// state check that ends the step: a miss there stops the daemon.
#[tokio::test(start_paused = true)]
async fn real_rib_busy_dependent_does_not_spend_the_last_state_check() {
    let mut stopped = Vec::new();
    for (first, second) in [(1_500, 1_200), (2_300, 350)] {
        let mut rig = RealRib::start(Failure::None).await;
        let session = Arc::clone(&rig.harness.counters[&addr(REFRESHED)]);
        session.long_turns.store(1, Ordering::SeqCst);
        session.long_turn_ms.store(first, Ordering::SeqCst);
        session.second_turn_ms.store(second, Ordering::SeqCst);
        let outcome = rig.reload(20, Failure::None).await;
        println!("RESULT: {first}+{second}: {outcome:?}");
        if matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)) {
            stopped.push((first, second));
        }
        rig.shutdown().await;
    }
    assert!(
        stopped.is_empty(),
        "RESULT: the daemon stops for {stopped:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn real_rib_late_failure_after_ok() {
    compensated(Failure::AfterOk).await;
}

/// The unwind's own dataset step fails. Either result fences the daemon; a
/// definite failure still returns the markers, and an ambiguous one leaves
/// them set.
#[tokio::test(start_paused = true)]
async fn real_rib_failed_unwind() {
    let mut wrong = Vec::new();
    for ambiguous in [false, true] {
        let mut rig = RealRib::start(Failure::Refresh).await;
        rig.fail_refresh(if ambiguous {
            PeerCommandError::ReplyDropped
        } else {
            PeerCommandError::SendFailed("scripted second rejection".to_string())
        });
        let outcome = rig.reload(20, Failure::Refresh).await;
        println!("RESULT: failed unwind ambiguous={ambiguous}: {outcome:?}");
        assert!(
            matches!(&outcome, ReloadGenerationOutcome::CompensationAmbiguous(error)
                if error.contains("restore dataset dependents: dataset import refresh")),
            "RESULT: a failed unwind must fence: {outcome:?}"
        );
        wrong.extend(
            rig.differences_from_old(&format!("failed unwind ambiguous={ambiguous}"), |member| {
                ambiguous && member.export == KEPT
            })
            .await,
        );
        rig.assert_moved_forward(true);
        rig.shutdown().await;
    }
    assert_no_differences("failed unwind", &wrong);
}

/// A healthy dependent that misses one 100 ms probe and answers the retry
/// changes no result and keeps no marker.
#[tokio::test(start_paused = true)]
async fn real_rib_slow_dependent() {
    // Query 1 is the preflight, then two per dataset step.
    for (failure, late_queries, queries) in [(Failure::None, 2..=3, 4), (Failure::Rises, 2..=5, 6)]
    {
        for late in late_queries {
            let mut rig = RealRib::start(failure).await;
            let slow = Arc::clone(&rig.harness.counters[&addr(SLOW)]);
            slow.late_state_queries.lock().unwrap().insert(late);
            let outcome = rig.reload(20, failure).await;
            let case = format!("slow {failure:?} query {late}");
            println!("RESULT: {case}: {outcome:?}");
            assert_eq!(
                slow.state_queries.load(Ordering::SeqCst),
                queries,
                "FIXTURE: {case}: one retry"
            );
            if failure == Failure::None {
                assert!(
                    matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                    "RESULT: {case} must apply: {outcome:?}"
                );
                for member in MEMBERS {
                    assert!(
                        !rig.marker(member.address),
                        "RESULT: {case}: {} keeps a false export marker",
                        member.address
                    );
                }
            } else {
                assert!(
                    matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
                        if error.contains(failure.error())),
                    "RESULT: {case} must not fence: {outcome:?}"
                );
                let wrong = rig.differences_from_old(&case, |_| false).await;
                assert_no_differences(&case, &wrong);
            }
            rig.shutdown().await;
        }
    }
}

/// The unwind misses its state probe after the session accepts OLD. The
/// RIB replacement still restores the clients before the next reload.
#[tokio::test(start_paused = true)]
async fn real_rib_missed_probe_restores_export_before_the_next_dataset_change() {
    let target = PAIR[0];
    let mut rig = RealRib::start_with(vec![
        member(target, PLAIN, false, true),
        member(SLOW, KEPT, false, true),
        member(RISES, None, true, false),
    ])
    .await;
    rig.fail(Failure::Rises);
    let session = Arc::clone(&rig.harness.counters[&addr(target)]);
    // Install 1 is NEW; install 2 is the unwind's OLD.
    session
        .late_state_query_after_export
        .store(2, Ordering::SeqCst);
    let outcome = rig.reload(20, Failure::Rises).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
            if error.contains(Failure::Rises.error())),
        "expected the rising dependent to abort and the unwind to finish: {outcome:?}"
    );
    assert_eq!(rig.harness.export_installs(target), 2, "FIXTURE");
    let late = session.late_state_queries.lock().unwrap().len();
    assert_eq!(late, 1, "FIXTURE: one late probe");
    let wrong = rig
        .differences_from_old("after missed restore probe", |_| false)
        .await;
    assert_no_differences("after missed restore probe", &wrong);
    assert!(
        rig.clients[&addr(target)]
            .sent
            .contains(&(ALLOWED, Some(20))),
        "the target actually advertised NEW before returning to OLD"
    );
    let pin = rig.live.pin();
    assert_eq!((pin.generation, pin.data.records()), (3, 1));

    // Keep the chains and publish the other dataset contents. The client that
    // reads them must now receive the previously excluded prefix, and the
    // target keeps its OLD routes.
    let replacements = rig.policy_commands();
    let outcome = rig.reload(10, Failure::None).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(receipt)
        if receipt.policy_updated == 0),
        "{outcome:?}"
    );
    let pin = rig.live.pin();
    assert_eq!((pin.generation, pin.data.records()), (4, 2));
    rig.read_clients().await;
    for (address, routes) in [
        (target, BTreeMap::from([(ALLOWED, Some(10))])),
        (
            SLOW,
            BTreeMap::from([(ALLOWED, Some(5)), (CANDIDATE_ONLY, Some(5))]),
        ),
    ] {
        assert_eq!(rig.clients[&addr(address)].routes, routes);
    }

    let unchanged = rig.harness.mgr.current_config.clone();
    let outcome = rig.harness.apply(&unchanged).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(receipt)
        if receipt.policy_updated == 0),
        "{outcome:?}"
    );
    assert_eq!(rig.live.pin().generation, 4);
    assert_eq!(rig.harness.export_installs(target), 2);
    assert_eq!(
        rig.policy_commands(),
        replacements,
        "no chain replacement was owed"
    );
    rig.shutdown().await;
}

/// Run a generation's steps by hand up to a rejected dataset step, then its
/// restoring steps. With `leftover`, every export dependent carries the
/// false marker a rejected step used to leave into the policy restore; the
/// restoring dataset step used to clear it. Returns the restore's policy
/// commands.
#[expect(
    clippy::too_many_lines,
    reason = "one case keeps the forward steps, the restore and its comparison in order"
)]
async fn restore_after_rejection(leftover: bool) -> Vec<Vec<IpAddr>> {
    let case = format!("restore leftover={leftover}");
    let mut rig = RealRib::start(Failure::Rises).await;
    let (candidate, prepared) = rig.candidate(20);
    let dependents = rig
        .harness
        .mgr
        .prepare_dataset_dependents(&candidate, &prepared.changed_names(), &mut Vec::new())
        .await
        .unwrap();
    let targets: Vec<_> = candidate
        .resolved_neighbors()
        .unwrap()
        .into_iter()
        .filter_map(|resolved| {
            let address = resolved.transport_config.remote_addr.ip();
            let target = rig
                .members
                .iter()
                .any(|member| addr(member.address) == address && member.export == PLAIN);
            target.then_some(ResolvedPeerPolicy {
                address,
                interface: None,
                vrf: None,
                import_policy: resolved.import_policy,
                export_policy: resolved.export_policy,
            })
        })
        .collect();
    let served = OperatorReadAdmission::Served;
    let priors = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot_with_prestage_reads(targets, true, served)
        .await
        .unwrap();
    assert_eq!(priors.len(), 6, "FIXTURE: {case}: targets");
    let rollback = prepared.publish();
    let rejected = rig
        .harness
        .mgr
        .refresh_dataset_generation_dependents(&dependents, Some(rollback.swaps()), served)
        .await;
    assert!(
        matches!(&rejected, Err(DatasetRefreshFailure::Rejected(error))
            if error == Failure::Rises.error()),
        "FIXTURE: {case}"
    );
    rig.read_clients().await;
    let markers = |rig: &RealRib| -> Vec<&str> {
        rig.members
            .iter()
            .map(|member| member.address)
            .filter(|address| rig.marker(address))
            .collect()
    };
    assert!(
        markers(&rig).is_empty(),
        "RESULT: {case}: the rejected step left {:?}",
        markers(&rig)
    );
    if leftover {
        rig.set_export_markers(true);
    }

    rig.commands.lock().unwrap().clear();
    rollback.restore();
    let restored = rig
        .harness
        .mgr
        .restore_resolved_policy_snapshot(priors, false, served)
        .await;
    assert!(restored.is_ok(), "RESULT: {case}: the restore must succeed");
    let commands = rig.policy_commands();
    let expected: Vec<&str> = rig
        .members
        .iter()
        .filter(|member| leftover && member.export.is_some())
        .filter(|member| !(member.export == PLAIN && member.up))
        .map(|member| member.address)
        .collect();
    println!(
        "RESULT: {case}: policy commands {commands:?} markers after the policy restore {:?}",
        markers(&rig)
    );
    assert_eq!(markers(&rig), expected, "RESULT: {case}: markers");
    if leftover {
        rig.set_export_markers(false);
    }
    let settled = rig
        .harness
        .mgr
        .refresh_dataset_generation_dependents(&dependents, None, served)
        .await;
    assert!(
        settled.is_ok(),
        "RESULT: {case}: the restoring dataset step must succeed"
    );
    let wrong = rig.differences_from_old(&case, |_| false).await;
    rig.assert_moved_forward(true);
    assert_no_differences(&case, &wrong);
    rig.shutdown().await;
    commands
}

/// Without the false marker, unwind targets can share a RIB command again.
/// The restore still puts every policy and route back, with the same result.
#[tokio::test(start_paused = true)]
async fn real_rib_restore_with_and_without_old_marker() {
    let clean = Box::pin(restore_after_rejection(false)).await;
    let leftover = Box::pin(restore_after_rejection(true)).await;
    let pair: BTreeSet<IpAddr> = PAIR.map(addr).into();
    assert!(
        clean
            .iter()
            .any(|peers| pair.is_subset(&peers.iter().copied().collect())),
        "RESULT: without a marker, one command names the whole pair: {clean:?}"
    );
    assert!(
        !leftover.is_empty() && leftover.iter().all(|peers| peers.len() == 1),
        "RESULT: with a marker, every command names one peer: {leftover:?}"
    );
}
