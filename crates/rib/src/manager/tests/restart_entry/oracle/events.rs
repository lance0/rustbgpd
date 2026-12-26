//! Each event that can meet a paged entry: queued with it, or arriving after
//! some of its pages.

use super::super::super::outbound_prefix_limits::limit_config;
use super::*;

mod held;

/// Rows of the restarting source, and rows per page.
const ROWS: u32 = 64;
const PAGE: usize = 4;

#[derive(Clone, Copy, Debug)]
enum Event {
    Nothing,
    SourceReturns,
    SourceReturnsAndEndsAgain { keep: bool },
    SourceDeleted,
    SourceDeletedThenUpdates,
    OtherDown,
    OtherRestarts,
    OtherDeleted,
    OtherUpdates,
    PolicyReload,
    Refresh,
    ClientJoins(Receives),
    ClientLeaves,
    SourceDown,
    SourceEndsAgain { returns: bool },
    SourceReplaced,
    SourceUpdates,
    SourceRefreshes,
    SecondEndOfRib,
    OtherFamilyEndsOfRib,
    OtherHoldEnds,
    TimersDue,
    HoldTimeEnds,
    LocalRoutes,
    LimitChanges,
}

/// What the pages belong to.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Job {
    /// The end of session 1.
    Restart,
    /// End-of-RIB of session 2, which sent half the rows again.
    EndOfRib,
    /// The LLST of session 1 in the replay of session 3.
    Expiry,
    /// The end of session 1 in the middle of a selection release. IPv6 is
    /// held too, and stays so if `ipv6_waits`.
    Release { ipv6_waits: bool },
    /// A step that selects, beside a hold. `both` says that every session has
    /// IPv6 routes beside its IPv4 routes.
    Held {
        step: held::Step,
        phase: held::Phase,
        both: bool,
    },
}

/// Awaited for the End-of-RIB of IPv4 and of IPv6. They send no routes.
const AWAITED: [(Ipv4Addr, (Afi, Safi)); 2] = [
    (Ipv4Addr::new(203, 0, 113, 4), FAMILY),
    (Ipv4Addr::new(203, 0, 113, 6), (Afi::Ipv6, Safi::Unicast)),
];

thread_local! {
    /// Turns that ended with pages of an entry left in the middle of a release.
    static PAGES_IN_RELEASE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Whether the source has restarted. Its end waits for the open page of the
    /// release.
    static ENTERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn count_release_page_turn(manager: &RibManager) {
    count_page_turn(manager);
    ENTERED.set(manager.gr_peers.contains_key(&peer_v4(SOURCE)));
    if manager.paging_source_input() && manager.unicast_release_in_progress(Afi::Ipv4) {
        PAGES_IN_RELEASE.set(PAGES_IN_RELEASE.get() + 1);
    }
}

const AT_END_OF_RIB: [Event; 19] = [
    Event::Nothing,
    Event::SourceDown,
    Event::SourceEndsAgain { returns: false },
    Event::SourceEndsAgain { returns: true },
    Event::SourceReplaced,
    Event::SourceDeleted,
    Event::SourceUpdates,
    Event::SourceRefreshes,
    Event::SecondEndOfRib,
    Event::OtherFamilyEndsOfRib,
    Event::TimersDue,
    Event::OtherDown,
    Event::OtherRestarts,
    Event::OtherUpdates,
    Event::PolicyReload,
    Event::Refresh,
    Event::ClientJoins(Receives::Winner),
    Event::ClientJoins(Receives::ClientBest),
    Event::ClientLeaves,
];

const EVENTS: [Event; 16] = [
    Event::Nothing,
    Event::SourceReturns,
    Event::SourceReturnsAndEndsAgain { keep: false },
    Event::SourceReturnsAndEndsAgain { keep: true },
    Event::SourceDeleted,
    Event::SourceDeletedThenUpdates,
    Event::OtherDown,
    Event::OtherRestarts,
    Event::OtherDeleted,
    Event::OtherUpdates,
    Event::PolicyReload,
    Event::Refresh,
    Event::ClientJoins(Receives::Winner),
    Event::ClientJoins(Receives::AddPath),
    Event::ClientJoins(Receives::ClientBest),
    Event::ClientLeaves,
];

/// The source wins most rows, some of them over `OTHER`, and loses some.
/// Every sixteenth row may not outlive the restart (RFC 9494).
fn source_rows() -> Vec<Route> {
    let row = |row| {
        let route = make_route_with_lp(prefix(row), SOURCE, 200);
        if row % 16 == 3 {
            tagged(route, rustbgpd_wire::COMMUNITY_NO_LLGR)
        } else {
            route
        }
    };
    (0..ROWS).map(row).collect()
}

fn other_rows() -> Vec<Route> {
    (0..ROWS)
        .filter(|row| row % 4 != 1)
        .map(|row| {
            let preference = if row % 4 == 2 { 300 } else { 100 };
            let route = make_route_with_lp(prefix(row), OTHER, preference);
            if row % 8 == 4 {
                tagged(route, rustbgpd_wire::COMMUNITY_LLGR_STALE)
            } else {
                route
            }
        })
        .collect()
}

impl Side {
    /// A manager that waits for both of [`AWAITED`], and for the source in
    /// `families`.
    async fn held(entry: Entry, monitored: bool, families: &[(Afi, Safi)]) -> Self {
        crate::loc_rib::TEST_PAGE_ROWS.set(PAGE);
        let (bmp, monitor) = mpsc::channel(4096);
        let mut side = Self::with(entry, |manager| {
            let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: AWAITED
                    .map(|(address, family)| (address, vec![family]))
                    .into_iter()
                    .chain([(SOURCE, families.to_vec())])
                    .map(|(address, families)| SelectionDeferralWaiterConfig {
                        peer: peer_v4(address).into(),
                        families,
                    })
                    .collect(),
            });
            manager.actor_turn_check = Some(count_release_page_turn);
            if monitored {
                manager = manager.with_bmp_tx(bmp);
            }
            manager
        });
        side.bmp = monitored.then_some(monitor);
        for (address, family) in AWAITED {
            for message in receive_only_waiter(peer_v4(address), 1, &[family]) {
                side.send(message).await;
            }
        }
        side.outcome().await;
        side
    }

    async fn awaited_end(&self, index: usize) {
        let (address, (afi, safi)) = AWAITED[index];
        self.send(RibUpdate::EndOfRib {
            peer: peer_v4(address),
            session_id: 1,
            afi,
            safi,
        })
        .await;
    }

    /// Start the release of IPv4 and stop once a client has its first rows.
    async fn half_released(&self) {
        self.awaited_end(0).await;
        let mut spins = 0;
        while self.wires[&client(0)].0.is_empty() {
            tokio::task::yield_now().await;
            spins += 1;
            assert!(spins < 10_000, "the release sends nothing");
        }
    }

    /// Half the rows come back. End-of-RIB sweeps the others.
    async fn half_returns(&mut self, session: u64, long_lived: bool) {
        let up = Session::new(SOURCE, session, long_lived, Receives::Winner);
        self.up(up).await;
        let routes = source_rows().into_iter().step_by(2).collect();
        self.send(received(SOURCE, session, routes)).await;
    }

    async fn end_of_rib(&mut self, session: u64, afi: Afi) {
        self.send(RibUpdate::EndOfRib {
            peer: peer_v4(SOURCE),
            session_id: session,
            afi,
            safi: Safi::Unicast,
        })
        .await;
    }

    async fn returns(&mut self, session: u64, long_lived: bool) {
        self.half_returns(session, long_lived).await;
        self.end_of_rib(session, Afi::Ipv4).await;
    }

    async fn deleted(&mut self, address: Ipv4Addr) {
        self.send(RibUpdate::PeerDeleted {
            peer: peer_v4(address),
            label: None,
            keep_series: false,
        })
        .await;
        self.wires.remove(&address);
    }

    async fn set_limit(&mut self, txn: u64, address: Ipv4Addr, limit: u32) {
        let (reply, prepared) = oneshot::channel();
        self.send(RibUpdate::PrepareOutboundPrefixLimits {
            txn,
            config: limit_config(
                &[(peer_v4(address), Some(limit), self.both.then_some(limit))],
                &[],
            ),
            reply,
        })
        .await;
        prepared.await.unwrap().unwrap();
        let (reply, applied) = oneshot::channel();
        self.send(RibUpdate::ApplyOutboundPrefixLimits {
            txn,
            activate: true,
            reply,
        })
        .await;
        applied.await.unwrap().unwrap();
    }

    /// Two more clients that take the same routes, one of them up to `limit`.
    async fn join_limited(&mut self, limit: u32) {
        let limited = Limited {
            address: client(4),
            twin: client(5),
            limit: limit as usize,
        };
        for address in [limited.address, limited.twin] {
            self.up(Session::new(address, 1, false, Receives::Winner))
                .await;
        }
        self.limited = Some(limited);
        self.set_limit(1, limited.address, limit).await;
    }

    #[expect(clippy::too_many_lines, reason = "one arm for each event")]
    async fn event(&mut self, event: Event, long_lived: bool) {
        match event {
            Event::Nothing => {}
            Event::SourceReturns => self.returns(self.returning, long_lived).await,
            Event::SourceReturnsAndEndsAgain { keep } => {
                let id = self.returning;
                self.up(Session::new(SOURCE, id, long_lived, Receives::Winner))
                    .await;
                let routes = source_rows().into_iter().step_by(4).collect();
                self.send(received(SOURCE, id, routes)).await;
                self.send(ended(SOURCE, id, long_lived, keep)).await;
                self.wires.remove(&SOURCE);
            }
            Event::SourceDeleted => self.deleted(SOURCE).await,
            Event::SourceDeletedThenUpdates => {
                // Small UPDATEs may pass the queued cleanup: the first shares
                // a prefix with the pages, the second does not.
                self.deleted(SOURCE).await;
                for row in [2, 200] {
                    let route = make_route(prefix(row), OTHER);
                    self.send(received(OTHER, 1, vec![route])).await;
                }
            }
            Event::OtherDeleted => self.deleted(OTHER).await,
            Event::OtherDown => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_v4(OTHER),
                    session_id: 1,
                })
                .await;
                self.wires.remove(&OTHER);
            }
            Event::OtherRestarts => {
                self.send(ended(OTHER, 1, false, false)).await;
                self.wires.remove(&OTHER);
            }
            Event::OtherUpdates => {
                // Wins, loses and withdraws keys at both ends and between.
                let routes = (0..ROWS)
                    .step_by(3)
                    .map(|row| make_route_with_lp(prefix(row), OTHER, 100 + row % 2 * 200))
                    .collect();
                let mut update = received(OTHER, 1, routes);
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                *withdrawn = (0..ROWS)
                    .skip(1)
                    .step_by(3)
                    .map(|row| (Prefix::V4(prefix(row)), 0))
                    .collect();
                self.send(update).await;
            }
            Event::PolicyReload => {
                let denied: Vec<_> = (0..ROWS)
                    .step_by(5)
                    .map(|row| Prefix::V4(prefix(row)))
                    .collect();
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::ReplacePeerExportPolicy {
                    peer: peer_v4(client(0)),
                    expected_registration: None,
                    export_policy: Some(deny_prefixes_chain(&denied)),
                    reply,
                })
                .await;
                response.await.unwrap().unwrap();
            }
            Event::Refresh => {
                self.send(RibUpdate::RouteRefreshRequest {
                    peer: peer_v4(client(0)),
                    session_id: 1,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::default(),
                })
                .await;
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::RefreshPeerOutbound {
                    peer: peer_v4(client(1)),
                    reply,
                    done: None,
                })
                .await;
                response.await.unwrap().unwrap();
            }
            Event::ClientJoins(receives) => {
                self.up(Session::new(client(3), 1, true, receives)).await;
            }
            Event::ClientLeaves => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_v4(client(1)),
                    session_id: 1,
                })
                .await;
                self.wires.remove(&client(1));
            }
            Event::OtherHoldEnds => self.awaited_end(1).await,
            // Past the wait for End-of-RIB and the long-lived stale time.
            Event::TimersDue => tokio::time::advance(Duration::from_secs(70)).await,
            Event::HoldTimeEnds => tokio::time::advance(Duration::from_mins(5)).await,
            Event::LocalRoutes => {
                for row in [2, 200] {
                    let mut route = make_route_with_lp(prefix(row), SOURCE, 400);
                    set_peer(&mut route, crate::PeerId::LOCAL);
                    route.origin_type = crate::route::RouteOrigin::Local;
                    let (reply, injected) = oneshot::channel();
                    self.send(RibUpdate::InjectRoute { route, reply }).await;
                    injected.await.unwrap().unwrap();
                }
            }
            Event::LimitChanges => {
                let mut limited = self.limited.expect("a client with a limit");
                limited.limit += 8;
                self.set_limit(2, limited.address, u32::try_from(limited.limit).unwrap())
                    .await;
                self.limited = Some(limited);
            }
            _ => self.returned_source(event, long_lived).await,
        }
    }

    /// An event of the source's session that replays.
    async fn returned_source(&mut self, event: Event, long_lived: bool) {
        let id = self.replaying;
        match event {
            Event::SourceDown => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_v4(SOURCE),
                    session_id: id,
                })
                .await;
                self.wires.remove(&SOURCE);
            }
            Event::SourceEndsAgain { returns } => {
                self.send(ended(SOURCE, id, long_lived, returns)).await;
                self.wires.remove(&SOURCE);
                if returns {
                    self.returns(id + 1, long_lived).await;
                }
            }
            Event::SourceReplaced => {
                let mut session = Session::new(SOURCE, id + 1, long_lived, Receives::Winner);
                session.replaces = Some(id);
                self.up(session).await;
            }
            Event::SourceUpdates => {
                // Two missing rows come late, and two that came back go.
                let routes = source_rows().into_iter().skip(1).step_by(50).collect();
                let mut update = received(SOURCE, id, routes);
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                *withdrawn = [0, 62].map(|row| (Prefix::V4(prefix(row)), 0)).into();
                self.send(update).await;
            }
            Event::SourceRefreshes => {
                self.send(RibUpdate::RouteRefreshRequest {
                    peer: peer_v4(SOURCE),
                    session_id: id,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::default(),
                })
                .await;
            }
            Event::SecondEndOfRib => self.end_of_rib(id, Afi::Ipv4).await,
            Event::OtherFamilyEndsOfRib => self.end_of_rib(id, Afi::Ipv6).await,
            other => unreachable!("{other:?}"),
        }
    }
}

impl Side {
    /// Session 2 sends half and drops with a restart time, session 3 sends a
    /// quarter. Then the time of session 1 is over.
    async fn drops_twice(&mut self, long_lived: bool, settled: Duration) {
        self.half_returns(2, long_lived).await;
        tokio::time::sleep(settled).await;
        let mut end = ended(SOURCE, 2, true, false);
        if let RibUpdate::PeerGracefulRestart {
            restart_time,
            gr_families,
            ..
        } = &mut end
        {
            *restart_time = 60;
            *gr_families = ipv4_sendable();
        }
        self.send(end).await;
        self.wires.remove(&SOURCE);
        self.up(Session::new(SOURCE, 3, long_lived, Receives::Winner))
            .await;
        let routes = source_rows().into_iter().step_by(4).collect();
        self.send(received(SOURCE, 3, routes)).await;
        tokio::time::sleep(settled).await;
        self.outcome().await;
        self.replaying = 3;
    }
}

async fn until(reached: impl Fn() -> bool) {
    let mut spins = 0;
    while !reached() {
        tokio::task::yield_now().await;
        spins += 1;
        assert!(spins < 10_000, "never reached");
    }
}

/// `event` after `turns` turns of the job ends like the full entry, before
/// and after every timer. Returns whether pages were left behind it.
#[expect(
    clippy::too_many_lines,
    reason = "one sequence runs against both managers"
)]
async fn check(
    job: Job,
    event: Event,
    long_lived: bool,
    ranks: Receives,
    turns: usize,
    limit: Option<u32>,
) -> bool {
    // A client at its limit gets the withheld routes within a second or so.
    let settled = Duration::from_millis(if limit.is_some() { 3000 } else { 100 });
    let mut met_pages = false;
    let mut reference: Option<Vec<(Outcome, BTreeMap<Prefix, String>)>> = None;
    for entry in [Entry::Full, Entry::Paged(PAGE)] {
        let mut side = match job {
            Job::Release { .. } => Side::held(entry, false, &[]).await,
            Job::Held { step, phase, both } => {
                let families: &[_] = match (phase, both) {
                    (held::Phase::LastSource, false) => &[FAMILY],
                    (held::Phase::LastSource, true) => &[FAMILY, (Afi::Ipv6, Safi::Unicast)],
                    _ => &[],
                };
                let mut side = Side::held(entry, step == held::Step::Monitored, families).await;
                side.both = both;
                side
            }
            _ => Side::new(entry),
        };
        for (index, receives) in [Receives::Winner, Receives::Winner, ranks]
            .into_iter()
            .enumerate()
        {
            let address = client(u32::try_from(index).unwrap());
            side.up(Session::new(address, 1, index == 1, receives))
                .await;
        }
        if let Some(limit) = limit {
            side.join_limited(limit).await;
        }
        for (address, routes) in [(SOURCE, source_rows()), (OTHER, other_rows())] {
            let long_lived = long_lived && address == SOURCE;
            side.up(Session::new(address, 1, long_lived, Receives::Winner))
                .await;
            side.send(received(address, 1, routes)).await;
        }
        tokio::time::sleep(settled).await;
        side.outcome().await;
        if let Job::Held { step, .. } = job {
            side.before_the_hold_ends(step).await;
            tokio::time::sleep(settled).await;
            side.outcome().await;
        }
        if let Job::Held {
            phase: held::Phase::OtherWaits,
            ..
        } = job
        {
            side.awaited_end(0).await;
            tokio::time::sleep(settled).await;
            side.outcome().await;
        } else if let Job::Held {
            phase: held::Phase::LastSource,
            ..
        } = job
        {
            side.awaited_end(0).await;
            side.awaited_end(1).await;
            tokio::time::sleep(settled).await;
            side.outcome().await;
            assert!(side.wires.values().all(|(_, table)| table.is_empty()));
        } else if let Job::Release { ipv6_waits }
        | Job::Held {
            phase: held::Phase::Releasing { ipv6_waits },
            ..
        } = job
        {
            assert!(side.wires.values().all(|(_, table)| table.is_empty()));
            if !ipv6_waits {
                side.awaited_end(1).await;
                tokio::time::sleep(settled).await;
                side.outcome().await;
            }
            side.half_released().await;
        }
        let mut before = PAGE_TURNS.get()[0];
        let in_release = PAGES_IN_RELEASE.get();

        if let Job::Held { step, .. } = job {
            side.start(step).await;
            if turns > 0 && matches!(entry, Entry::Paged(_)) {
                until(|| PAGE_TURNS.get()[0] != before).await;
            } else if turns > 0 {
                // The step has started before the event here too.
                barrier(&side.tx).await;
            }
        } else {
            side.send(ended(SOURCE, 1, long_lived, false)).await;
            side.wires.remove(&SOURCE);
        }
        if job == Job::EndOfRib {
            side.half_returns(2, long_lived).await;
            tokio::time::sleep(settled).await;
            side.outcome().await;
            before = PAGE_TURNS.get()[0];
            side.end_of_rib(2, Afi::Ipv4).await;
        }
        if job == Job::Expiry {
            side.drops_twice(long_lived, settled).await;
            before = PAGE_TURNS.get()[0];
            tokio::time::advance(Duration::from_secs(10)).await;
            if matches!(entry, Entry::Paged(_)) {
                until(|| PAGE_TURNS.get()[0] != before).await;
            }
        }
        if turns > 0 && matches!(job, Job::Release { .. }) {
            until(|| ENTERED.get()).await;
        }
        for _ in 0..turns {
            tokio::task::yield_now().await;
        }
        let at_event = PAGE_TURNS.get()[0];
        side.event(event, long_lived).await;
        let mut outcomes = Vec::new();
        if let Job::Held { .. } = job {
            // The first table of a source that returned: each page waits until
            // it has read the one before.
            for _ in 0..ROWS {
                tokio::time::sleep(Duration::from_millis(100)).await;
                side.fold_wires();
            }
        }
        for wait in [settled, Duration::from_secs(70)] {
            // A client gets withheld routes of the second family once it has
            // read those of the first.
            for _ in 0..10 {
                tokio::time::sleep(wait / 10).await;
                side.fold_wires();
            }
            outcomes.push((side.outcome().await.0, side.monitored()));
        }
        if let Job::Held { .. } = job {
            // What the pages left of a family that still waited is selected.
            side.awaited_end(0).await;
            side.awaited_end(1).await;
            tokio::time::sleep(settled).await;
            outcomes.push((side.outcome().await.0, side.monitored()));
        }
        if matches!(entry, Entry::Paged(_)) {
            assert!(PAGE_TURNS.get()[0] > before, "{event:?} the entry is paged");
            assert!(turns == 0 || at_event > before, "{event:?} meets a page");
            met_pages = PAGE_TURNS.get()[0] > at_event;
            assert!(
                !matches!(
                    job,
                    Job::Release { .. }
                        | Job::Held {
                            phase: held::Phase::Releasing { .. },
                            ..
                        }
                ) || PAGES_IN_RELEASE.get() > in_release,
                "{event:?} no page in the release"
            );
        }
        if let Some(reference) = reference.take() {
            for (index, (got, mut want)) in outcomes.iter_mut().zip(reference).enumerate() {
                if let Job::Held {
                    phase: held::Phase::LastSource,
                    ..
                } = job
                {
                    // A release that starts earlier can beat a second path
                    // that leaves before the pages are done. BMP is not told
                    // the reason for a winner again when a loser leaves.
                    for state in got.1.values_mut().chain(want.1.values_mut()) {
                        state.truncate(state.find("reason:").unwrap_or(state.len()));
                    }
                }
                if let Job::Held {
                    phase: held::Phase::BothWait,
                    ..
                } = job
                {
                    // A page that only sets flags makes the FIB read again. A
                    // full step does not if every prefix is held.
                    got.0.fib_woken &= want.0.fib_woken;
                }
                assert_eq!(
                    *got, want,
                    "{job:?} {event:?} long_lived={long_lived} {ranks:?} turns={turns} \
                     point={index}"
                );
            }
        }
        reference = Some(outcomes);
        drop(side.tx);
        side.actor.await.unwrap();
    }
    met_pages
}

#[tokio::test(start_paused = true)]
async fn every_event_between_pages_ends_like_the_full_entry() {
    for event in EVENTS {
        let mut met = 0;
        for long_lived in [false, true] {
            for ranks in [Receives::Winner, Receives::AddPath, Receives::ClientBest] {
                for turns in [0, 4, 9] {
                    met += usize::from(
                        check(Job::Restart, event, long_lived, ranks, turns, None).await,
                    );
                }
            }
        }
        assert_eq!(met, 18, "{event:?} always leaves pages behind it");
    }
}

/// A source restarts in the middle of a selection release. Its pages run
/// before the rest of the release, and every event between two of them leaves
/// the tables, the reads and what each client holds as the full entry does.
#[tokio::test(start_paused = true)]
async fn every_event_between_pages_in_a_release_ends_like_the_full_entry() {
    for event in EVENTS
        .into_iter()
        .chain([Event::OtherHoldEnds, Event::TimersDue])
    {
        for ipv6_waits in [false, true] {
            for ranks in [Receives::Winner, Receives::AddPath, Receives::ClientBest] {
                for turns in [0, 4, 9] {
                    let job = Job::Release { ipv6_waits };
                    let met = check(job, event, false, ranks, turns, None).await;
                    assert!(met, "{event:?} leaves pages behind it");
                }
            }
        }
    }
}

/// End-of-RIB of a source that sent half its rows again. Every receiver, the
/// source among them, ends like after the full sweep.
#[tokio::test(start_paused = true)]
async fn every_event_between_end_of_rib_pages_ends_like_the_full_sweep() {
    for event in AT_END_OF_RIB {
        let mut met = 0;
        for long_lived in [false, true] {
            for ranks in [Receives::Winner, Receives::AddPath, Receives::ClientBest] {
                for turns in [0, 4, 9] {
                    let job = Job::EndOfRib;
                    met += usize::from(check(job, event, long_lived, ranks, turns, None).await);
                }
            }
        }
        assert_eq!(met, 18, "{event:?} always leaves pages behind it");
    }
}

/// The LLST of session 1 ends in the replay of session 3.
#[tokio::test(start_paused = true)]
async fn every_event_between_expiry_pages_ends_like_the_full_sweep() {
    let ranks = [Receives::Winner, Receives::AddPath, Receives::ClientBest];
    for (event, ranks) in AT_END_OF_RIB.into_iter().zip(ranks.into_iter().cycle()) {
        for turns in [0, 4] {
            let met = check(Job::Expiry, event, true, ranks, turns, None).await;
            assert!(met, "{event:?} leaves pages behind it");
        }
    }
}

/// The same with a client at its outbound prefix limit: one that stays full,
/// and one whose limit the withdrawals of the pages bring back into reach.
#[tokio::test(start_paused = true)]
async fn every_event_between_pages_keeps_an_outbound_limit() {
    for long_lived in [false, true] {
        for limit in [40, 56] {
            for (job, events) in [(Job::Restart, &EVENTS[..]), (Job::EndOfRib, &AT_END_OF_RIB)] {
                for &event in events {
                    let limit = Some(limit);
                    let met = check(job, event, long_lived, Receives::Winner, 4, limit).await;
                    assert!(met, "{job:?} {event:?} leaves pages behind it");
                }
            }
        }
    }
}
