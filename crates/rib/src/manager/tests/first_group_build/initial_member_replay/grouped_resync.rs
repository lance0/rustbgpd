//! A grouped member that fell behind resyncs through a paced reconcile: the
//! resync tick enrolls it instead of building its whole table in one turn.
//! Each test gives member 1 its initial table and End-of-RIB, fills its
//! writer under ordinary churn until a pass marks it dirty, lands more
//! changes while it is dirty, then drives the resync a turn at a time.
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::tests::update_groups::{community_chain, deny_statement};
use crate::update::{RoutePageError, RouteQueryScope};

mod clean_force;
mod forced_oracle;
mod queue_ownership;

/// Keys a proof mutation touches, counted per commit.
const PROOF_VISITS: &str = "admitted_proof_visits";

/// The denying export policy denies every route at this preference or above.
const DENY_FROM: u32 = 150;
/// The first of the routes only OTHER holds, each denied, in a denying run.
const DENIED: u16 = 20_000;

fn denying_policy() -> rustbgpd_policy::PolicyChain {
    let mut terms = community_chain(TAG).policies;
    let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_local_pref_ge = Some(DENY_FROM);
    terms[0].policy.entries.insert(0, deny);
    rustbgpd_policy::PolicyChain::from_named(terms)
}

/// Whole-table units: dirty resync builds (K1), one-turn initial tables (K2)
/// and synchronous group builds (K3).
fn whole_table_units(manager: &RibManager) -> [usize; 3] {
    let work = crate::manager::slice_timing::group_work();
    let count = |stage| work.get(stage).copied().unwrap_or(0);
    [
        manager.adj_rib_out_commit_stats.resync_builds,
        count("initial_table_turns"),
        count("synchronous_group_builds"),
    ]
}

fn work(stage: &str) -> usize {
    crate::manager::slice_timing::group_work()
        .get(stage)
        .copied()
        .unwrap_or(0)
}

/// Each source's preference per prefix; the highest wins. SOURCE holds
/// every initial row at 100, so a change never ties.
type Model = BTreeMap<Prefix, BTreeMap<Ipv4Addr, u32>>;

struct Lagged {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    peer: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    /// What the member holds, from the pages it was sent.
    state: Inventory,
    model: Model,
    markers: usize,
    /// Pages and rows the member received in the last turn.
    last_turn: (usize, usize),
    before: [usize; 3],
    reconciles: usize,
    /// Routes at this preference or above are denied toward the member.
    deny_from: u32,
}

impl Lagged {
    /// Member 1 at `rows` IPv4 rows. Its writer of `capacity` envelopes
    /// fills under churn until a pass marks it dirty, then `missed` more
    /// changes land while it is dirty.
    fn new(rows: u16, capacity: usize, missed: u16) -> Self {
        Self::build(rows, capacity, missed, None)
    }

    /// As [`Self::new`], behind an export policy that denies every route
    /// at [`DENY_FROM`] or above. OTHER alone holds `denied` more routes,
    /// all denied, which it withdraws while the member is dirty.
    fn denying(rows: u16, missed: u16, denied: u16) -> Self {
        Self::build(rows, 2, missed, Some(denied))
    }

    fn build(rows: u16, capacity: usize, missed: u16, denied: Option<u16>) -> Self {
        let (mut manager, tx, _) = fixture(0);
        let routes = (0..rows)
            .map(|i| route(prefixes(i)[0], SOURCE, 100))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
        drain_route_chunks(&mut manager);
        let mut model: Model = (0..rows)
            .map(|i| (prefixes(i)[0], BTreeMap::from([(SOURCE, 100)])))
            .collect();
        let gone: Vec<Prefix> = (0..denied.unwrap_or(0))
            .map(|i| prefixes(DENIED + i)[0])
            .collect();
        if !gone.is_empty() {
            let routes = gone
                .iter()
                .map(|&prefix| route(prefix, OTHER, 200))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
            drain_route_chunks(&mut manager);
            for &prefix in &gone {
                model.insert(prefix, BTreeMap::from([(OTHER, 200)]));
            }
        }
        let peer = receiver(1);
        // The initial table goes out in one turn; only the resync is paced.
        manager.first_group_build_min_routes = usize::MAX;
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        let policy = denied.map(|_| denying_policy());
        let rx = member_with(&mut manager, peer, capacity, policy, false);
        finish(&mut manager);
        let mut lagged = Self {
            manager,
            tx,
            peer,
            rx,
            state: Inventory::new(),
            model,
            markers: 0,
            last_turn: (0, 0),
            before: [0; 3],
            reconciles: 0,
            deny_from: if denied.is_some() {
                DENY_FROM
            } else {
                u32::MAX
            },
        };
        lagged.read();
        assert_eq!(lagged.markers, 1, "initial End-of-RIB");
        assert_eq!(lagged.state, lagged.expected());
        lagged.manager.initial_member_replays.min_routes = Some(1);
        // Churn the member does not read fills its writer.
        let mut i = 0;
        while !lagged.manager.dirty_peers.contains(&peer) {
            assert!(i < 64, "the writer never filled");
            lagged.set(i, OTHER, Some(200));
            i += 1;
        }
        // Withdraw held rows, move others and add new ones while it is dirty.
        for n in 0..missed {
            match n % 3 {
                0 => lagged.set(100 + n, SOURCE, None),
                1 => lagged.set(100 + n, OTHER, Some(300)),
                _ => lagged.set(rows + n, OTHER, Some(100)),
            }
        }
        if !gone.is_empty() {
            let mut update = test_routes_received(peer_v4(OTHER), Vec::new());
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.extend(gone.iter().map(|&prefix| (prefix, 0)));
            lagged.manager.handle_update(update);
            drain_route_chunks(&mut lagged.manager);
            for prefix in &gone {
                lagged.model.remove(prefix);
            }
            assert!(
                lagged.denials().iter().all(|key| key.prefix != gone[0]),
                "a denial outlived its route"
            );
        }
        assert!(lagged.manager.dirty_peers.contains(&peer));
        lagged.read();
        lagged.before = whole_table_units(&lagged.manager);
        lagged.reconciles = work("grouped_resync_reconciles");
        lagged
    }

    fn expected(&self) -> Inventory {
        self.model
            .iter()
            .filter_map(|(prefix, paths)| {
                let (source, pref) = paths.iter().max_by_key(|(_, pref)| **pref)?;
                (*pref < self.deny_from).then(|| (*prefix, (peer_v4(*source), *pref)))
            })
            .collect()
    }

    /// `source` announces row `i` at `pref`, or withdraws it.
    fn set(&mut self, i: u16, source: Ipv4Addr, pref: Option<u32>) {
        let prefix = prefixes(i)[0];
        let mut update = test_routes_received(peer_v4(source), Vec::new());
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        let paths = self.model.entry(prefix).or_default();
        if let Some(pref) = pref {
            announced.push(route(prefix, source, pref));
            paths.insert(source, pref);
        } else {
            withdrawn.push((prefix, 0));
            paths.remove(&source);
        }
        if paths.is_empty() {
            self.model.remove(&prefix);
        }
        self.manager.handle_update(update);
        drain_route_chunks(&mut self.manager);
    }

    /// Apply every queued page to the member's state.
    fn read(&mut self) {
        self.last_turn = (0, 0);
        while let Ok(page) = self.rx.try_recv() {
            self.last_turn.0 += 1;
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(
                    self.state.remove(&prefix).is_some(),
                    "withdrew unsent {prefix}"
                );
                self.last_turn.1 += 1;
            }
            for row in page
                .announce
                .iter()
                .filter(|row| page.announce_source_exclusion != Some(row.peer))
            {
                self.state.insert(row.prefix, (row.peer, row.local_pref()));
                self.last_turn.1 += 1;
            }
            self.markers += page.end_of_rib.len();
        }
    }

    /// The member's retained export-policy denials.
    fn denials(&self) -> HashSet<PolicyFilteredRouteKey> {
        crate::manager::tests::retained_policy_rejection_keys(&self.manager, self.peer)
    }

    /// The member's export-policy permits and denials.
    fn policy_counters(&self) -> (u64, u64) {
        self.manager
            .export_policy_counters
            .get(&self.peer)
            .map(crate::update::ExportPolicyCounters::snapshot)
            .map_or((0, 0), |stats| {
                (
                    stats.export_policy_routes_permitted,
                    stats.export_policy_routes_denied,
                )
            })
    }

    fn reconciling(&self) -> bool {
        self.manager.is_initial_member_replay(self.peer)
    }

    /// One resync tick, then the rows it sent.
    fn tick(&mut self) -> usize {
        self.manager.resync_dirty_peers_bounded();
        self.read();
        self.last_turn.1
    }

    /// One replay turn, then the rows it sent.
    fn turn(&mut self) -> usize {
        self.read();
        self.manager.wake_initial_member_replay();
        self.manager.advance_pending_initial_registration();
        self.read();
        self.last_turn.1
    }

    /// Run turns and ticks until the member is clean; `between` lands
    /// changes before each turn.
    fn settle(&mut self, mut between: impl FnMut(&mut Self, usize)) {
        for n in 0..20_000 {
            if !self.reconciling() && !self.manager.dirty_peers.contains(&self.peer) {
                while self.manager.advance_denial_scans() {}
                self.read();
                return;
            }
            between(self, n);
            if self.reconciling() {
                self.turn();
            } else {
                self.tick();
            }
        }
        panic!("the resync never completed");
    }

    fn listing(&mut self) -> Result<usize, RoutePageError> {
        let (reply, mut response) = oneshot::channel();
        let scope = RouteQueryScope::Advertised { peer: self.peer };
        self.manager
            .handle_query_routes_page_versioned(scope, None, None, None, 100_000, reply);
        response.try_recv().unwrap().map(|page| page.routes.len())
    }

    /// The member holds the exact table, sent no marker since its initial
    /// one, and nothing else is queued.
    fn assert_exact(&mut self) {
        self.read();
        assert_eq!(self.state, self.expected(), "resynced table");
        assert_eq!(self.markers, 1, "a resync owes no End-of-RIB");
        assert!(self.rx.is_empty());
        assert!(!self.manager.dirty_peers.contains(&self.peer));
        assert!(!self.manager.force_outbound_peers.contains(&self.peer));
    }

    fn units(&self) -> [usize; 3] {
        let after = whole_table_units(&self.manager);
        [0, 1, 2].map(|i| after[i] - self.before[i])
    }

    fn reconciles(&self) -> usize {
        work("grouped_resync_reconciles") - self.reconciles
    }

    /// One reconcile enrollment and no whole-table unit, including after rewinds.
    fn assert_paced(&mut self, decisions: &[(&str, &str, f64)]) {
        self.assert_exact();
        assert_eq!(self.units(), [0; 3], "whole-table units");
        assert_eq!(self.reconciles(), 1, "reconciles enrolled");
        crate::manager::tests::assert_paced_fallbacks(&self.manager.metrics, decisions);
    }
}

#[test]
fn reconcile_local_route_readback_waits_until_its_page_is_sent() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 0);
    assert_eq!(lagged.tick(), 0, "the tick enrolls the reconcile");
    assert!(lagged.reconciling());
    let prefix = prefixes(42)[0];
    let mut local = make_route(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0), SOURCE);
    local.prefix = prefix;
    set_peer(&mut local, crate::PeerId::LOCAL);
    local.origin_type = crate::route::RouteOrigin::Local;
    local.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(400),
    ]);
    let (reply, mut response) = oneshot::channel();
    lagged.manager.handle_update(RibUpdate::InjectRoute {
        route: local,
        reply,
    });
    response.try_recv().unwrap().unwrap();
    assert!(
        lagged
            .manager
            .initial_member_replay_changes_pending(lagged.peer)
    );
    let peer = lagged.peer;
    let readback = |manager: &mut RibManager| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryLocalRouteExport {
            keys: vec![Some((prefix, 0))],
            managed: None,
            resume: None,
            page_size: 10,
            reply,
        });
        let page = response.try_recv().unwrap().unwrap();
        let row = page.routes[0]
            .peers
            .iter()
            .find(|row| row.peer == peer.addr())
            .expect("member row");
        (row.disposition, row.reason.clone())
    };
    assert_eq!(
        readback(&mut lagged.manager),
        (
            crate::update::RouteExportDisposition::Pending,
            "outbound_resync".to_string(),
        ),
        "a local route queued behind the reconcile is not committed"
    );
    lagged.settle(|_, _| {});
    assert_eq!(
        readback(&mut lagged.manager),
        (
            crate::update::RouteExportDisposition::Committed,
            String::new(),
        ),
        "readback commits once the reconcile sends the local route"
    );
}

#[test]
fn private_rewind_repairs_both_sides_of_a_deleted_cursor() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 0);
    let cursor = u16::try_from(REGISTRATION_PAGE_SIZE - 1).unwrap();
    // The first untouched row beyond the edits has no queued repair.
    // Skipping it on resume would leave the writer with its old attributes.
    lagged.set(cursor + 3, SOURCE, Some(330));
    assert_eq!(lagged.tick(), 0);
    assert_eq!(lagged.turn(), REGISTRATION_PAGE_SIZE);
    // Delete the cursor and its successor. The next survivor has new
    // attributes, as does a row the writer already accepted.
    lagged.set(cursor, SOURCE, None);
    lagged.set(cursor + 1, SOURCE, None);
    lagged.set(cursor + 2, OTHER, Some(310));
    lagged.set(42, SOURCE, Some(320));
    // The repair turn owns both edits, including the row that discovery
    // could otherwise hide by finding it again on a later page.
    lagged.turn();
    assert!(!lagged.state.contains_key(&prefixes(cursor)[0]));
    assert_eq!(lagged.state[&prefixes(42)[0]], (peer_v4(SOURCE), 320));
    assert_eq!(
        lagged.state[&prefixes(cursor + 2)[0]],
        (peer_v4(OTHER), 310)
    );
    lagged.settle(|_, _| {});
    lagged.assert_paced(&[]);
}

// The policy decides, not the writer: a member that waits for its resync is
// told of a denial at once, and its resync tells it of nothing again.
#[test]
fn a_lagged_member_is_told_of_a_denial_once() {
    let mut lagged = Lagged::denying(V4_ROWS, 0, 0);
    let denied = prefixes(42)[0];
    lagged.set(42, OTHER, Some(300));
    let events = |lagged: &Lagged| {
        let history = lagged.manager.route_event_history.iter();
        history
            .filter(|event| {
                event.event_type == RouteEventType::PolicyFiltered
                    && event.prefix == denied
                    && event.peer == Some(IpAddr::V4(OTHER))
                    && event.target_peer == Some(lagged.peer.addr())
            })
            .count()
    };
    assert_eq!(events(&lagged), 1);
    assert!(lagged.manager.dirty_peers.contains(&lagged.peer));
    lagged.settle(|_, _| {});
    lagged.assert_paced(&[]);
    assert_eq!(events(&lagged), 1);
    let denials = lagged.denials();
    let mut denials = denials.iter();
    assert!(denials.any(|key| key.prefix == denied && key.source_peer == peer_v4(OTHER)));
}

// Churn between the reconcile's turns lands behind and ahead of its scan.
// The member ends with the exact table, the read gate refuses its listing
// until then, no whole-table unit runs and no End-of-RIB is sent.
#[test]
fn a_lagged_member_reconciles_its_table_in_pages_under_churn() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 90);
    assert_eq!(lagged.tick(), 0, "the tick sent the table");
    assert!(lagged.reconciling());
    assert!(!lagged.manager.dirty_peers.contains(&lagged.peer));
    // The member is still pending a resync.
    let convergence = lagged.manager.outbound_convergence();
    assert_eq!(convergence.pending_peers, 1);
    // Its policy has waited for a hold for longer: it counts once, by that age.
    let peer = lagged.peer;
    let older = tokio::time::Instant::now() - Duration::from_secs(3600);
    let held = &mut lagged.manager.held_policy_since;
    held.insert(peer, [Some(older), None]);
    let convergence = lagged.manager.outbound_convergence();
    assert_eq!(convergence.pending_peers, 1);
    assert!(convergence.oldest_pending_secs >= 3600);
    lagged.manager.held_policy_since.remove(&peer);
    assert_eq!(lagged.listing(), Err(RoutePageError::ResyncInProgress));
    let mut n = 0;
    lagged.settle(|lagged, _| {
        for _ in 0..8 {
            if n == 160 {
                break;
            }
            let i = (n * 37) % V4_ROWS;
            match n % 4 {
                0 => lagged.set(i, OTHER, Some(250)),
                1 => lagged.set(i, OTHER, None),
                2 => lagged.set(V4_ROWS + 200 + n, OTHER, Some(90)),
                _ => lagged.set(i, SOURCE, Some(400)),
            }
            n += 1;
        }
        if lagged.reconciling() {
            assert_eq!(lagged.listing(), Err(RoutePageError::ResyncInProgress));
        }
    });
    assert!(n >= 32, "too few mid-reconcile changes: {n}");
    lagged.assert_paced(&[]);
    assert_eq!(lagged.manager.outbound_convergence().pending_peers, 0);
    assert!(
        lagged.listing().is_ok(),
        "the read gate outlived the reconcile"
    );
}

// One grouped resync sends at most one page per turn, however large the
// table; on main the tick sends the whole table in its turn.
#[test]
fn a_grouped_resync_sends_one_page_per_turn_from_8_to_32_pages() {
    for pages in [8_u16, 32] {
        let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
        let mut lagged = Lagged::new(rows, 2, 90);
        let visits = work("initial_member_replay_visits");
        let mut peak = lagged.tick();
        let mut proof_peak = 0;
        let mut turns = 0;
        while lagged.reconciling() {
            let before = work("initial_member_replay_visits");
            let proof = work(PROOF_VISITS);
            let rows = lagged.turn();
            peak = peak
                .max(rows)
                .max(work("initial_member_replay_visits") - before);
            proof_peak = proof_peak.max(work(PROOF_VISITS) - proof);
            turns += 1;
            assert!(
                turns < 50 * usize::from(pages),
                "the reconcile never completed"
            );
        }
        let total = work("initial_member_replay_visits") - visits;
        eprintln!(
            "pages={pages}: peak={peak} proof peak={proof_peak} total visits={total} turns={turns}"
        );
        assert!(peak <= REGISTRATION_PAGE_SIZE, "pages={pages}: peak {peak}");
        // A page's proof commit touches its own keys, not the whole proof.
        assert!(
            proof_peak <= 2 * REGISTRATION_PAGE_SIZE,
            "pages={pages}: proof peak {proof_peak}"
        );
        // R1's table visits and R2's proof sweep, each about once per row.
        assert!(total <= 4 * usize::from(rows), "pages={pages}: {total}");
        lagged.assert_paced(&[]);
    }
}

// A full writer parks the reconcile; the latch release resumes it at its
// cursor. The member is never marked dirty again and no resync is built.
#[test]
fn a_full_writer_parks_the_reconcile_without_a_dirty_mark() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.tick();
    let mut parked = 0;
    for _ in 0..20_000 {
        if !lagged.reconciling() {
            break;
        }
        // The second turn finds the first one's page still queued.
        lagged.manager.wake_initial_member_replay();
        lagged.manager.advance_pending_initial_registration();
        lagged.manager.advance_pending_initial_registration();
        if lagged.manager.initial_member_replays.parked() {
            parked += 1;
            assert!(!lagged.manager.dirty_peers.contains(&lagged.peer));
        }
        lagged.read();
    }
    assert!(parked > 0, "the writer never filled");
    lagged.assert_paced(&[]);
}

// A second dirty mark restarts the scan once and preserves any forced resend.
#[test]
fn a_second_dirty_mark_mid_reconcile_rewinds_it() {
    for forced in [false, true] {
        let mut lagged = Lagged::new(V4_ROWS, 2, 30);
        lagged.tick();
        for _ in 0..3 {
            lagged.turn();
        }
        assert!(lagged.reconciling());
        if forced {
            lagged.manager.force_outbound_peers.insert(lagged.peer);
        }
        assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
        lagged.set(7, OTHER, Some(500));
        lagged.turn();
        assert!(lagged.reconciling(), "forced={forced}");
        assert!(!lagged.manager.dirty_peers.contains(&lagged.peer));
        lagged.settle(|_, _| {});
        let cause = if forced {
            "forced_resync"
        } else {
            "already_dirty"
        };
        lagged.assert_paced(&[("grouped_resync", cause, 1.0)]);
    }
}

// The source withdraws its table while a receiver is dirty. The receiver
// still holds its old rows, even when the Loc-RIB falls below the join threshold.
#[test]
fn a_lagged_member_with_a_large_old_table_withdraws_one_page_per_turn() {
    let mut measurements = Vec::new();
    for pages in [8_u16, 32] {
        let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
        let mut lagged = Lagged::new(rows, 2, 0);
        lagged.manager.initial_member_replays.min_routes = None;
        assert_eq!(lagged.state.len(), usize::from(rows));
        let keys: Vec<_> = (0..rows).map(|i| prefixes(i)[0]).collect();
        for chunk in keys.chunks(128) {
            let mut update = test_routes_received(peer_v4(SOURCE), Vec::new());
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.extend(chunk.iter().map(|&key| (key, 0)));
            lagged.manager.handle_update(update);
            drain_route_chunks(&mut lagged.manager);
        }
        lagged.model.retain(|_, paths| {
            paths.remove(&SOURCE);
            !paths.is_empty()
        });
        assert!(lagged.manager.loc_rib.len() < lagged.manager.initial_member_replay_min_routes());
        assert!(lagged.manager.dirty_peers.contains(&lagged.peer));
        assert!(
            lagged
                .manager
                .pending_group_admitted
                .contains_key(&lagged.peer)
        );
        assert!(
            lagged
                .manager
                .group_recovery_fallback(lagged.peer)
                .is_none()
        );
        let mut peak = lagged.tick();
        let mut remarked = false;
        let mut turns = 0;
        while lagged.reconciling() {
            turns += 1;
            assert!(
                turns < 50 * usize::from(pages),
                "the resync never completed"
            );
            peak = peak.max(lagged.turn());
            if !remarked
                && lagged.reconciling()
                && lagged.state.len() < lagged.manager.initial_member_replay_min_routes()
            {
                assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
                remarked = true;
            }
        }
        lagged.assert_exact();
        let counts: &[_] = if remarked {
            &[("grouped_resync", "already_dirty", 1.0)]
        } else {
            &[]
        };
        crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, counts);
        measurements.push((pages, peak, lagged.units()[0], remarked));
    }
    // Eight pages are below the production threshold even before the withdrawals.
    eprintln!(
        "(old pages, peak rows sent per turn, whole-table builds, remarked): {measurements:?}"
    );
    assert_eq!(measurements[0], (8, 8 * REGISTRATION_PAGE_SIZE, 1, false));
    let (_, peak, builds, remarked) = measurements[1];
    assert!(
        peak <= REGISTRATION_PAGE_SIZE && builds == 0 && remarked,
        "{measurements:?}"
    );
}

// A source departure mid-reconcile is paged and its changes reach the
// member as repairs.
#[test]
fn a_source_departure_mid_reconcile_reaches_the_member_as_repairs() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    for i in 0..300 {
        lagged.set(V4_ROWS + 1_000 + i, OTHER, Some(100));
        lagged.set(500 + i, OTHER, Some(150));
    }
    lagged.read();
    lagged.tick();
    for _ in 0..2 {
        lagged.turn();
    }
    lagged.manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(OTHER),
        session_id: 0,
    });
    drain_source_departure(&mut lagged.manager);
    drain_route_chunks(&mut lagged.manager);
    for paths in lagged.model.values_mut() {
        paths.remove(&OTHER);
    }
    lagged.model.retain(|_, paths| !paths.is_empty());
    lagged.settle(|_, _| {});
    lagged.assert_paced(&[]);
}

// A ROUTE-REFRESH mid-reconcile waits for the reconcile, then is answered
// in full.
#[test]
fn a_route_refresh_mid_reconcile_is_answered_after_it() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.tick();
    lagged.turn();
    lagged
        .manager
        .handle_update(RibUpdate::RouteRefreshRequest {
            peer: lagged.peer,
            session_id: 7,
            afi: FAMILY.0,
            safi: FAMILY.1,
            queued: Arc::default(),
        });
    let mut refreshed = false;
    for _ in 0..20_000 {
        if !lagged.reconciling() {
            break;
        }
        lagged.manager.wake_initial_member_replay();
        lagged.manager.advance_pending_initial_registration();
        while let Ok(page) = lagged.rx.try_recv() {
            assert!(
                page.refresh_markers.is_empty(),
                "refresh inside the reconcile"
            );
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(lagged.state.remove(&prefix).is_some());
            }
            for row in page.announce.iter() {
                lagged
                    .state
                    .insert(row.prefix, (row.peer, row.local_pref()));
            }
        }
    }
    assert_eq!(lagged.state, lagged.expected(), "reconciled table");
    lagged.manager.resync_dirty_peers_bounded();
    while let Ok(page) = lagged.rx.try_recv() {
        assert_eq!(
            page.refresh_markers,
            [(FAMILY.0, FAMILY.1, BoRR), (FAMILY.0, FAMILY.1, EoRR)]
        );
        let keys: BTreeSet<_> = page.announce.iter().map(|row| row.prefix).collect();
        assert_eq!(keys, lagged.expected().keys().copied().collect());
        refreshed = true;
    }
    assert!(refreshed, "the refresh was never answered");
    assert_eq!(lagged.units(), [0; 3]);
    assert_eq!(lagged.reconciles(), 1);
    crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &[]);
}

// A flap mid-reconcile ends it: the new session gets its own initial table
// and End-of-RIB, and the old writer gets nothing more.
#[test]
fn a_flap_mid_reconcile_hands_the_table_to_the_new_session() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.tick();
    lagged.turn();
    let peer = lagged.peer;
    lagged.manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 7,
    });
    drain_source_departure(&mut lagged.manager);
    // The member was its group's only one: the new session founds it again.
    lagged.manager.first_group_build_min_routes = 1;
    let mut fresh = member(&mut lagged.manager, peer, 64, false, false);
    let expected = lagged.expected();
    let mut table = Inventory::new();
    let mut markers = 0;
    for _ in 0..20_000 {
        lagged.manager.wake_initial_member_replay();
        lagged.manager.advance_pending_initial_registration();
        while let Ok(page) = fresh.try_recv() {
            for row in page.announce.iter() {
                table.insert(row.prefix, (row.peer, row.local_pref()));
            }
            markers += page.end_of_rib.len();
        }
        if markers != 0 {
            break;
        }
    }
    assert_eq!((table, markers), (expected, 1));
    assert!(lagged.rx.try_recv().is_err(), "the old writer got a page");
    assert_eq!(lagged.units(), [0; 3], "whole-table units");
    crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &[]);
}

/// Lose a writer during recovery, then change both old and new winners
/// during the next session's group build and replay. The old session's
/// last admitted rows are not a baseline for the new session.
#[test]
fn random_histories_across_resync_build_and_replay() {
    use crate::manager::tests::orr_and_held_first_table::{PageSizeGuard, Rng, setting};

    let _pages = PageSizeGuard::set(3, 12);
    for seed in 0..setting("RESYNC_REJOIN_HISTORIES", 32) {
        let mut rng = Rng::new(seed);
        let mut change = |side: &mut Lagged| {
            let key = u16::try_from(rng.next(32)).unwrap();
            let (source, pref) = [(SOURCE, 100), (OTHER, 50), (OTHER, 200)][rng.next(3)];
            side.set(key, source, (rng.next(3) != 0).then_some(pref));
        };
        // The third missed edit adds an equal-preference alternate. Keep
        // the oracle independent of the manager's tie-breaking rules.
        let mut side = Lagged::new(24, 2, 2);
        side.manager.flush_poll_budget = Duration::ZERO;
        side.tick();
        assert!(side.reconciling(), "seed {seed}");
        for _ in 0..=seed % 3 {
            change(&mut side);
            side.turn();
        }
        assert!(side.reconciling(), "seed {seed}");
        side.manager.handle_update(RibUpdate::PeerDown {
            peer: side.peer,
            session_id: 7,
        });
        drain_source_departure(&mut side.manager);
        side.manager.first_group_build_min_routes = 1;
        let fresh = member(&mut side.manager, side.peer, 2, false, false);
        let mut old = std::mem::replace(&mut side.rx, fresh);
        side.state.clear();
        side.markers = 0;
        let mut build = false;
        let mut replay = false;
        for turn in 0..256 {
            if side.manager.first_group_build.is_some() {
                build = true;
            } else if side.reconciling() {
                replay = true;
            }
            if turn < 24 {
                change(&mut side);
            }
            side.turn();
            if side.markers > 0 && !side.reconciling() {
                break;
            }
        }
        assert!(
            build && replay,
            "seed {seed}: build={build} replay={replay}"
        );
        assert!(
            old.try_recv().is_err(),
            "seed {seed}: old writer got a page"
        );
        side.assert_exact();
    }
}

// A regroup mid-reconcile changes the member's group: it falls back to one
// counted resync under its new policy.
#[test]
fn a_regroup_mid_reconcile_takes_one_counted_resync() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.tick();
    lagged.turn();
    let (reply, mut result) = oneshot::channel();
    lagged
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: lagged.peer,
            export_policy: Some(community_chain(TAG)),
            reply,
        });
    result.try_recv().unwrap().unwrap();
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1, "one counted resync");
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "group_changed", 1.0)],
    );
}

// A forced resync that falls back before R1 resends anything passes its
// force on, so the one-turn resync still resends every row.
#[test]
fn a_forced_resync_reconcile_keeps_its_force_through_a_fallback() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.manager.force_outbound_peers.insert(lagged.peer);
    lagged.tick();
    assert!(lagged.reconciling());
    assert!(!lagged.manager.force_outbound_peers.contains(&lagged.peer));
    let _ = lagged.manager.recover_initial_member_replay(
        lagged.peer,
        crate::manager::initial_member_replay::PacedFallbackCause::MissingProof,
    );
    assert!(
        lagged.manager.force_outbound_peers.contains(&lagged.peer),
        "the fallback dropped the forced resync"
    );
    let sent = lagged.tick();
    assert!(
        sent >= lagged.expected().len(),
        "the forced resync resent {sent} rows"
    );
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1);
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "missing_proof", 1.0)],
    );
}

#[test]
fn exhausting_the_edit_page_of_a_flat_proof_counts_one_daemon_limit() {
    use crate::manager::update_groups::admitted_recovery::Key;

    let mut lagged = Lagged::new(4_096, 2, 0);
    let peer = lagged.peer;
    // Start from the exact flat capture a sparse table leaves. Over two
    // pages of brand-new keys arrived while the member was dirty.
    let ledger = &mut lagged.manager.pending_group_admitted;
    assert!(ledger.remove(&peer));
    ledger.begin_capture(peer).unwrap();
    for &prefix in lagged.state.keys() {
        ledger.push_capture(peer, Key::Unicast(prefix, 0)).unwrap();
    }
    ledger.seal_capture(peer).unwrap();
    for i in 4_096..6_145 {
        lagged.set(i, OTHER, Some(100));
    }
    lagged.tick();
    assert!(lagged.reconciling());
    // Allow the edit page already reserved, but no further growth.
    let ledger = &mut lagged.manager.pending_group_admitted;
    assert_eq!(ledger.initial_replay_sparse_len(peer), Some(0));
    ledger.set_test_daemon_limit(ledger.bytes());
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1);
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "daemon_limit", 1.0)],
    );
}

// A member that cannot reconcile takes the one-turn resync and counts why,
// once, when the resync is built: a tick that finds its writer full builds
// nothing and counts nothing. A table below the pacing threshold takes the
// resync uncounted.
#[test]
fn an_ineligible_member_takes_one_counted_resync() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.manager.set_group_recovery_fallback(
        lagged.peer,
        crate::manager::update_groups::RecoveryFallbackCause::PeerLimit,
    );
    let writer = lagged.manager.outbound_peers[&lagged.peer].clone();
    while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
    for _ in 0..3 {
        lagged.manager.resync_dirty_peers_bounded();
    }
    assert!(lagged.manager.dirty_peers.contains(&lagged.peer));
    assert_eq!(
        lagged.units()[0],
        0,
        "a resync was built into a full writer"
    );
    crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &[]);
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1);
    assert_eq!(lagged.reconciles(), 0);
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "peer_limit", 1.0)],
    );

    let mut small = Lagged::new(V4_ROWS, 2, 30);
    small.manager.initial_member_replays.min_routes = Some(usize::MAX);
    small.settle(|_, _| {});
    small.assert_exact();
    assert_eq!(small.units()[0], 1);
    crate::manager::tests::assert_paced_fallbacks(&small.manager.metrics, &[]);
}

/// A full writer missed a replacement, now too large, before the resend
/// began. The resend has no record of it, but the close finds it.
#[test]
fn close_withdraws_a_route_replaced_before_the_resend_began() {
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::update::ExactExportKey;

    let mut lagged = Lagged::new(4 * 1024, 2, 0);
    let key = prefixes(500)[0];
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, [ExactExportKey::Unicast(key, 0)]);
    lagged
        .manager
        .peer_export_encoders
        .insert(lagged.peer, encoder);
    lagged.set(500, OTHER, Some(300));
    lagged.tick();
    assert!(lagged.reconciling() && lagged.state.contains_key(&key));
    let (reply, mut ack) = oneshot::channel();
    lagged
        .manager
        .handle_update(RibUpdate::BeginClose { reply });
    ack.try_recv().unwrap();
    lagged.read();
    assert!(!lagged.state.contains_key(&key));
}

#[test]
fn refused_reconcile_retries_count_once_until_the_dirty_episode_ends() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    let peer = lagged.peer;
    lagged.manager.set_group_recovery_fallback(
        peer,
        crate::manager::update_groups::RecoveryFallbackCause::PeerLimit,
    );
    let encoder = lagged.manager.peer_export_encoders.remove(&peer).unwrap();
    for _ in 0..2 {
        lagged.manager.resync_dirty_peers_bounded();
        assert!(lagged.manager.dirty_peers.contains(&peer));
    }
    assert_eq!(lagged.units()[0], 2, "both retries built the refused table");
    lagged.manager.peer_export_encoders.insert(peer, encoder);
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "peer_limit", 1.0)],
    );
}

// A clean private member rejoins with a full writer and no room for the
// admitted proof. Only the regroup baseline records the size of OLD.
#[test]
fn a_large_regroup_baseline_counts_one_resync_after_the_live_table_shrinks() {
    let rows = u16::try_from(REGISTRATION_PAGE_SIZE + 1).unwrap();
    let mut lagged = Lagged::new(rows, 2, 0);
    let peer = lagged.peer;
    let slow = |slow| RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow,
    };
    lagged.manager.initial_member_replays.min_routes = Some(usize::MAX);
    lagged.settle(|_, _| {});
    lagged.manager.handle_update(slow(true));
    lagged.settle(|_, _| {});
    assert!(lagged.manager.grouped_member_of(peer).is_none());
    let writer = lagged.manager.outbound_peers[&peer].clone();
    let blocked = writer.try_reserve_many(writer.max_capacity()).unwrap();
    lagged
        .manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    lagged.manager.handle_update(slow(false));
    lagged.set(rows - 1, SOURCE, None);
    lagged.manager.initial_member_replays.min_routes = Some(1);
    let threshold = lagged.manager.initial_member_replay_min_routes();
    assert!(lagged.manager.loc_rib.len() < threshold);
    assert_eq!(
        lagged.manager.pending_regroup_baseline[&peer].unicast.len(),
        threshold
    );
    assert!(lagged.manager.pending_group_admitted.get(&peer).is_none());
    lagged.before = whole_table_units(&lagged.manager);
    lagged.tick();
    assert_eq!(lagged.units()[0], 0);
    crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &[]);
    drop(blocked);
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1);
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "group_changed", 1.0)],
    );
}

// The retained withdrawals cross the threshold despite a small live table.
#[test]
fn a_large_retained_proof_counts_ineligible_resync() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let rows = u16::try_from(REGISTRATION_PAGE_SIZE + 1).unwrap();
    let mut lagged = Lagged::new(rows, 2, 0);
    lagged.set(rows - 1, SOURCE, None);
    prepare(
        &mut lagged.manager,
        1,
        limit_config(&[(lagged.peer, Some(u32::from(rows) + 1), None)], &[]),
    )
    .unwrap();
    apply(&mut lagged.manager, 1, true).unwrap();
    let threshold = lagged.manager.initial_member_replay_min_routes();
    assert!(lagged.manager.loc_rib.len() < threshold);
    assert_eq!(
        lagged
            .manager
            .pending_group_admitted
            .get(&lagged.peer)
            .unwrap()
            .len(),
        threshold
    );
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1);
    assert_eq!(lagged.reconciles(), 0);
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[("grouped_resync", "prefix_limit", 1.0)],
    );
}

// A removed limit that still owes its recovery withholds nothing, so it does
// not keep a member's resync out of its pages. The last page also ends the
// recovery, so the member is sent its table once.
#[test]
fn a_removed_limit_leaves_the_resync_in_pages() {
    let rows = u16::try_from(2 * REGISTRATION_PAGE_SIZE).unwrap();
    let mut lagged = Lagged::new(rows, 2, 0);
    let (peer, cap) = (lagged.peer, u32::from(rows) + 1);
    set_resync_limit(&mut lagged.manager, peer, 1, Some(cap));
    set_resync_limit(&mut lagged.manager, peer, 2, None);
    assert!(lagged.manager.outbound_prefix_limits.contains_key(&peer));
    assert!(lagged.manager.dirty_peers.contains(&peer));
    lagged.read();
    assert_eq!(lagged.tick(), 0, "the recovery ran ahead of the resync");
    assert!(lagged.reconciling());
    let mut sent = 0;
    while lagged.reconciling() {
        // The pages end the recovery, so no tick may spend its turn on it.
        assert!(!lagged.manager.outbound_limit_recovery_runnable());
        sent += lagged.turn();
    }
    assert_eq!(sent, lagged.state.len(), "the table, once");
    lagged.assert_exact();
    assert!(!lagged.manager.outbound_limit_recovery_pending());
    assert!(!lagged.manager.outbound_prefix_limits.contains_key(&peer));
    assert_eq!(lagged.reconciles(), 1);
    crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &[]);
}

// A marker the member already owes is sent once, after the complete table of
// the reconcile.
#[test]
fn an_owed_end_of_rib_follows_the_reconciled_table() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.manager.owe_eor(lagged.peer, FAMILY);
    lagged.tick();
    assert!(lagged.reconciling());
    let mut n = 0;
    loop {
        lagged.manager.wake_initial_member_replay();
        lagged.manager.advance_pending_initial_registration();
        while let Ok(page) = lagged.rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(lagged.state.remove(&prefix).is_some());
            }
            for row in page.announce.iter() {
                lagged
                    .state
                    .insert(row.prefix, (row.peer, row.local_pref()));
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(lagged.state, lagged.expected(), "early End-of-RIB");
                lagged.markers += 1;
            }
        }
        if !lagged.reconciling() {
            break;
        }
        n += 1;
        assert!(n < 20_000);
    }
    assert_eq!(lagged.markers, 2, "the owed marker, once");
    assert_eq!(lagged.units(), [0; 3]);
    crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &[]);
}

// A dirty mark the resync tick finds on a member whose reconcile is live
// (parked on a full writer, or its rewind held behind a source departure)
// is the reconcile's to take: it rewinds with its proof and force bit. The
// tick never enrolls a second replay over it, and the member counts once
// as pending a resync meanwhile.
#[test]
fn a_tick_leaves_a_dirty_mark_to_the_live_reconcile() {
    for forced in [false, true] {
        let mut lagged = Lagged::new(V4_ROWS, 2, 30);
        lagged.tick();
        for _ in 0..3 {
            lagged.turn();
        }
        assert!(lagged.reconciling());
        if forced {
            lagged.manager.force_outbound_peers.insert(lagged.peer);
        }
        assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
        assert_eq!(
            lagged.manager.outbound_convergence().pending_peers,
            1,
            "forced={forced}: the member counted twice"
        );
        lagged.tick();
        assert!(lagged.reconciling(), "forced={forced}");
        assert!(!lagged.manager.dirty_peers.contains(&lagged.peer));
        lagged.settle(|_, _| {});
        lagged.assert_paced(&[("grouped_resync", "already_dirty", 1.0)]);
    }
}

// The same for a joining member: a dirty mark the tick finds mid-join
// rewinds its replay into a reconcile, which still ends with the complete
// table and one End-of-RIB. The member stays pending a resync, from that
// mark's episode start, until the replay completes.
#[test]
fn a_tick_leaves_a_dirty_mark_to_the_live_initial_replay() {
    let (mut manager, _tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let before = whole_table_units(&manager);
    assert!(manager.mark_outbound_dirty(peer));
    let since = manager.dirty_since[&peer].since;
    manager.resync_dirty_peers_bounded();
    assert!(manager.is_initial_member_replay(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    drop(first);
    let mut markers = 0;
    for _ in 0..20_000 {
        assert_eq!(manager.outbound_convergence().pending_peers, 1);
        assert!(manager.neighbor_rib_snapshot(peer).outbound_resync.pending);
        assert_eq!(
            manager.resync_reconcile_since(peer),
            Some(since),
            "episode start"
        );
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(page) = rx.try_recv() {
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(state, expected, "early End-of-RIB");
                markers += page.end_of_rib.len();
            }
        }
        if !manager.is_initial_member_replay(peer) {
            break;
        }
    }
    assert_eq!(markers, 1);
    assert!(rx.is_empty() && !manager.dirty_peers.contains(&peer));
    assert_eq!(manager.outbound_convergence().pending_peers, 0);
    assert!(!manager.neighbor_rib_snapshot(peer).outbound_resync.pending);
    let after = whole_table_units(&manager);
    assert_eq!([0, 1, 2].map(|i| after[i] - before[i]), [0; 3]);
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "already_dirty", 1.0)],
    );
}

// A live reconcile whose membership changes falls back to a one-turn dirty
// resync. The follow-up episode keeps the original dirty start, so the
// neighbor snapshot's outbound dirty age does not restart at the fallback.
#[tokio::test(start_paused = true)]
async fn a_fallback_resync_keeps_the_dirty_episode_start_in_neighbor_state() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    let peer = lagged.peer;
    lagged.tick();
    assert!(lagged.reconciling());
    let writer = lagged.manager.outbound_peers[&peer].clone();
    while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
    tokio::time::advance(Duration::from_secs(7)).await;
    let (reply, mut replaced) = oneshot::channel();
    lagged
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer,
            export_policy: Some(community_chain(TAG)),
            reply,
        });
    assert!(matches!(replaced.try_recv(), Ok(Ok(()))));
    let (reply, mut response) = oneshot::channel();
    lagged
        .manager
        .handle_update(RibUpdate::QueryNeighborRibSnapshots {
            peers: vec![peer],
            comparison: None,
            include_retained: crate::RetainedRows::None,
            reply,
        });
    let response = response.try_recv().expect("query replies");
    let snapshot = &response.snapshots[0];
    assert!(snapshot.outbound_resync.pending);
    assert_eq!(
        snapshot.outbound_resync.dirty_secs,
        Some(7),
        "the fallback restarted the dirty episode clock"
    );
}

// A member marked dirty again faster than its reconcile can finish cannot
// rewind forever: after the rewind bound it takes one resync counted `lag`.
#[test]
fn a_member_remarked_faster_than_its_reconcile_takes_one_lag_resync() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.tick();
    let mut turns = 0;
    while lagged.reconciling() {
        turns += 1;
        assert!(turns < 200, "the reconcile neither completed nor lagged");
        if turns % 2 == 0 {
            lagged.manager.mark_outbound_dirty(lagged.peer);
        }
        lagged.turn();
    }
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.units()[0], 1, "one counted resync");
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[
            ("grouped_resync", "already_dirty", 8.0),
            ("grouped_resync", "lag", 1.0),
        ],
    );
}

/// Member 1 falls behind a denying export policy while OTHER withdraws
/// its 300 denied routes; the resync then runs with seeded changes before
/// each turn. `one_turn` takes the synchronous resync, the reference.
/// Returns the member's table, its retained denials and its permit and deny
/// counters.
fn denied_resync(
    one_turn: bool,
    seed: u64,
) -> (Inventory, HashSet<PolicyFilteredRouteKey>, (u64, u64)) {
    let mut lagged = Lagged::denying(V4_ROWS, 30, 300);
    lagged.manager.initial_member_replays.resync_in_one_turn = one_turn;
    let mut rng = seed;
    let mut next = move |bound: u16| {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u16::try_from((rng >> 33) % u64::from(bound)).unwrap()
    };
    lagged.tick();
    assert_eq!(lagged.reconciling(), !one_turn);
    for _ in 0..64 {
        // Rows SOURCE holds, and routes only OTHER held.
        let i = if next(2) == 0 {
            next(V4_ROWS)
        } else {
            DENIED + next(300)
        };
        let pref = [None, Some(120), Some(200)][usize::from(next(3))];
        lagged.set(i, OTHER, pref);
        if lagged.reconciling() {
            lagged.turn();
        } else {
            lagged.tick();
        }
    }
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_eq!(lagged.reconciles(), usize::from(!one_turn));
    let denials = lagged.denials();
    for key in &denials {
        let best = lagged.manager.loc_rib.get(&key.prefix);
        assert!(
            best.is_some_and(|route| route.local_pref() >= DENY_FROM),
            "seed={seed} one_turn={one_turn}: a stale denial of {}",
            key.prefix
        );
    }
    (lagged.state.clone(), denials, lagged.policy_counters())
}

// The paced resync of a member behind a denying export policy leaves the
// denial history and the export counters the synchronous resync does,
// including for denied routes that left the Loc-RIB while it was dirty.
#[test]
fn a_reconciled_resync_retires_the_denials_of_departed_routes() {
    for seed in [1, 7, 42] {
        let paced = denied_resync(false, seed);
        let reference = denied_resync(true, seed);
        assert_eq!(paced.0, reference.0, "seed={seed}: table");
        assert_eq!(paced.1, reference.1, "seed={seed}: retained denials");
        assert_eq!(
            paced.2, reference.2,
            "seed={seed}: permit and deny counters"
        );
    }
}

#[test]
fn a_paged_resync_retires_a_refusal_only_after_the_live_key_is_denied() {
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::update::ExactExportKey;

    let mut lagged = Lagged::denying(V4_ROWS, 0, 0);
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    let peer = lagged.peer;
    let prefix = prefixes(40)[0];
    let key = ExactExportKey::Unicast(prefix, 0);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [key.clone()]);
    lagged.manager.peer_export_encoders.insert(peer, encoder);
    assert!(lagged.state.contains_key(&prefix));
    lagged.set(40, SOURCE, Some(110));
    lagged.read();
    assert!(!lagged.state.contains_key(&prefix));
    assert!(lagged.manager.peer_unexportable[&peer].contains(&key));

    // A full writer misses a change. The still-live key becomes denied
    // while dirty, so its absence must be resolved by the reconcile.
    for i in 50..53 {
        lagged.set(i, OTHER, Some(120));
    }
    assert!(lagged.manager.dirty_peers.contains(&peer));
    lagged.set(40, SOURCE, Some(200));
    lagged.read();
    assert!(lagged.manager.peer_unexportable[&peer].contains(&key));
    let before = lagged.reconciles();
    lagged.settle(|_, _| {});
    assert_eq!(lagged.reconciles(), before + 1);
    lagged.assert_exact();
    assert!(!lagged.manager.peer_unexportable.contains_key(&peer));
}

// A reconcile that falls back owes the member a one-turn resync. A session
// that ends before that resync runs takes the debt with it.
#[test]
fn a_session_that_ends_before_its_owed_resync_leaves_no_debt() {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.tick();
    assert!(lagged.reconciling());
    let _ = lagged.manager.recover_initial_member_replay(
        lagged.peer,
        crate::manager::initial_member_replay::PacedFallbackCause::MissingProof,
    );
    assert!(lagged.manager.one_turn_resync_owed(lagged.peer));
    lagged.manager.handle_update(RibUpdate::PeerDown {
        peer: lagged.peer,
        session_id: 7,
    });
    drain_source_departure(&mut lagged.manager);
    assert!(
        !lagged.manager.one_turn_resync_owed(lagged.peer),
        "the departed session's one-turn resync is still owed"
    );
}

fn set_resync_limit(manager: &mut RibManager, peer: PeerId, txn: u64, lim: Option<u32>) {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    prepare(manager, txn, limit_config(&[(peer, lim, None)], &[])).unwrap();
    apply(manager, txn, true).unwrap();
}

fn finish_resync(lagged: &mut Lagged) -> crate::OutboundPrefixLimitFamilyState {
    while lagged.reconciling() {
        lagged.turn();
    }
    lagged.read();
    lagged
        .manager
        .outbound_prefix_limit_rows(lagged.peer)
        .into_iter()
        .find(|r| r.family == "ipv4_unicast")
        .unwrap()
}

#[test]
fn outbound_limit_transitions_mid_grouped_resync() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    #[derive(Clone, Copy, Debug)]
    enum Edit {
        Added,
        RefusedPrepare,
        RefusedApplyAfterGrowth,
        Lowered,
        Raised,
        Removed,
    }
    let rows = u16::try_from(2 * REGISTRATION_PAGE_SIZE).unwrap();
    for edit in [
        Edit::Added,
        Edit::RefusedPrepare,
        Edit::RefusedApplyAfterGrowth,
        Edit::Lowered,
        Edit::Raised,
        Edit::Removed,
    ] {
        let mut lagged = Lagged::new(rows, 2, 0);
        for n in 0..200_u16 {
            lagged.set(rows + n, OTHER, Some(100));
        }
        lagged.tick();
        let peer = lagged.peer;
        assert!(lagged.reconciling() && lagged.manager.pending_group_admitted.contains_key(&peer));
        let base = u32::try_from(lagged.state.len()).unwrap();
        let full = lagged.expected();
        match edit {
            Edit::RefusedPrepare => {
                let cfg = limit_config(&[(peer, Some(base - 1), None)], &[]);
                assert!(prepare(&mut lagged.manager, 1, cfg).is_err());
                let r = finish_resync(&mut lagged);
                assert_eq!(
                    (lagged.state, lagged.markers, r.limit, r.blocking),
                    (full, 1, None, false)
                );
            }
            Edit::RefusedApplyAfterGrowth => {
                let cap = base + 5;
                let cfg = limit_config(&[(peer, Some(cap), None)], &[]);
                prepare(&mut lagged.manager, 1, cfg).unwrap();
                while lagged.state.len() <= cap as usize && lagged.reconciling() {
                    lagged.turn();
                }
                assert!(
                    lagged.state.len() > cap as usize
                        && apply(&mut lagged.manager, 1, true).is_err()
                );
                let _ = finish_resync(&mut lagged);
                assert_eq!((lagged.state, lagged.markers), (full, 1));
            }
            Edit::Added | Edit::Lowered => {
                let cap = base + 40;
                if matches!(edit, Edit::Lowered) {
                    set_resync_limit(&mut lagged.manager, peer, 1, Some(base + 80));
                }
                set_resync_limit(&mut lagged.manager, peer, 2, Some(cap));
                let r = finish_resync(&mut lagged);
                assert_eq!(
                    (
                        lagged.markers,
                        lagged.state.len(),
                        r.usage,
                        r.limit,
                        r.blocking
                    ),
                    (1, cap as usize, u64::from(cap), Some(cap), true),
                    "{edit:?}"
                );
            }
            Edit::Raised | Edit::Removed => {
                set_resync_limit(&mut lagged.manager, peer, 1, Some(base + 10));
                while !lagged.manager.outbound_blocking(peer, Afi::Ipv4) && lagged.reconciling() {
                    lagged.turn();
                }
                assert!(lagged.reconciling() && lagged.manager.outbound_blocking(peer, Afi::Ipv4));
                let next = matches!(edit, Edit::Raised).then_some(base + 80);
                set_resync_limit(&mut lagged.manager, peer, 2, next);
                assert!(lagged.manager.outbound_limit_recovery_pending());
                assert!(!lagged.manager.drain_outbound_limit_recovery());
                let _ = finish_resync(&mut lagged);
                // Only a raised limit still needs a recovery of its own.
                let recovered = lagged.manager.drain_outbound_limit_recovery();
                assert_eq!(recovered, next.is_some());
                let r = finish_resync(&mut lagged);
                assert!(!lagged.manager.outbound_limit_recovery_pending() && lagged.markers == 1);
                if let Some(lim) = next {
                    assert_eq!(
                        (lagged.state.len(), r.usage, r.limit, r.blocking),
                        (lim as usize, u64::from(lim), Some(lim), true)
                    );
                } else {
                    assert_eq!((lagged.state, r.limit, r.blocking), (full, None, false));
                }
            }
        }
    }
}

/// Install a limit just above what the member holds, turn until it withholds
/// a route, then remove it. The replay must still have pages to send.
fn block_then_remove(lagged: &mut Lagged, txn: u64) {
    let peer = lagged.peer;
    lagged.read();
    let cap = u32::try_from(lagged.state.len()).unwrap() + 1;
    set_resync_limit(&mut lagged.manager, peer, txn, Some(cap));
    while lagged.reconciling() && !lagged.manager.outbound_blocking(peer, Afi::Ipv4) {
        lagged.turn();
    }
    assert!(lagged.reconciling() && lagged.manager.outbound_blocking(peer, Afi::Ipv4));
    set_resync_limit(&mut lagged.manager, peer, txn + 1, None);
}

/// A member two pages behind, with rows it was never sent, mid-reconcile.
fn growing(rows: u16) -> Lagged {
    let mut lagged = Lagged::new(rows, 2, 0);
    for n in 0..200_u16 {
        lagged.set(rows + n, OTHER, Some(100));
    }
    lagged.tick();
    assert!(lagged.reconciling());
    lagged
}

fn assert_unlimited(lagged: &Lagged) {
    let m = &lagged.manager;
    assert!(!m.outbound_limit_recovery_pending(), "a recovery outlived");
    assert!(m.outbound_prefix_limits.is_empty(), "a set outlived");
    let rows = m.outbound_prefix_limit_rows(lagged.peer);
    let row = rows.iter().find(|r| r.family == "ipv4_unicast").unwrap();
    assert_eq!(
        (row.usage, row.limit, row.blocking),
        (lagged.state.len() as u64, None, false)
    );
}

// Every client is behind when the fleet loses its limit, and every resync
// goes out in pages. Each client gets the table once, and its set of what it
// was sent goes with its last page: none waits for a recovery of its own.
#[test]
fn a_paged_fleet_removal_leaves_no_set_behind_a_resync() {
    use crate::manager::tests::outbound_prefix_limits::{
        apply, fill_writer, limit_config, prepare,
    };
    let rows = u16::try_from(2 * REGISTRATION_PAGE_SIZE).unwrap();
    for clients in [8_u8, 32] {
        let (mut m, _tx, _) = fixture(0);
        m.first_group_build_min_routes = usize::MAX;
        m.initial_member_replays.min_routes = Some(usize::MAX);
        let peers: Vec<_> = (1..=clients).map(receiver).collect();
        let mut feeds: Vec<_> = peers
            .iter()
            .map(|&peer| member_with(&mut m, peer, 4, None, false))
            .collect();
        finish(&mut m);
        for rx in &mut feeds {
            while rx.try_recv().is_ok() {}
        }
        let limits: Vec<_> = peers.iter().map(|&peer| (peer, Some(1), None)).collect();
        prepare(&mut m, 1, limit_config(&limits, &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        m.initial_member_replays.min_routes = Some(1);
        let held: Vec<_> = peers.iter().map(|&peer| fill_writer(&m, peer)).collect();
        let table = (0..rows).map(|i| route(prefixes(i)[0], SOURCE, 100));
        m.handle_update(test_routes_received(peer_v4(SOURCE), table.collect()));
        drain_route_chunks(&mut m);
        prepare(&mut m, 2, limit_config(&[], &[])).unwrap();
        apply(&mut m, 2, true).unwrap();
        assert_eq!(m.outbound_prefix_limits.len(), peers.len());
        drop(held);
        let mut sent = vec![0; peers.len()];
        let mut paged = HashSet::new();
        for _ in 0..64 * peers.len() {
            if m.resync_tick_pending() {
                m.resync_dirty_peers_bounded();
            }
            for _ in 0..4 {
                m.wake_initial_member_replay();
                m.advance_pending_initial_registration();
            }
            for ((rx, sent), &peer) in feeds.iter_mut().zip(&mut sent).zip(&peers) {
                while let Ok(page) = rx.try_recv() {
                    *sent += page.announce.len();
                }
                if m.is_initial_member_replay(peer) {
                    paged.insert(peer);
                } else if !m.dirty_peers.contains(&peer) {
                    assert!(
                        !m.outbound_prefix_limits.contains_key(&peer),
                        "{clients} clients: {peer} kept its set after its resync"
                    );
                }
            }
        }
        assert_eq!(paged.len(), peers.len(), "a resync ran in one turn");
        assert!(m.outbound_prefix_limits.is_empty() && !m.resync_tick_pending());
        assert!(
            sent.iter().all(|&sent| sent == usize::from(rows)),
            "{clients} clients were sent {sent:?} rows"
        );
        crate::manager::tests::assert_paced_fallbacks(&m.metrics, &[]);
    }
}

// A limit that withheld nothing leaves no gap in the pages already sent, so
// its removal does not restart the replay.
#[test]
fn removing_an_unused_limit_keeps_the_reconcile_at_its_page() {
    let mut lagged = growing(4 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap());
    lagged.turn();
    let peer = lagged.peer;
    set_resync_limit(&mut lagged.manager, peer, 1, Some(100_000));
    lagged.turn();
    set_resync_limit(&mut lagged.manager, peer, 2, None);
    lagged.settle(|_, _| {});
    assert_unlimited(&lagged);
    lagged.assert_paced(&[]);
}

// A limit set and removed again and again restarts the reconcile at most
// `MAX_REARMS` times; then one counted resync sends the table.
#[test]
fn repeated_limit_edits_cannot_hold_a_reconcile_back() {
    let mut lagged = growing(2 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap());
    let mut edits = 0;
    while lagged.reconciling() {
        assert!(edits < 20, "the edits kept the reconcile from finishing");
        block_then_remove(&mut lagged, 1 + 2 * edits);
        // Each round needs a prefix the member does not hold.
        lagged.set(10_000 + u16::try_from(edits).unwrap(), OTHER, Some(100));
        edits += 1;
    }
    assert_eq!(
        edits,
        u64::from(crate::manager::initial_member_replay::MAX_REARMS) + 1
    );
    lagged.settle(|_, _| {});
    lagged.assert_exact();
    assert_unlimited(&lagged);
    assert_eq!(lagged.units(), [1, 0, 0], "one counted resync");
    crate::manager::tests::assert_paced_fallbacks(
        &lagged.manager.metrics,
        &[
            ("grouped_resync", "lag", 1.0),
            ("grouped_resync", "prefix_limit", 8.0),
        ],
    );
}

// Whatever arrives after a limit was set and removed between two pages, the
// member ends with the exact table, its exact usage and no set or recovery.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of events, each with its cause and cost"
)]
fn events_after_a_limit_removed_between_pages_keep_routes_and_usage() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Event {
        Churn,
        Departure,
        Reload,
        Split,
        Flap,
        Refresh,
        Release,
        Limit,
        Read,
    }
    for event in [
        Event::Churn,
        Event::Departure,
        Event::Reload,
        Event::Split,
        Event::Flap,
        Event::Refresh,
        Event::Release,
        Event::Limit,
        Event::Read,
    ] {
        for turns in [0, 1] {
            let rows = 3 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
            let mut lagged = growing(rows);
            let peer = lagged.peer;
            block_then_remove(&mut lagged, 1);
            // Before the rewind takes effect, and behind its first page.
            for _ in 0..turns {
                lagged.turn();
            }
            assert!(lagged.reconciling(), "{event:?}");
            let mut causes = vec![("grouped_resync", "prefix_limit", 1.0)];
            let mut units = [0; 3];
            match event {
                Event::Churn => {
                    for n in 0..60 {
                        lagged.set(n * 31, OTHER, Some(300));
                        lagged.set(n * 31 + 7, SOURCE, None);
                        lagged.set(rows + 300 + n, OTHER, Some(100));
                    }
                }
                Event::Departure => {
                    lagged.manager.handle_update(RibUpdate::PeerDown {
                        peer: peer_v4(OTHER),
                        session_id: 0,
                    });
                    drain_source_departure(&mut lagged.manager);
                    drain_route_chunks(&mut lagged.manager);
                    for paths in lagged.model.values_mut() {
                        paths.remove(&OTHER);
                    }
                    lagged.model.retain(|_, paths| !paths.is_empty());
                }
                Event::Reload => {
                    let (reply, mut result) = oneshot::channel();
                    lagged
                        .manager
                        .handle_update(RibUpdate::ReplacePeerExportPolicy {
                            expected_registration: None,
                            peer,
                            export_policy: Some(community_chain(TAG)),
                            reply,
                        });
                    result.try_recv().unwrap().unwrap();
                    // The new group and the member's one resync.
                    units = [1, 0, 1];
                    causes.insert(0, ("grouped_resync", "group_changed", 1.0));
                }
                Event::Split => {
                    lagged.manager.handle_update(RibUpdate::PeerSlowState {
                        peer,
                        session_id: 7,
                        slow: true,
                    });
                    assert!(lagged.manager.grouped_member_of(peer).is_none());
                    // The member has no group left to page from.
                    units = [1, 0, 0];
                    causes.insert(0, ("grouped_resync", "group_changed", 1.0));
                    causes.insert(1, ("grouped_resync", "ineligible_shape", 1.0));
                }
                Event::Flap => {
                    lagged.manager.handle_update(RibUpdate::PeerDown {
                        peer,
                        session_id: 7,
                    });
                    assert_unlimited_record_gone(&lagged);
                    continue;
                }
                Event::Refresh => {
                    lagged
                        .manager
                        .handle_update(RibUpdate::RouteRefreshRequest {
                            peer,
                            session_id: 7,
                            afi: FAMILY.0,
                            safi: FAMILY.1,
                            queued: Arc::default(),
                        });
                }
                Event::Release => {
                    lagged.manager.set_owed_release_open(FAMILY, true);
                    assert!(lagged.manager.track_late_release_join(peer));
                    lagged.manager.set_owed_release_open(FAMILY, false);
                    lagged.tick();
                    if turns == 1 {
                        causes.push(("grouped_resync", "selection_release", 1.0));
                    }
                }
                Event::Limit => {
                    block_then_remove(&mut lagged, 3);
                    causes[0].2 = 2.0;
                }
                Event::Read => {
                    assert_eq!(lagged.listing(), Err(RoutePageError::ResyncInProgress));
                }
            }
            lagged.settle(|_, _| {});
            if event == Event::Refresh {
                // The answer the client asked for, with its marker, follows
                // the resync.
                assert_unlimited(&lagged);
                assert_eq!(lagged.markers, 1);
                lagged.tick();
                lagged.markers -= 1;
            }
            lagged.assert_exact();
            assert_unlimited(&lagged);
            assert!(lagged.listing().is_ok(), "{event:?}");
            assert_eq!(lagged.units(), units, "{event:?} {turns}");
            crate::manager::tests::assert_paced_fallbacks(&lagged.manager.metrics, &causes);
        }
    }
}

/// A departed session keeps neither its set nor its recovery.
fn assert_unlimited_record_gone(lagged: &Lagged) {
    assert!(!lagged.reconciling());
    assert!(!lagged.manager.outbound_limit_recovery_pending());
    assert!(lagged.manager.outbound_prefix_limits.is_empty());
}

// Random limit edits and churn before every turn, from none up to a table
// that blocks. A limit is then removed, wherever the replay is.
#[test]
fn random_limit_edits_during_a_reconcile_end_with_the_exact_table() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let mut paged = 0;
    for seed in 1..=64_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let rows = 2 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
        let mut lagged = growing(rows);
        let peer = lagged.peer;
        let mut txn = 0;
        let edit = |lagged: &mut Lagged, txn: &mut u64, cap| {
            *txn += 1;
            let config = limit_config(&[(peer, cap, None)], &[]);
            if prepare(&mut lagged.manager, *txn, config).is_ok() {
                apply(&mut lagged.manager, *txn, true).unwrap();
            }
        };
        for _ in 0..3 + roll(6) {
            for _ in 0..roll(3) {
                let i = u16::try_from(roll(u64::from(rows) + 400)).unwrap();
                let pref = [None, Some(150), Some(300)][usize::try_from(roll(3)).unwrap()];
                lagged.set(i, OTHER, pref);
            }
            match roll(8) {
                0..=3 => {
                    let cap = lagged.state.len() as u64 + roll(150);
                    edit(&mut lagged, &mut txn, Some(u32::try_from(cap).unwrap()));
                }
                4 | 5 => edit(&mut lagged, &mut txn, None),
                6 => {
                    lagged.manager.mark_outbound_dirty(peer);
                }
                _ => {}
            }
            if lagged.reconciling() {
                lagged.turn();
            } else {
                lagged.tick();
            }
        }
        paged += usize::from(lagged.reconciling());
        edit(&mut lagged, &mut txn, None);
        lagged.settle(|_, _| {});
        // A client that was caught up at the removal gets its own recovery.
        while lagged.manager.outbound_limit_recovery_pending() {
            lagged.tick();
        }
        lagged.assert_exact();
        assert_unlimited(&lagged);
    }
    assert!(paged > 16, "only {paged} removals met a live reconcile");
}

// Random edits of both families' limits on three clients of one group, with
// full writers, churn, refreshes, slow splits and (every third seed) a
// selection hold on one family. With all limits gone and every client
// reading, the family without a hold must converge before the hold ends.
//
// Chosen from 120 seeds: 2, 7 and 8 fail if a removal does not restart the
// pages, and 48, 84 and 120 if a recovery waits behind the other family's hold.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one random history: the fleet, its edits and the two checks"
)]
fn random_two_family_limit_edits_converge_before_a_hold_ends() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    const WAIT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 222);
    fn read(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Inventory, seed: u64) {
        while let Ok(page) = rx.try_recv() {
            for (prefix, _) in page.unicast_withdrawals() {
                assert!(
                    wire.remove(prefix).is_some(),
                    "seed {seed}: withdrew unsent {prefix}"
                );
            }
            for row in page.announce.iter() {
                if page.announce_source_exclusion != Some(row.peer) {
                    wire.insert(row.prefix, (row.peer, row.local_pref()));
                }
            }
        }
    }
    fn drive(m: &mut RibManager, n: u64) {
        if n.is_multiple_of(2) && m.resync_tick_pending() {
            m.resync_dirty_peers_bounded();
        }
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        drain_unicast_release(m);
        drain_source_departure(m);
    }
    let v6_of = |p: &Prefix| usize::from(matches!(p, Prefix::V6(_)));
    let (mut blocked, mut paged, mut held_seeds, mut delayed) = (0, 0, 0, Vec::new());
    for seed in (1..=8_u64).chain([48, 84, 120]) {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut roll = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let rows = 1300_u16;
        let (m, _tx, _) = fixture(rows);
        let held = usize::try_from(seed / 3 % 2).unwrap();
        let mut m = if seed % 3 == 0 {
            m.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAIT).into(),
                    families: vec![DUAL[held]],
                }],
            })
        } else {
            m
        };
        m.first_group_build_min_routes = usize::MAX;
        m.initial_member_replays.min_routes = Some(1);
        let peers = [receiver(1), receiver(2), receiver(3)];
        let mut slow = [false; 3];
        let mut feeds: Vec<_> = peers
            .iter()
            .map(|&peer| {
                let (tx, rx) = mpsc::channel(3);
                let mut up = test_peer_up(peer, 7, tx);
                if let RibUpdate::PeerUp {
                    is_ebgp,
                    route_reflector_client,
                    sendable_families,
                    ..
                } = &mut up
                {
                    *is_ebgp = false;
                    *route_reflector_client = true;
                    *sendable_families = DUAL.to_vec();
                }
                m.handle_update(up);
                (rx, Inventory::new())
            })
            .collect();
        // Reach the initial table, then fall behind it with a full writer.
        for n in 0..200 {
            for (rx, wire) in &mut feeds {
                read(rx, wire, seed);
            }
            drive(&mut m, n);
        }
        assert!(
            feeds
                .iter()
                .all(|(_, wire)| wire.len() == 2 * usize::from(rows))
        );
        for i in 0..40_u16 {
            for f in 0..2 {
                let row = route(prefixes(i)[f], OTHER, 200);
                m.handle_update(test_routes_received(peer_v4(OTHER), vec![row]));
                drain_route_chunks(&mut m);
            }
        }
        let grow: Vec<_> = (rows..rows + 300)
            .flat_map(|i| prefixes(i).map(|p| route(p, OTHER, 90)))
            .collect();
        m.handle_update(test_routes_received(peer_v4(OTHER), grow));
        drain_route_chunks(&mut m);
        assert!(peers.iter().all(|p| m.dirty_peers.contains(p)));
        for (rx, wire) in &mut feeds {
            read(rx, wire, seed);
        }
        m.resync_dirty_peers_bounded();
        if seed % 3 != 0 {
            assert!(
                peers.iter().any(|&p| m.is_initial_member_replay(p)),
                "seed {seed}"
            );
        }
        let mut caps = [[None::<u32>; 2]; 3];
        let mut txn = 0;
        let steps = 4 + roll(20);
        let arm_at = if seed % 3 == 0 { roll(steps) } else { u64::MAX };
        let mut waiter = None;
        for step in 0..steps {
            if step == arm_at {
                m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
                    peer: peer_v4(WAIT),
                    session_id: 0,
                    peer_restart_state: false,
                    peer_gr_helper: true,
                    peer_restart_time: 120,
                    peer_gr_families: preserved([DUAL[held]]),
                    peer_enhanced_refresh: true,
                    peer_llgr_families: vec![],
                    local_llgr_stale_time: 0,
                });
                let (tx, rx) = mpsc::channel(16);
                m.handle_update(crate::manager::tests::lifecycle::session_peer_up(
                    peer_v4(WAIT),
                    0,
                    tx,
                    vec![DUAL[held]],
                ));
                waiter = Some(rx);
            }
            for _ in 0..roll(4) {
                let i = u16::try_from(roll(u64::from(rows) + 300)).unwrap();
                let prefix = prefixes(i)[usize::try_from(roll(2)).unwrap()];
                let mut update = test_routes_received(peer_v4(OTHER), vec![]);
                if let RibUpdate::RoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } = &mut update
                {
                    match roll(3) {
                        0 => withdrawn.push((prefix, 0)),
                        n => announced.push(route(
                            prefix,
                            OTHER,
                            50 + 100 * u32::try_from(n).unwrap(),
                        )),
                    }
                }
                m.handle_update(update);
                drain_route_chunks(&mut m);
            }
            let c = usize::try_from(roll(3)).unwrap();
            match roll(10) {
                0..=3 => {
                    let f = usize::try_from(roll(2)).unwrap();
                    let old = caps[c];
                    let sent = feeds[c].1.keys().filter(|p| v6_of(p) == f).count() as u64;
                    caps[c][f] = (roll(3) != 0).then(|| u32::try_from(sent + roll(80)).unwrap());
                    if roll(4) == 0 {
                        caps[c] = [None; 2];
                    }
                    txn += 1;
                    let all: Vec<_> = peers
                        .iter()
                        .zip(caps)
                        .map(|(&p, c)| (p, c[0], c[1]))
                        .collect();
                    if prepare(&mut m, txn, limit_config(&all, &[])).is_err()
                        || apply(&mut m, txn, true).is_err()
                    {
                        caps[c] = old;
                    }
                }
                4 | 5 => {
                    if m.outbound_peers.contains_key(&peers[c]) {
                        m.mark_outbound_dirty(peers[c]);
                    }
                }
                6 => {
                    slow[c] = !slow[c];
                    m.handle_update(RibUpdate::PeerSlowState {
                        peer: peers[c],
                        session_id: 7,
                        slow: slow[c],
                    });
                }
                7 => {
                    let (afi, safi) = DUAL[usize::try_from(roll(2)).unwrap()];
                    m.handle_update(RibUpdate::RouteRefreshRequest {
                        peer: peers[c],
                        session_id: 7,
                        afi,
                        safi,
                        queued: Arc::default(),
                    });
                }
                _ => {}
            }
            for (rx, wire) in &mut feeds {
                if roll(3) != 0 {
                    read(rx, wire, seed);
                }
            }
            for n in 1..=roll(4) {
                drive(&mut m, n);
            }
        }
        if waiter.is_some() {
            // Half of the held seeds end with clients that caught up for the
            // other family before the limits go.
            for n in 0..200 * roll(2) {
                for (rx, wire) in &mut feeds {
                    read(rx, wire, seed);
                }
                drive(&mut m, n);
            }
        }
        blocked += peers
            .iter()
            .filter(|&&p| m.outbound_prefix_limit_rows(p).iter().any(|r| r.blocking))
            .count();
        paged += peers
            .iter()
            .filter(|&&p| m.is_initial_member_replay(p))
            .count();
        prepare(&mut m, txn + 1, limit_config(&[], &[])).unwrap();
        apply(&mut m, txn + 1, true).unwrap();
        let settle =
            |m: &mut RibManager,
             feeds: &mut Vec<(mpsc::Receiver<OutboundRouteUpdate>, Inventory)>| {
                for n in 0..300 {
                    for (rx, wire) in feeds.iter_mut() {
                        read(rx, wire, seed);
                    }
                    drive(m, n);
                }
                for (rx, wire) in feeds.iter_mut() {
                    read(rx, wire, seed);
                }
            };
        let want = |m: &RibManager| -> Inventory {
            m.loc_rib
                .iter()
                .map(|r| (r.prefix, (r.peer, r.local_pref())))
                .collect()
        };
        settle(&mut m, &mut feeds);
        if waiter.is_some() && m.selection_convergence_held(DUAL[held]) {
            held_seeds += 1;
            let want: Inventory = want(&m)
                .into_iter()
                .filter(|(p, _)| v6_of(p) != held)
                .collect();
            for (c, (_, wire)) in feeds.iter().enumerate() {
                let got: Inventory = wire
                    .iter()
                    .filter(|(p, _)| v6_of(p) != held)
                    .map(|(p, v)| (*p, *v))
                    .collect();
                if got != want {
                    delayed.push((seed, c, want.len(), got.len()));
                }
            }
            m.expire_selection_deferral();
            settle(&mut m, &mut feeds);
        }
        let want = want(&m);
        for (c, (_, wire)) in feeds.iter().enumerate() {
            assert_eq!(wire.len(), want.len(), "seed {seed} client {c}");
            assert!(*wire == want, "seed {seed} client {c}: rows differ");
            let rows = m.outbound_prefix_limit_rows(peers[c]);
            for (f, name) in ["ipv4_unicast", "ipv6_unicast"].into_iter().enumerate() {
                let row = rows.iter().find(|r| r.family == name).unwrap();
                let n = want.keys().filter(|p| v6_of(p) == f).count() as u64;
                assert_eq!(
                    (row.usage, row.limit, row.blocking),
                    (n, None, false),
                    "seed {seed} client {c}"
                );
            }
        }
        assert!(!m.outbound_limit_recovery_pending(), "seed {seed}");
        assert!(m.outbound_prefix_limits.is_empty(), "seed {seed}");
        assert!(m.dirty_peers.is_empty(), "seed {seed}");
    }
    assert!(paged > 0 && blocked > 0 && held_seeds > 0);
    assert!(
        delayed.is_empty(),
        "the other family's hold kept rows back: {delayed:?}"
    );
}
