//! A per-client-best or route-server-control member replays through the
//! paced lane. A per-client-best slot also follows the runner-up, and an
//! RS-control slot follows the member's RFC 7947 view. Both change without a
//! Loc-RIB write, so every mid-replay change must reach the member as a
//! repair of its current slot.
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};

mod cohort;
mod owed_withdrawal;

use super::*;
use crate::manager::initial_member_replay::PacedFallbackCause;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::manager::tests::update_groups::deny_statement;

const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const RS_ASN: u32 = 65_000;
const ROWS: u16 = 4 * 1024;
// The last source is member 1 itself.
const SOURCES: [Ipv4Addr; 4] = [SOURCE, OTHER, THIRD, Ipv4Addr::new(198, 51, 100, 1)];
const PREFS: [u32; 3] = [300, 200, 100];
const HOT: usize = 24;

/// What the member holds: each prefix's route as delivered.
type Table = BTreeMap<Prefix, String>;

/// The founder's and member's registration profile.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent registration input of the test matrix"
)]
struct Shape {
    pcb: bool,
    rs: bool,
    policy: bool,
    // Member 9 publishes the group before member 1 joins.
    founder: bool,
}

const PCB: Shape = Shape {
    pcb: true,
    rs: false,
    policy: false,
    founder: true,
};
const PCB_RS: Shape = Shape { rs: true, ..PCB };
// A single-best route-server client: one shared winner, its own view.
const RS: Shape = Shape {
    pcb: false,
    ..PCB_RS
};
// The export policy strips the suppression community, so a change of that
// tag alone moves the member's RFC 7947 view without changing the shared row.
const RS_POLICY: Shape = Shape { policy: true, ..RS };
// Member 1 founds the group, then replays its own initial table.
const RS_FOUNDER: Shape = Shape {
    founder: false,
    ..RS_POLICY
};
// The policy denies the preferred path, so the slots come from the second and
// third candidates, and each prefix can keep several denied paths.
const PCB_POLICY: Shape = Shape {
    policy: true,
    ..PCB
};
const PCB_RS_POLICY: Shape = Shape {
    policy: true,
    ..PCB_RS
};
const PCB_FOUNDER: Shape = Shape {
    founder: false,
    ..PCB_RS_POLICY
};
const SHAPES: [Shape; 5] = [PCB, PCB_RS, RS, RS_POLICY, RS_FOUNDER];
const ALL_SHAPES: [Shape; 8] = [
    PCB,
    PCB_RS,
    RS,
    RS_POLICY,
    RS_FOUNDER,
    PCB_POLICY,
    PCB_RS_POLICY,
    PCB_FOUNDER,
];

fn strip_chain() -> PolicyChain {
    // `65001:7` names no route server, so RFC 7947 keeps it.
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(0xfde9_0007);
    statement.modifications.communities_remove.push(asn(1));
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

/// As [`strip_chain`], but it denies every route at preference 250 or above,
/// so a member that takes the best permitted path gets its second choice.
fn denying_chain() -> PolicyChain {
    let mut terms = strip_chain().policies;
    let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_local_pref_ge = Some(250);
    terms[0].policy.entries.insert(0, deny);
    PolicyChain::from_named(terms)
}

fn asn(n: u8) -> u32 {
    64_600 + u32::from(n)
}

/// `0:ASN` suppresses a path toward member 1 when it enforces RFC 7947.
/// OTHER's paths name the founder instead: member 1 receives them, scrubbed
/// of that control community when it enforces RFC 7947.
fn input(prefix: Prefix, source: Ipv4Addr, pref: u32, suppress: bool) -> Route {
    let mut row = route(prefix, source, pref);
    let tags: Vec<u32> = [(suppress, asn(1)), (source == OTHER, asn(9))]
        .into_iter()
        .filter_map(|(tagged, tag)| tagged.then_some(tag))
        .collect();
    if !tags.is_empty() {
        AttrSet::edit(&mut row.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(tags));
        });
    }
    row
}

fn join_pcb(
    manager: &mut RibManager,
    n: u8,
    session_id: u64,
    shape: Shape,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = receiver(n);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id,
        rs_control_asn: shape.rs.then_some(RS_ASN),
    });
    let (out, rx) = mpsc::channel(capacity);
    let mut up = test_peer_up(peer, session_id, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = asn(n);
    *per_client_best = shape.pcb;
    *sendable_families = vec![FAMILY];
    *export_policy = shape.policy.then(|| {
        if shape.pcb {
            denying_chain()
        } else {
            strip_chain()
        }
    });
    manager.handle_update(up);
    rx
}

#[test]
fn control_founder_repairs_pre_policy_tags_or_retires_its_index() {
    for cancel in [false, true] {
        let (mut manager, _tx, _) = fixture(0);
        let rows = (0..ROWS)
            .map(|n| input(prefixes(n)[0], SOURCE, 100, true))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
        drain_route_chunks(&mut manager);
        let mut rx = join_pcb(&mut manager, 1, 1, RS_FOUNDER, 64);
        let prefix = (0..32)
            .find_map(|_| {
                manager.advance_pending_initial_registration();
                (0..ROWS)
                    .map(|n| prefixes(n)[0])
                    .find(|&p| manager.first_group_contains(p))
            })
            .expect("a staged suppression");
        if cancel {
            manager.handle_update(RibUpdate::PeerDown {
                peer: receiver(1),
                session_id: 1,
            });
            settle(&mut manager);
            assert!(manager.grouped_member_of(receiver(1)).is_none());
            assert!(rx.is_empty());
            continue;
        }
        // The policy strips 0:ASN, so this only changes the pre-policy view.
        manager.handle_update(test_routes_received(
            peer_v4(SOURCE),
            vec![input(prefix, SOURCE, 100, false)],
        ));
        drain_route_chunks(&mut manager);
        settle(&mut manager);
        let mut rows = Table::new();
        let mut ends = 0;
        read_into(&mut rx, &mut rows, &mut ends);
        assert_eq!(ends, 1);
        assert_eq!(rows.keys().copied().collect::<Vec<_>>(), [prefix]);
        let gid = manager.grouped_member_of(receiver(1)).unwrap();
        let group = &manager.group_ribs[&gid];
        assert_eq!(group.advertised_count_for(receiver(1)), 1);
        assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
    }
}

/// Count the registration poll too: looking only at the replay pages misses
/// both a synchronous founder and an index built when the first member joins.
async fn control_join_work(
    pages: u16,
    transparent_first: bool,
) -> super::super::policy_work::Build {
    use super::super::policy_work::{Build, snapshot};
    use std::future::{Future, poll_fn};

    let (mut manager, tx, _) = fixture(0);
    let rows = pages * u16::try_from(crate::loc_rib::REGISTRATION_PAGE_SIZE).unwrap();
    let suppressed = |n: u16| n.is_multiple_of(128);
    let input_rows = (0..rows)
        .map(|n| input(prefixes(n)[0], SOURCE, 100, suppressed(n)))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), input_rows));
    drain_route_chunks(&mut manager);
    manager.initial_member_replays.min_routes = Some(1);
    // An unrelated single-best client already uses controls. Member 1
    // will be the first controlled client of the transparent PCB group.
    let _other_group = transparent_first.then(|| {
        let rx = join_pcb(&mut manager, 8, 1, RS, 4096);
        settle(&mut manager);
        rx
    });
    let mut founder = transparent_first.then(|| join_pcb(&mut manager, 9, 1, PCB, 4096));
    if let Some(rx) = &mut founder {
        settle(&mut manager);
        while rx.try_recv().is_ok() {}
        // The control index must also reflect writes after publication.
        manager.handle_update(test_routes_received(
            peer_v4(SOURCE),
            vec![input(prefixes(0)[0], SOURCE, 100, false)],
        ));
        drain_route_chunks(&mut manager);
    }
    let peer = receiver(1);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 1,
        rs_control_asn: Some(RS_ASN),
    });
    let (out, mut rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 1, out);
    let RibUpdate::PeerUp {
        peer_asn,
        per_client_best,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = asn(1);
    *per_client_best = transparent_first;
    *export_policy = (!transparent_first).then(strip_chain);
    tx.try_send(up).unwrap();

    let mut actor = Box::pin(manager.run_actor());
    let mut tx = Some(tx);
    let mut work = Build::default();
    let mut expected: HashSet<_> = (0..rows)
        .filter(|&n| !suppressed(n) || (transparent_first && n == 0))
        .map(|n| prefixes(n)[0])
        .collect();
    let count = expected.len();
    let mut ends = Vec::new();
    let manager = poll_fn(|cx| {
        let before = snapshot();
        let result = actor.as_mut().poll(cx);
        work.record(
            &before,
            snapshot(),
            &[
                "discovery",
                "group_staged_key",
                "pcb_rs_index_keys",
                "rs_member_install",
                "group_build_checkpoints",
            ],
        );
        while let Ok(batch) = rx.try_recv() {
            for row in batch.announce.iter() {
                assert!(ends.is_empty() && expected.remove(&row.prefix));
            }
            ends.extend(batch.end_of_rib);
        }
        if !ends.is_empty() && tx.take().is_some() {
            cx.waker().wake_by_ref();
        }
        result
    })
    .await;
    assert!(expected.is_empty());
    assert_eq!(ends, [FAMILY]);
    let gid = manager.grouped_member_of(peer).unwrap();
    if transparent_first {
        assert_eq!(manager.grouped_member_of(receiver(9)), Some(gid));
    }
    let group = &manager.group_ribs[&gid];
    assert_eq!(group.advertised_count_for(peer), count);
    assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
    work
}

#[tokio::test]
async fn single_best_control_founder_pages_policy_and_index() {
    check_control_join(false).await;
}

#[test]
fn transparent_only_founder_leaves_indexing_to_the_first_control_member() {
    let (mut manager, _tx, _) = fixture(0);
    let rows = (0..ROWS)
        .map(|n| input(prefixes(n)[0], SOURCE, 100, n.is_multiple_of(2)))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(&mut manager);
    let _transparent = join_pcb(&mut manager, 9, 1, PCB, 64);
    settle(&mut manager);
    let gid = manager.grouped_member_of(receiver(9)).unwrap();
    assert_eq!(manager.group_ribs[&gid].rs_index_rows().len(), 0);
    let mut rx = join_pcb(&mut manager, 1, 1, PCB_RS, 64);
    settle(&mut manager);
    let mut rows = Table::new();
    let mut ends = 0;
    read_into(&mut rx, &mut rows, &mut ends);
    assert_eq!(ends, 1);
    assert_eq!(manager.grouped_member_of(receiver(1)), Some(gid));
    assert_eq!(rows.len(), usize::from(ROWS) / 2);
    for n in 0..ROWS {
        assert_eq!(rows.contains_key(&prefixes(n)[0]), !n.is_multiple_of(2));
    }
    assert_eq!(
        manager.group_ribs[&gid].advertised_count_for(receiver(1)),
        rows.len()
    );
}

#[tokio::test]
async fn transparent_pcb_founder_indexes_before_first_control_join() {
    check_control_join(true).await;
}

async fn check_control_join(transparent_first: bool) {
    const PAGE: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;
    let small = control_join_work(8, transparent_first).await;
    let large = control_join_work(32, transparent_first).await;
    eprintln!("8 pages: {:?}; 32 pages: {:?}", small.peak, large.peak);
    for work in [small, large] {
        for stage in [
            "discovery",
            "group_staged_key",
            "pcb_rs_index_keys",
            "rs_member_install",
        ] {
            assert!(
                work.peak.get(stage).copied().unwrap_or(0) <= PAGE,
                "{stage}: {work:?}"
            );
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Change {
    source: usize,
    prefix: Prefix,
    // `None` withdraws the source's path.
    pref: Option<u32>,
    suppress: bool,
}

impl Change {
    fn apply(self, manager: &mut RibManager) {
        let source = SOURCES[self.source];
        // Member 1 sends on its own session.
        let session = u64::from(self.source == 3);
        let mut update = test_session_routes_received(peer_v4(source), session, vec![]);
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        match self.pref {
            Some(pref) => announced.push(input(self.prefix, source, pref, self.suppress)),
            None => withdrawn.push((self.prefix, 0)),
        }
        manager.handle_update(update);
        drain_route_chunks(manager);
    }
}

struct Run {
    manager: RibManager,
    _primary: mpsc::Sender<RibUpdate>,
    founder: mpsc::Receiver<OutboundRouteUpdate>,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: Table,
    markers: usize,
    builds: usize,
}

impl Run {
    /// Members 9 (the founder) and 1 share a published group. Member 1's
    /// replay is paced when `paced`, else one turn.
    fn start(paced: bool, shape: Shape) -> Self {
        let (mut manager, primary, _) = fixture(0);
        register_test_peer(&mut manager, peer_v4(THIRD), 0);
        for (i, source) in SOURCES[..3].iter().copied().enumerate() {
            // Every third preferred path is suppressed toward member 1.
            let rows = (0..ROWS)
                .map(|n| input(prefixes(n)[0], source, PREFS[i], i == 0 && n % 3 == 0))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(source), rows));
            drain_route_chunks(&mut manager);
        }
        let mut founder = if shape.founder {
            join_pcb(&mut manager, 9, 1, shape, 1 << 16)
        } else {
            mpsc::channel(1).1
        };
        settle(&mut manager);
        while founder.try_recv().is_ok() {}
        let gid = manager.grouped_member_of(receiver(9));
        manager.initial_member_replays.min_routes = Some(if paced { 1 } else { usize::MAX });
        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        if !paced {
            manager.first_group_build_min_routes = usize::MAX;
        }
        let rx = join_pcb(&mut manager, 1, 1, shape, 64);
        if !shape.founder && paced {
            assert!(manager.first_group_build.is_some());
            settle(&mut manager);
        }
        assert_eq!(manager.is_initial_member_replay(receiver(1)), paced);
        assert_eq!(gid.is_some(), shape.founder);
        Self {
            manager,
            _primary: primary,
            founder,
            rx,
            table: Table::new(),
            markers: 0,
            builds,
        }
    }

    fn read(&mut self) {
        read_into(&mut self.rx, &mut self.table, &mut self.markers);
        while self.founder.try_recv().is_ok() {}
    }

    fn turn(&mut self) {
        self.read();
        self.manager.wake_initial_member_replay();
        self.manager.advance_pending_initial_registration();
        self.read();
    }

    fn replaying(&self) -> bool {
        self.manager.is_initial_member_replay(receiver(1))
    }

    /// Drive the replay, landing `per_turn` changes between its turns once
    /// pages have been admitted. Changes pick hot keys the member already
    /// holds, so they land behind the cursor. Returns the applied changes.
    fn churn(&mut self, seed: u64, per_turn: usize, limit: usize) -> Vec<Change> {
        let mut rng = seed;
        let mut next = move |bound: usize| {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(rng >> 33).unwrap() % bound
        };
        let mut applied = Vec::new();
        let mut hot = Vec::new();
        for _ in 0..10_000 {
            if !self.replaying() && self.manager.pending_initial_registrations.is_empty() {
                break;
            }
            self.turn();
            if hot.len() < HOT {
                hot.extend(self.table.keys().copied().take(HOT - hot.len()));
                continue;
            }
            if applied.len() >= limit {
                continue;
            }
            for _ in 0..per_turn {
                // A third re-announce the preferred path with only its
                // suppression tag drawn again.
                let tag_only = next(3) == 0;
                let source = if tag_only { 0 } else { next(SOURCES.len()) };
                let change = Change {
                    source,
                    prefix: hot[next(HOT)],
                    // The member's own path wins when present.
                    pref: (tag_only || next(4) != 0).then(|| {
                        if tag_only {
                            PREFS[0]
                        } else if source == 3 {
                            400
                        } else {
                            50 + 50 * u32::try_from(next(6)).unwrap()
                        }
                    }),
                    suppress: next(2) == 0,
                };
                change.apply(&mut self.manager);
                applied.push(change);
            }
        }
        assert!(!self.replaying(), "replay did not finish");
        self.read();
        applied
    }

    /// The paced run keeps its writer and table: no fallback resync and one marker.
    fn assert_paced(&self) {
        // The replay pages read group rows, so each must be a Loc-RIB key.
        let gid = self.manager.grouped_member_of(receiver(1)).unwrap();
        for row in self.manager.group_ribs[&gid].table.iter() {
            assert!(self.manager.loc_rib.get(&row.prefix).is_some(), "{row:?}");
        }
        assert_eq!(self.markers, 1);
        assert!(!self.manager.dirty_peers.contains(&receiver(1)));
        assert_eq!(
            self.manager.adj_rib_out_commit_stats.resync_builds,
            self.builds
        );
    }
}

fn read_into(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, table: &mut Table, markers: &mut usize) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        for (prefix, _) in update.unicast_withdrawals() {
            table.remove(prefix);
        }
        for row in update
            .announce
            .iter()
            .filter(|row| update.announce_source_exclusion != Some(row.peer))
        {
            table.insert(
                row.prefix,
                format!("{:?}", (row.peer, row.next_hop, &*row.attributes)),
            );
        }
        *markers += update.end_of_rib.len();
    }
}

fn settle(manager: &mut RibManager) {
    for _ in 0..100_000 {
        if manager.pending_initial_registrations.is_empty() && manager.first_group_build.is_none() {
            return;
        }
        manager.advance_pending_initial_registration();
    }
    panic!("registration did not settle");
}

/// The one-turn join of the same input, then the same changes in order.
fn reference(shape: Shape, changes: &[Change]) -> Table {
    let mut run = Run::start(false, shape);
    settle(&mut run.manager);
    run.read();
    assert_eq!(run.markers, 1);
    for change in changes {
        change.apply(&mut run.manager);
        run.read();
    }
    run.table
}

// Exact table against the synchronous join: the member takes the winner
// (runner-up substitution, or no slot for a single-best member), the
// runner-up changes under the member's own winner (no Loc-RIB write), tags
// move the RS view to fallback rows or suppress the slot, and RFC 7947
// scrubs the control communities. Behind a stripping policy, a tag-only
// change moves the RS view with no change to the shared row.
#[test]
fn per_client_best_paced_replay_matches_the_one_turn_join_under_churn() {
    // Enough pages for the changes to land between them.
    crate::loc_rib::TEST_PAGE_ROWS.set(512);
    for shape in ALL_SHAPES {
        for seed in [1, 7, 42] {
            let mut paced = Run::start(true, shape);
            let changes = paced.churn(seed, 4, 160);
            assert!(changes.len() >= 32, "too few mid-replay changes");
            paced.assert_paced();
            assert_eq!(
                paced.table,
                reference(shape, &changes),
                "{shape:?} seed={seed}: paced replay differs from the one-turn join"
            );
        }
    }
}

// Churn on admitted keys between every replay turn, never pausing, must not
// hold End-of-RIB back: each page drains at most one page of repairs, and the
// page that drains the last one completes in its own turn.
#[test]
fn per_client_best_replay_completes_under_unbroken_churn() {
    for shape in ALL_SHAPES {
        let mut paced = Run::start(true, shape);
        let mut turns = 0;
        let changes = {
            let mut applied = Vec::new();
            let mut hot = Vec::new();
            let mut n = 0_usize;
            while paced.replaying() {
                turns += 1;
                assert!(turns < 512, "{shape:?}: churn held the replay open");
                paced.turn();
                if hot.len() < HOT {
                    hot.extend(paced.table.keys().copied().take(HOT - hot.len()));
                    continue;
                }
                // 16 changes to distinct admitted keys after every turn.
                for _ in 0..16 {
                    n += 1;
                    let change = Change {
                        source: n % 3,
                        prefix: hot[n % HOT],
                        pref: Some(PREFS[n % 3] + u32::try_from(n % 7).unwrap()),
                        suppress: false,
                    };
                    change.apply(&mut paced.manager);
                    applied.push(change);
                }
            }
            paced.read();
            applied
        };
        paced.assert_paced();
        assert_eq!(paced.table, reference(shape, &changes), "{shape:?}");
    }
}

// A source departure pages its candidate removals through ordinary group
// stages. The runner-up's source leaving writes no Loc-RIB row where the
// preferred path stays, but changes every lane and fallback list.
#[test]
fn per_client_best_replay_keeps_its_pages_through_a_runner_up_departure() {
    for shape in ALL_SHAPES {
        let mut paced = Run::start(true, shape);
        while paced.table.len() < 1024 {
            paced.turn();
        }
        assert!(paced.replaying());
        paced.manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(OTHER),
            session_id: 0,
        });
        drain_source_departure(&mut paced.manager);
        drain_route_chunks(&mut paced.manager);
        paced.churn(0, 0, 0);
        paced.assert_paced();

        let mut synchronous = Run::start(false, shape);
        settle(&mut synchronous.manager);
        synchronous.read();
        synchronous.manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(OTHER),
            session_id: 0,
        });
        drain_source_departure(&mut synchronous.manager);
        drain_route_chunks(&mut synchronous.manager);
        synchronous.read();
        // The departure's later pages wait for the writer to release earlier ones.
        for _ in 0..64 {
            synchronous.manager.resync_dirty_peers_bounded();
            drain_unicast_release(&mut synchronous.manager);
            synchronous.read();
        }
        assert_eq!(paced.table, synchronous.table, "{shape:?}");
    }
}

// A flap mid-replay retires the old session's job. The next session enrolls
// afresh and receives its whole table and one marker.
#[test]
fn per_client_best_flap_mid_replay_restarts_with_the_new_session() {
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        let mut paced = Run::start(true, shape);
        while paced.table.len() < 1024 {
            paced.turn();
        }
        paced.manager.handle_update(RibUpdate::PeerDown {
            peer: receiver(1),
            session_id: 1,
        });
        paced.rx = join_pcb(&mut paced.manager, 1, 2, shape, 64);
        paced.table.clear();
        paced.markers = 0;
        paced.churn(0, 0, 0);
        assert_eq!(paced.markers, 1);
        assert_eq!(paced.table, reference(shape, &[]), "{shape:?}");
    }
}

// Adding an export policy regroups the member. The replay recovers from its
// changed group instead of finishing against the old table.
#[test]
fn per_client_best_regroup_mid_replay_owes_one_marker_for_the_new_group() {
    fn regroup(run: &mut Run) {
        let old = run.manager.grouped_member_of(receiver(1));
        let (reply, mut result) = oneshot::channel();
        run.manager
            .handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: receiver(1),
                export_policy: Some(community_chain(TAG)),
                reply,
            });
        assert!(matches!(result.try_recv(), Ok(Ok(()))));
        assert_ne!(run.manager.grouped_member_of(receiver(1)), old);
        for _ in 0..64 {
            run.manager.resync_dirty_peers_bounded();
            run.read();
        }
    }

    for shape in [PCB, RS, PCB_POLICY] {
        let mut paced = Run::start(true, shape);
        while paced.table.len() < 1024 {
            paced.turn();
        }
        regroup(&mut paced);
        assert!(!paced.replaying(), "the regroup retired the replay");
        assert_eq!(paced.markers, 1);
        let mut synchronous = Run::start(false, shape);
        settle(&mut synchronous.manager);
        synchronous.read();
        regroup(&mut synchronous);
        // RFC 7947 scrubs the policy's community, which names the RS ASN.
        let tagged = paced
            .table
            .values()
            .filter(|row| row.contains(&TAG.to_string()))
            .count();
        assert_eq!(tagged, if shape.rs { 0 } else { paced.table.len() });
        assert_eq!(paced.table, synchronous.table, "{shape:?}");
    }
}

// The member's slot changes behind the cursor while its writer is held. The
// listing reads the admission proof and must refuse until the repair is sent.
#[test]
fn per_client_best_listing_refuses_while_a_slot_repair_is_unsent() {
    use crate::update::{RoutePageError, RouteQueryScope};

    fn listing(manager: &mut RibManager) -> Result<Vec<Route>, RoutePageError> {
        let (reply, mut response) = oneshot::channel();
        let scope = RouteQueryScope::Advertised { peer: receiver(1) };
        manager.handle_query_routes_page_versioned(scope, None, None, None, 10_000, reply);
        response.try_recv().unwrap().map(|page| page.routes)
    }

    for shape in [PCB_RS, RS] {
        let mut paced = Run::start(true, shape);
        let first = loop {
            paced.manager.advance_pending_initial_registration();
            if let Ok(page) = paced.rx.try_recv() {
                break page;
            }
        };
        let held = first.announce[0].clone();
        listing(&mut paced.manager).expect("a clean partial replay lists its pages");
        // Member 1 takes the winner: its slot becomes the runner-up, or
        // nothing for a single-best member.
        Change {
            source: 3,
            prefix: held.prefix,
            pref: Some(400),
            suppress: false,
        }
        .apply(&mut paced.manager);
        assert!(
            paced
                .manager
                .initial_member_replay_changes_pending(receiver(1))
        );
        assert!(matches!(
            listing(&mut paced.manager),
            Err(RoutePageError::ResyncInProgress)
        ));
        drop(first);
        read_into(&mut paced.rx, &mut paced.table, &mut paced.markers);
        paced.churn(0, 0, 0);
        paced.assert_paced();
        let listed = listing(&mut paced.manager).expect("the repaired view lists");
        if shape.pcb {
            // The member's own winner substitutes the runner-up, the slot it held.
            let row = &paced.table[&held.prefix];
            assert!(row.starts_with(&format!("({:?}", held.peer)), "{row}");
        } else {
            assert!(!paced.table.contains_key(&held.prefix));
            assert!(listed.iter().all(|row| row.prefix != held.prefix));
        }
    }
}

// Distinct changes faster than a page drains overflow the member's repairs.
// The replay rewinds into a paced reconcile of the current table, keeps its
// writer, builds no whole-table resync and still sends one marker.
#[test]
fn per_client_best_churn_above_the_repair_limit_reconciles_in_pages() {
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        let mut paced = Run::start(true, shape);
        while paced.table.len() < 1024 {
            paced.turn();
        }
        // OTHER takes the win on every key and announces 1,000 new ones: more
        // distinct changes than the member's repair log holds.
        let changes: Vec<_> = (0..ROWS + 1000)
            .map(|n| Change {
                source: 1,
                prefix: prefixes(n)[0],
                pref: Some(350),
                suppress: false,
            })
            .collect();
        paced.manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            changes
                .iter()
                .map(|change| input(change.prefix, OTHER, 350, false))
                .collect(),
        ));
        drain_route_chunks(&mut paced.manager);
        paced.turn();
        assert!(paced.replaying(), "overflow retired the replay");
        assert!(!paced.manager.dirty_peers.contains(&receiver(1)));
        for _ in 0..1024 {
            if !paced.replaying() {
                break;
            }
            paced.turn();
        }
        assert!(!paced.replaying(), "the reconcile did not finish");
        paced.read();
        crate::manager::tests::assert_paced_fallbacks(
            &paced.manager.metrics,
            &[("initial_replay", "scan_repair_limit", 1.0)],
        );
        paced.assert_paced();
        assert_eq!(paced.table, reference(shape, &changes), "{shape:?}");
    }
}

// A reconcile that has passed every key sees a change to one key's runner-up
// (per-client best) or fallback row (route-server control), with no new
// Loc-RIB best. The member's slot moved, so that key must still be repaired.
#[test]
fn a_reconcile_repairs_a_slot_that_moves_without_a_best_change() {
    let change = |source, n: u16, pref| Change {
        source,
        prefix: prefixes(n)[0],
        pref: Some(pref),
        suppress: false,
    };
    for shape in [PCB, PCB_RS] {
        let (setup, moved) = if shape.rs {
            // The preferred path is suppressed toward member 1, whose RS view
            // falls back to OTHER's row.
            (vec![], change(1, 3, 250))
        } else {
            // Member 1's own path wins, so its slot is the runner-up.
            (vec![change(3, 1, 400)], change(0, 1, 250))
        };
        let mut paced = Run::start(true, shape);
        for setup in &setup {
            setup.apply(&mut paced.manager);
        }
        while paced.table.len() < 1024 {
            paced.turn();
        }
        let (reply, _result) = oneshot::channel();
        paced.manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: receiver(1),
            reply,
            done: None,
        });
        for _ in 0..1024 {
            if paced.manager.initial_member_replay_sweeping(receiver(1)) || !paced.replaying() {
                break;
            }
            paced.turn();
        }
        assert!(
            paced.manager.initial_member_replay_sweeping(receiver(1)),
            "{shape:?}: the reconcile did not reach its sweep"
        );
        let best = |manager: &RibManager| {
            manager
                .loc_rib
                .get(&moved.prefix)
                .map(|route| (route.peer, route.local_pref()))
        };
        let before = best(&paced.manager);
        moved.apply(&mut paced.manager);
        assert_eq!(best(&paced.manager), before, "{shape:?}: the best moved");
        for _ in 0..1024 {
            if !paced.replaying() {
                break;
            }
            paced.turn();
        }
        assert!(
            !paced.replaying(),
            "{shape:?}: the reconcile did not finish"
        );
        paced.read();
        paced.assert_paced();
        let mut changes = setup;
        changes.push(moved);
        assert_eq!(paced.table, reference(shape, &changes), "{shape:?}");
    }
}

// An outbound prefix limit applied mid-replay checks the routes admitted so
// far. The later pages then meet it at commit, the last gate before the
// wire, as any later growth of the member's table would.
#[test]
fn outbound_prefix_limit_applied_mid_replay_caps_the_later_pages() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    const LIMIT: u32 = 2_000;
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        let mut paced = Run::start(true, shape);
        while paced.table.len() < 1024 {
            paced.turn();
        }
        assert!(paced.replaying());
        let full = reference(shape, &[]).len();
        assert!(full > LIMIT as usize, "{shape:?}: {full}");
        prepare(
            &mut paced.manager,
            1,
            limit_config(&[(receiver(1), Some(LIMIT), None)], &[]),
        )
        .expect("the admitted pages fit the limit");
        apply(&mut paced.manager, 1, true).expect("applied mid-replay");
        paced.churn(0, 0, 0);
        assert_eq!(paced.markers, 1, "{shape:?}");
        assert_eq!(paced.table.len(), LIMIT as usize, "{shape:?}");
    }
}

// Prepare counts only the pages a replaying session was sent so far. When the
// rest of its table takes it past the new limit before Apply, the persisted
// edit must not fail: the session takes the limit and blocks, like one that
// registered after Prepare.
#[test]
fn outbound_prefix_limit_prepared_mid_replay_does_not_reject_the_full_table() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    const LIMIT: u32 = 2_000;
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        let mut paced = Run::start(true, shape);
        while paced.table.len() < 1024 {
            paced.turn();
        }
        assert!(paced.replaying());
        prepare(
            &mut paced.manager,
            1,
            limit_config(&[(receiver(1), Some(LIMIT), None)], &[]),
        )
        .expect("the admitted pages fit the limit");
        paced.churn(0, 0, 0);
        assert_eq!(paced.markers, 1, "{shape:?}");
        let sent = paced.table.len();
        assert!(sent > LIMIT as usize, "{shape:?}: {sent}");
        apply(&mut paced.manager, 1, true).expect("the full table must not fail the edit");
        let row = paced
            .manager
            .outbound_prefix_limit_rows(receiver(1))
            .swap_remove(0);
        assert_eq!(
            (row.usage, row.limit, row.blocking),
            (sent as u64, Some(LIMIT), true),
            "{shape:?}"
        );
    }
}

fn apply_limit(m: &mut RibManager, peer: PeerId, txn: u64, lim: Option<u32>) -> Result<(), String> {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    prepare(m, txn, limit_config(&[(peer, lim, None)], &[])).map_err(|e| format!("{e:?}"))?;
    apply(m, txn, true)
}

fn limit_row(m: &RibManager, peer: PeerId) -> crate::update::OutboundPrefixLimitFamilyState {
    m.outbound_prefix_limit_rows(peer)
        .into_iter()
        .find(|r| r.family == "ipv4_unicast")
        .unwrap()
}

#[test]
fn outbound_limit_transitions_mid_initial_replay() {
    #[derive(Clone, Copy, Debug)]
    enum Edit {
        Refused,
        Lowered,
        Raised,
        RaisedAboveTable,
        Removed,
    }
    let peer = receiver(1);
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        let full = reference(shape, &[]);
        for edit in [
            Edit::Refused,
            Edit::Lowered,
            Edit::Raised,
            Edit::RaisedAboveTable,
            Edit::Removed,
        ] {
            let mut paced = Run::start(true, shape);
            // Behind the first page, before the lowest limit below.
            while paced.table.is_empty() {
                paced.turn();
            }
            assert!((513..1_200).contains(&paced.table.len()), "{shape:?}");
            assert!(paced.replaying(), "{shape:?} {edit:?}");
            match edit {
                Edit::Refused => {
                    assert!(apply_limit(&mut paced.manager, peer, 1, Some(512)).is_err());
                    paced.churn(0, 0, 0);
                    let r = limit_row(&paced.manager, peer);
                    assert_eq!((paced.markers, r.limit, r.blocking), (1, None, false));
                    assert_eq!(paced.table, full, "{shape:?} {edit:?}");
                }
                Edit::Lowered => {
                    apply_limit(&mut paced.manager, peer, 1, Some(2_000)).unwrap();
                    assert!(apply_limit(&mut paced.manager, peer, 2, Some(512)).is_err());
                    apply_limit(&mut paced.manager, peer, 3, Some(1_500)).unwrap();
                    paced.churn(0, 0, 0);
                    let r = limit_row(&paced.manager, peer);
                    assert_eq!(
                        (
                            paced.markers,
                            paced.table.len(),
                            r.usage,
                            r.limit,
                            r.blocking
                        ),
                        (1, 1_500, 1_500, Some(1_500), true),
                        "{shape:?} {edit:?}"
                    );
                }
                Edit::Raised | Edit::RaisedAboveTable | Edit::Removed => {
                    apply_limit(&mut paced.manager, peer, 1, Some(1_200)).unwrap();
                    while paced.replaying() && !paced.manager.outbound_blocking(peer, FAMILY.0) {
                        paced.turn();
                    }
                    assert!(paced.replaying(), "{shape:?} {edit:?}");
                    let next = match edit {
                        Edit::Raised => Some(1_800),
                        Edit::RaisedAboveTable => Some(5_000),
                        _ => None,
                    };
                    apply_limit(&mut paced.manager, peer, 2, next).unwrap();
                    assert!(paced.manager.outbound_limit_recovery_pending());
                    assert!(!paced.manager.drain_outbound_limit_recovery());
                    assert_eq!(paced.markers, 0);
                    paced.churn(0, 0, 0);
                    // An earlier page withheld routes that now fit, so the
                    // recovery still has to send them.
                    if matches!(edit, Edit::RaisedAboveTable) {
                        assert!(paced.table.len() < full.len(), "{shape:?}");
                        assert!(paced.manager.drain_outbound_limit_recovery());
                        paced.read();
                    }
                    // The pages sent what the raised or removed limit withheld.
                    assert!(!paced.manager.outbound_limit_recovery_pending());
                    let r = limit_row(&paced.manager, peer);
                    assert_eq!(paced.markers, 1, "{shape:?} {edit:?}");
                    if let Some(lim) = next {
                        let held = full.len().min(lim as usize);
                        assert_eq!(
                            (paced.table.len(), r.usage, r.limit, r.blocking),
                            (held, held as u64, Some(lim), held < full.len())
                        );
                    } else {
                        assert_eq!((r.limit, r.blocking), (None, false));
                        assert_eq!(paced.table, full, "{shape:?} {edit:?}");
                    }
                }
            }
        }
    }
}

/// A page withholds routes of member 1's table. The maximum is then raised.
fn raised_between_pages(shape: Shape, limit: usize) -> Run {
    let peer = receiver(1);
    let mut paced = Run::start(true, shape);
    while paced.table.is_empty() {
        paced.turn();
    }
    assert!(paced.table.len() < 1_200);
    apply_limit(&mut paced.manager, peer, 1, Some(1_200)).unwrap();
    while paced.replaying() && !paced.manager.outbound_blocking(peer, FAMILY.0) {
        paced.turn();
    }
    assert!(paced.replaying());
    let raised = Some(u32::try_from(limit).unwrap());
    apply_limit(&mut paced.manager, peer, 2, raised).unwrap();
    assert!(!paced.manager.drain_outbound_limit_recovery());
    paced
}

/// The preferred path of `prefix` changes, and no control tag hides it.
fn change_preferred(manager: &mut RibManager, prefix: Prefix) {
    let change = Change {
        source: 0,
        prefix,
        pref: Some(400),
        suppress: false,
    };
    change.apply(manager);
}

/// The maximum is raised to the size of the table between two pages. A later
/// page sends what an earlier one withheld, because the routes changed or the
/// pages started over. Nothing is withheld at the end, so the blocking episode
/// ends. The client then holds every route its group has for it, so the recovery
/// does not send the table again.
#[test]
fn a_raise_to_the_table_size_between_pages_ends_the_episode() {
    let peer = receiver(1);
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        let full = reference(shape, &[]);
        for starts_over in [false, true] {
            let mut paced = raised_between_pages(shape, full.len());
            if starts_over {
                let cause = PacedFallbackCause::ScanRepairLimit;
                assert!(paced.manager.recover_initial_member_replay(peer, cause));
            } else {
                for &prefix in full.keys().filter(|key| !paced.table.contains_key(key)) {
                    change_preferred(&mut paced.manager, prefix);
                }
            }
            paced.churn(0, 0, 0);
            let case = format!("{shape:?}, starts over: {starts_over}");
            assert_eq!(paced.table.len(), full.len(), "{case}");
            assert!(!paced.manager.outbound_limit_recovery_pending(), "{case}");
            assert!(!limit_row(&paced.manager, peer).blocking, "{case}");
        }
    }
}

/// The pages of a resync fill a raised maximum and withhold the rest. Then the
/// withheld routes go away, except `left` of them: their sources withdraw them,
/// or with `refused` they change and the client's export check refuses them.
/// With `refill`, one sent route also goes away and a change sends one withheld
/// route in its place. No recovery stays queued, and the blocking episode ends
/// only if the client holds every route that it can be sent.
#[test]
fn withheld_routes_that_leave_between_pages_end_the_episode() {
    let peer = receiver(1);
    for (case, shape) in (0..16).map(|n| (n, [PCB_RS, RS][n / 8])) {
        let (refused, refill, left) = (case & 4 != 0, case & 2 != 0, case & 1);
        let case = format!("{shape:?}, refused {refused}, refill {refill}, {left} left");
        let full = reference(shape, &[]);
        let limit = 1_800;
        let mut paced = raised_between_pages(shape, limit);
        while paced.table.len() < limit {
            paced.turn();
        }
        assert!(paced.replaying(), "{case}");
        let mut withheld = full.keys().filter(|key| !paced.table.contains_key(key));
        let sent_now = refill.then(|| *withheld.next().unwrap());
        let sent = refill.then(|| *paced.table.keys().next().unwrap());
        let gone: Vec<Prefix> = withheld.skip(left).copied().chain(sent).collect();
        if refused {
            let encoder = MockExactExportEncoder::accepting(1);
            encoder.set_profile(1, gone.iter().map(|&key| ExactExportKey::Unicast(key, 0)));
            paced.manager.peer_export_encoders.insert(peer, encoder);
        }
        for prefix in gone {
            if refused {
                change_preferred(&mut paced.manager, prefix);
                continue;
            }
            for source in 0..3 {
                let change = Change {
                    source,
                    prefix,
                    pref: None,
                    suppress: false,
                };
                change.apply(&mut paced.manager);
            }
        }
        if let Some(prefix) = sent_now {
            change_preferred(&mut paced.manager, prefix);
        }
        paced.churn(0, 0, 0);
        assert_eq!(paced.table.len(), limit, "{case}");
        while paced.manager.drain_outbound_limit_recovery() {}
        paced.read();
        assert_eq!(paced.table.len(), limit, "{case}");
        assert!(!paced.manager.outbound_limit_recovery_pending(), "{case}");
        assert_eq!(
            limit_row(&paced.manager, peer).blocking,
            left != 0,
            "{case}"
        );
    }
}

fn operator_replay(
    m: &mut RibManager,
    peer: PeerId,
    session_id: u64,
) -> (
    Result<(), crate::RibCommandError>,
    Arc<rustbgpd_bmp::BmpReplay>,
) {
    let (token, _done) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(60));
    let (reply, mut rx) = oneshot::channel();
    m.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id,
        families: vec![FAMILY],
        replay: Arc::clone(&token),
        reply,
    });
    (rx.try_recv().unwrap(), token)
}

fn start_delayed_recovery_replay(peer: PeerId) -> Run {
    let mut paced = raised_between_pages(RS, 1_800);
    let (res, token) = operator_replay(&mut paced.manager, peer, 1);
    assert!(res.is_err() && !token.is_valid());
    paced
}

#[test]
fn delayed_recovery_and_operator_replay_across_initial_replay_outcomes() {
    #[derive(Clone, Copy, Debug)]
    enum Outcome {
        Finished,
        Canceled,
        Fallback,
        Replaced,
    }
    let peer = receiver(1);
    for outcome in [
        Outcome::Finished,
        Outcome::Canceled,
        Outcome::Fallback,
        Outcome::Replaced,
    ] {
        let mut paced = start_delayed_recovery_replay(peer);
        match outcome {
            Outcome::Finished => {
                paced.churn(0, 0, 0);
                // The pages filled the raised limit.
                assert!(!paced.manager.outbound_limit_recovery_pending());
                assert_eq!((paced.table.len(), paced.markers), (1_800, 1));
                assert!(operator_replay(&mut paced.manager, peer, 1).0.is_ok());
            }
            Outcome::Canceled => {
                paced.manager.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: 1,
                });
                assert!(!paced.replaying() && !paced.manager.outbound_limit_recovery_pending());
                assert!(!paced.manager.drain_outbound_limit_recovery());
                let (res, token) = operator_replay(&mut paced.manager, peer, 1);
                assert!(res.is_err() && !token.is_valid());
            }
            Outcome::Fallback => {
                paced.manager.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 1,
                    slow: true,
                });
                assert!(
                    !paced.replaying()
                        && paced.manager.adj_rib_out_commit_stats.resync_builds > paced.builds
                );
                for _ in 0..8 {
                    paced.manager.resync_dirty_peers_bounded();
                    paced.manager.drain_outbound_limit_recovery();
                    paced.read();
                }
                let r = limit_row(&paced.manager, peer);
                assert!(!paced.manager.outbound_limit_recovery_pending());
                assert_eq!(
                    (paced.table.len(), paced.markers, r.usage, r.blocking),
                    (1_800, 1, 1_800, true)
                );
                assert!(operator_replay(&mut paced.manager, peer, 1).0.is_ok());
            }
            Outcome::Replaced => {
                let (new_tx, mut new_rx) = mpsc::channel(4096);
                let mut up = crate::manager::tests::lifecycle::test_peer_up(peer, 2, new_tx);
                if let RibUpdate::PeerUp {
                    supersedes,
                    sendable_families,
                    ..
                } = &mut up
                {
                    *supersedes = std::num::NonZeroU64::new(1);
                    *sendable_families = vec![FAMILY];
                }
                paced.manager.handle_update(up);
                settle(&mut paced.manager);
                let (mut new_table, mut new_markers) = (Table::new(), 0);
                read_into(&mut new_rx, &mut new_table, &mut new_markers);
                paced.read();
                let r = limit_row(&paced.manager, peer);
                assert!(!paced.manager.outbound_limit_recovery_pending());
                assert_eq!(
                    (
                        paced.markers,
                        new_markers,
                        new_table.len(),
                        r.usage,
                        r.blocking
                    ),
                    (0, 1, 1_800, 1_800, true)
                );
                assert!(operator_replay(&mut paced.manager, peer, 2).0.is_ok());
            }
        }
    }
}

// A ROUTE-REFRESH at a partial page waits for the initial marker, then
// answers with the member's whole current table.
#[tokio::test(start_paused = true)]
async fn per_client_best_route_refresh_mid_replay_follows_the_initial_marker() {
    for shape in [PCB_RS, RS, PCB_RS_POLICY] {
        refresh_mid_replay(shape).await;
    }
}

async fn refresh_mid_replay(shape: Shape) {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let expected = reference(shape, &[]);
    let mut paced = Run::start(true, shape);
    let first = loop {
        paced.manager.advance_pending_initial_registration();
        if let Ok(page) = paced.rx.try_recv() {
            break page;
        }
    };
    paced.manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: receiver(1),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
        queued: Arc::default(),
    });
    let mut table = Table::new();
    let mut markers = 0;
    let (tx, mut pages) = mpsc::channel(1);
    tx.try_send(first).unwrap();
    read_into(&mut pages, &mut table, &mut markers);
    let Run {
        manager,
        _primary: primary,
        founder,
        mut rx,
        ..
    } = paced;
    let actor = tokio::spawn(manager.run_actor());
    tokio::time::timeout(Duration::from_secs(15), async {
        while markers == 0 {
            let page = rx.recv().await.unwrap();
            assert!(
                page.refresh_markers.is_empty(),
                "refresh overtook initial EoR"
            );
            tx.try_send(page).unwrap();
            read_into(&mut pages, &mut table, &mut markers);
        }
        assert_eq!(table, expected, "initial pages before the marker");
        let mut refreshed = BTreeSet::new();
        let mut began = false;
        loop {
            let page = rx.recv().await.unwrap();
            began |= page.refresh_markers.contains(&(FAMILY.0, FAMILY.1, BoRR));
            assert!(began, "refresh rows before BoRR");
            refreshed.extend(page.announce.iter().map(|row| row.prefix));
            if page.refresh_markers.contains(&(FAMILY.0, FAMILY.1, EoRR)) {
                break;
            }
        }
        assert_eq!(refreshed, expected.keys().copied().collect());
    })
    .await
    .expect("initial replay and requested refresh");
    drop((primary, founder));
    let _ = actor.await.unwrap();
}

/// Member 1 joins in one turn and falls behind, missing a seeded set of
/// changes; the resync tick then runs its resync while more changes land
/// between turns. `one_turn` takes the synchronous resync, the reference.
/// Returns the member's table, its End-of-RIB count, its export-policy
/// permits and denials, and the whole-table resyncs and reconciles the
/// resync took.
fn lagged_resync(
    shape: Shape,
    one_turn: bool,
    seed: u64,
) -> (Table, usize, (u64, u64), usize, usize) {
    let mut run = Run::start(false, shape);
    settle(&mut run.manager);
    run.read();
    assert_eq!(run.markers, 1);
    run.manager.initial_member_replays.min_routes = Some(1);
    run.manager.initial_member_replays.resync_in_one_turn = one_turn;
    let hot: Vec<Prefix> = run.table.keys().copied().step_by(31).take(HOT).collect();
    let mut rng = seed;
    let mut next = move |bound: usize| {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(rng >> 33).unwrap() % bound
    };
    let change = |next: &mut dyn FnMut(usize) -> usize| {
        let source = next(SOURCES.len());
        Change {
            source,
            prefix: hot[next(HOT)],
            pref: (next(4) != 0).then(|| {
                if source == 3 {
                    400
                } else {
                    50 + 50 * u32::try_from(next(6)).unwrap()
                }
            }),
            suppress: next(2) == 0,
        }
    };
    assert!(run.manager.mark_outbound_dirty(receiver(1)));
    for _ in 0..48 {
        change(&mut next).apply(&mut run.manager);
    }
    run.read();
    let builds = run.manager.adj_rib_out_commit_stats.resync_builds;
    let reconciles = || {
        crate::manager::slice_timing::group_work()
            .get("grouped_resync_reconciles")
            .copied()
            .unwrap_or(0)
    };
    let enrolled = reconciles();
    run.manager.resync_dirty_peers_bounded();
    run.read();
    assert_eq!(run.replaying(), !one_turn, "{shape:?}");
    for _ in 0..64 {
        change(&mut next).apply(&mut run.manager);
        run.turn();
    }
    for _ in 0..10_000 {
        if !run.replaying() && !run.manager.dirty_peers.contains(&receiver(1)) {
            break;
        }
        run.turn();
        run.manager.resync_dirty_peers_bounded();
    }
    assert!(!run.replaying(), "{shape:?}: the resync never completed");
    run.read();
    let policy = run
        .manager
        .export_policy_counters
        .get(&receiver(1))
        .map(crate::update::ExportPolicyCounters::snapshot)
        .map_or((0, 0), |stats| {
            (
                stats.export_policy_routes_permitted,
                stats.export_policy_routes_denied,
            )
        });
    (
        run.table,
        run.markers,
        policy,
        run.manager.adj_rib_out_commit_stats.resync_builds - builds,
        reconciles() - enrolled,
    )
}

// The paced resync of a member that fell behind ends with the table the
// synchronous resync of the same input gives, for every shape and seed:
// runner-up substitution, the member's own RFC 7947 view and the control
// scrub included. It builds no whole table and sends no End-of-RIB.
#[test]
fn grouped_resync_reconcile_matches_the_synchronous_resync() {
    const PLAIN: Shape = Shape { rs: false, ..RS };
    for shape in SHAPES.into_iter().chain([PLAIN]) {
        for seed in [1, 7, 42] {
            let (paced, markers, policy, builds, reconciles) = lagged_resync(shape, false, seed);
            let (reference, reference_markers, reference_policy, reference_builds, _) =
                lagged_resync(shape, true, seed);
            assert_eq!(
                paced, reference,
                "{shape:?} seed={seed}: the reconciled table differs from the synchronous resync"
            );
            assert_eq!(
                policy, reference_policy,
                "{shape:?} seed={seed}: export-policy counters"
            );
            assert_eq!(
                (markers, reference_markers),
                (1, 1),
                "{shape:?} seed={seed}"
            );
            assert_eq!(
                (builds, reconciles),
                (0, 1),
                "{shape:?} seed={seed}: whole-table resyncs and reconciles"
            );
            assert_eq!(reference_builds, 1, "{shape:?} seed={seed}");
        }
    }
}

// A reload that removes a client's export policy reaches its session first:
// the session reports it to the RIB before the command that moves the client
// arrives. A resync or route refresh between the two still sends the table of
// the client's current group, whose policy denies routes, and counts them.
#[test]
fn a_resync_counts_the_denials_of_the_group_the_client_is_still_in() {
    let run = |rs: bool, reported: bool, refresh: bool, one_turn: bool| {
        let mut run = Run::start(
            false,
            Shape {
                rs,
                policy: true,
                ..PCB
            },
        );
        settle(&mut run.manager);
        run.read();
        run.manager.initial_member_replays.min_routes = Some(1);
        run.manager.initial_member_replays.resync_in_one_turn = one_turn;
        let peer = receiver(1);
        if reported {
            run.manager
                .handle_update(RibUpdate::SetPeerSessionExportPolicy {
                    peer,
                    session_id: run.manager.outbound_session_ids[&peer],
                    export_policy: None,
                });
        }
        let before = run.manager.export_policy_counters[&peer].snapshot();
        if refresh {
            let (reply, mut accepted) = oneshot::channel();
            run.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            });
            accepted.try_recv().unwrap().unwrap();
        } else {
            assert!(run.manager.mark_outbound_dirty(peer));
        }
        run.manager.resync_dirty_peers_bounded();
        for _ in 0..1_000 {
            if !run.replaying() && !run.manager.dirty_peers.contains(&peer) {
                break;
            }
            run.turn();
            run.manager.resync_dirty_peers_bounded();
        }
        assert!(!run.replaying() && !run.manager.dirty_peers.contains(&peer));
        run.read();
        let after = run.manager.export_policy_counters[&peer].snapshot();
        let rejected = crate::manager::tests::retained_policy_rejection_keys(&run.manager, peer);
        (
            run.table,
            rejected,
            after.export_policy_routes_permitted - before.export_policy_routes_permitted,
            after.export_policy_routes_denied - before.export_policy_routes_denied,
        )
    };
    for (rs, refresh) in [(false, false), (false, true), (true, false), (true, true)] {
        let reference = run(rs, false, refresh, true);
        assert!(reference.2 > 0 && reference.3 > 0, "rs={rs}: {reference:?}");
        for reported in [false, true] {
            assert!(
                run(rs, reported, refresh, false) == reference,
                "rs={rs} refresh={refresh} reported={reported}: table, rejected routes or counters"
            );
        }
    }
}

// A change that lands while the sessions drain reaches a member whose resend
// the close stopped, through its own view of the group: the member is left
// with no route that a member without a resend would have lost.
#[test]
fn changes_after_the_close_leave_no_route_that_the_member_lost() {
    const PLAIN: Shape = Shape { rs: false, ..RS };
    let run = |shape: Shape, turns: usize, seed: u64, one_turn: bool| {
        let mut run = Run::start(false, shape);
        settle(&mut run.manager);
        run.read();
        run.manager.initial_member_replays.min_routes = Some(1);
        run.manager.initial_member_replays.resync_in_one_turn = one_turn;
        let hot: Vec<Prefix> = run.table.keys().copied().step_by(31).take(8).collect();
        let mut rng = seed;
        let mut next = move |bound: usize| {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(rng >> 33).unwrap() % bound
        };
        let mut change = |manager: &mut RibManager| {
            let source = next(SOURCES.len());
            let pref = 50 + 50 * u32::try_from(next(6)).unwrap();
            Change {
                source,
                prefix: hot[next(8)],
                pref: (next(6) == 0).then_some(if source == 3 { 400 } else { pref }),
                suppress: next(2) == 0,
            }
            .apply(manager);
        };
        let (reply, mut accepted) = oneshot::channel();
        run.manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: receiver(1),
            reply,
            done: None,
        });
        accepted.try_recv().unwrap().unwrap();
        for _ in 0..turns {
            change(&mut run.manager);
            run.turn();
        }
        assert_eq!(run.replaying(), !one_turn, "{shape:?} turns={turns}");
        let (reply, mut ack) = oneshot::channel();
        run.manager.handle_update(RibUpdate::BeginClose { reply });
        ack.try_recv().unwrap();
        for _ in 0..96 {
            change(&mut run.manager);
            run.turn();
        }
        let lost = hot.iter().any(|key| !run.table.contains_key(key));
        assert!(lost || !one_turn, "{shape:?} turns={turns}: no route left");
        run.table.into_keys().collect::<BTreeSet<_>>()
    };
    for shape in SHAPES.into_iter().chain([PLAIN]) {
        for (turns, seed) in [(0, 1), (2, 7), (4, 42)] {
            let stopped = run(shape, turns, seed, false);
            let reference = run(shape, turns, seed, true);
            let kept: Vec<_> = stopped.difference(&reference).collect();
            assert!(
                kept.is_empty(),
                "{shape:?} turns={turns} seed={seed}: {kept:?}"
            );
        }
    }
}

/// The close arrives `turns` turns into a resend to member 1, or without one.
fn close_after(run: &mut Run, turns: Option<usize>, one_turn: bool) {
    run.manager.initial_member_replays.min_routes = Some(1);
    run.manager.initial_member_replays.resync_in_one_turn = one_turn;
    if let Some(turns) = turns {
        let (reply, mut accepted) = oneshot::channel();
        run.manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: receiver(1),
            reply,
            done: None,
        });
        accepted.try_recv().unwrap().unwrap();
        for _ in 0..turns {
            run.turn();
        }
    }
    assert_eq!(run.replaying(), turns.is_some() && !one_turn);
    let (reply, mut ack) = oneshot::channel();
    run.manager.handle_update(RibUpdate::BeginClose { reply });
    ack.try_recv().unwrap();
}

/// SOURCE restarts and sends every other row again.
fn half_returns(run: &mut Run) {
    run.manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: peer_v4(SOURCE),
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![FAMILY],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    while run.manager.source_departure.is_some() {
        run.manager.poll_source_departure_turn();
        run.read();
    }
    drain_route_chunks(&mut run.manager);
    register_test_peer(&mut run.manager, peer_v4(SOURCE), 2);
    let rows = (0..ROWS)
        .step_by(2)
        .map(|n| input(prefixes(n)[0], SOURCE, PREFS[0], n % 3 == 0))
        .collect();
    run.manager
        .handle_update(test_session_routes_received(peer_v4(SOURCE), 2, rows));
    drain_route_chunks(&mut run.manager);
    settle(&mut run.manager);
    run.read();
}

// A source that leaves while the sessions drain departs in pages, through the
// same view as a member without a resend: the routes the member holds, its
// admission proof and, at the end, its count agree.
#[test]
fn a_source_that_leaves_after_the_close_leaves_no_route_behind() {
    const PLAIN: Shape = Shape { rs: false, ..RS };
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Leaves {
        Down,
        EndOfRib,
        // The writer takes nothing until the source has left.
        Unread,
    }
    fn check(run: &mut Run, what: &str, settled: bool) {
        run.read();
        let peer = receiver(1);
        let Some(proof) = run.manager.pending_group_admitted.get(&peer) else {
            return;
        };
        let proof: BTreeSet<Prefix> = proof
            .iter_with_checkpoint(|_| ())
            .filter_map(|key| match key {
                crate::update::ExactExportKey::Unicast(prefix, _) => Some(prefix),
                _ => None,
            })
            .collect();
        let held: BTreeSet<Prefix> = run.table.keys().copied().collect();
        assert_eq!(proof.len(), held.len(), "{what}: proof and wire");
        assert!(proof == held, "{what}: proof and wire keys");
        // Between pages, the group is ahead of its members.
        if !settled {
            return;
        }
        let lens = run.manager.grouped_advertised_unicast_lens(peer).unwrap();
        assert_eq!(lens[0] + lens[1], held.len(), "{what}: counts");
    }
    let run = |shape: Shape, turns: usize, leaves: Leaves, one_turn: bool| {
        let what = format!("{shape:?} turns={turns} {leaves:?} one_turn={one_turn}");
        let mut run = Run::start(false, shape);
        settle(&mut run.manager);
        run.read();
        // Only SOURCE has the first half.
        for source in [OTHER, THIRD] {
            let mut update = test_session_routes_received(peer_v4(source), 0, vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            withdrawn.extend((0..ROWS / 2).map(|n| (prefixes(n)[0], 0)));
            run.manager.handle_update(update);
            drain_route_chunks(&mut run.manager);
            settle(&mut run.manager);
            run.read();
        }
        if leaves == Leaves::EndOfRib {
            half_returns(&mut run);
        }
        close_after(&mut run, Some(turns), one_turn);
        run.manager.handle_update(if leaves == Leaves::EndOfRib {
            RibUpdate::EndOfRib {
                peer: peer_v4(SOURCE),
                session_id: 2,
                afi: FAMILY.0,
                safi: FAMILY.1,
            }
        } else {
            RibUpdate::PeerDown {
                peer: peer_v4(SOURCE),
                session_id: 0,
            }
        });
        let mut pages = 0;
        while run.manager.source_departure.is_some() {
            pages += 1_usize;
            run.manager.poll_source_departure_turn();
            if leaves != Leaves::Unread && (pages < 64 || pages.is_multiple_of(64)) {
                check(&mut run, &what, false);
            }
        }
        drain_route_chunks(&mut run.manager);
        for _ in 0..64 {
            run.turn();
            run.manager.resync_dirty_peers_bounded();
        }
        check(&mut run, &what, true);
        assert!(
            leaves == Leaves::EndOfRib || pages > 8,
            "{what}: {pages} pages"
        );
        run.table
    };
    // After a full writer missed a change, the close repairs withdrawals only:
    // the member can keep the older attributes of a route it still has.
    for shape in [PLAIN, PCB_RS] {
        for leaves in [Leaves::Down, Leaves::EndOfRib, Leaves::Unread] {
            let [stopped, reference] =
                [false, true].map(|one_turn| run(shape, 2, leaves, one_turn));
            if leaves == Leaves::Unread {
                assert!(stopped.keys().eq(reference.keys()), "{shape:?} {leaves:?}");
            } else {
                assert!(stopped == reference, "{shape:?} {leaves:?}");
            }
        }
    }
}

// Routes leave after the close while the writer is full, and it reads again
// before its session ends. Without an earlier resend, the missed change is what
// starts one, and the close has already stopped it.
#[test]
fn withdrawals_a_full_writer_missed_after_the_close_are_sent_when_it_reads() {
    const PLAIN: Shape = Shape { rs: false, ..RS };
    let run = |shape: Shape, turns: Option<usize>, one_turn: bool| {
        let mut run = Run::start(false, shape);
        settle(&mut run.manager);
        run.read();
        close_after(&mut run, turns, one_turn);
        let leaving: Vec<Prefix> = run.table.keys().copied().step_by(8).take(100).collect();
        for &prefix in &leaving {
            for source in 0..3 {
                Change {
                    source,
                    prefix,
                    pref: None,
                    suppress: false,
                }
                .apply(&mut run.manager);
            }
        }
        assert!(run.manager.outbound_channel_full(receiver(1)));
        for _ in 0..64 {
            run.turn();
            run.manager.resync_dirty_peers_bounded();
        }
        assert!(!run.manager.initial_member_replays.runnable());
        leaving
            .iter()
            .filter(|key| run.table.contains_key(key))
            .count()
    };
    for shape in SHAPES.into_iter().chain([PLAIN]) {
        for turns in [None, Some(0), Some(3)] {
            let kept = [false, true].map(|one_turn| run(shape, turns, one_turn));
            assert_eq!(kept, [0, 0], "{shape:?} turns={turns:?}");
        }
    }
}

/// A page fills the last slot of a one-slot writer, so a route that changes
/// every turn keeps its replay open while the change goes on. The
/// session's writer of 4,096 slots cannot stay that full: each page waits
/// until the previous one, and so all that was queued ahead of it, is taken.
/// Here it has one free slot until the first page takes it, and its reader
/// takes one message a turn.
#[test]
fn a_full_writer_drains_ahead_of_the_marker_under_steady_changes() {
    const SLOTS: usize = 4096;
    let (mut manager, _primary, _) = fixture(0);
    let row = |n| input(prefixes(n)[0], SOURCE, 300, false);
    let rows = (0..ROWS).map(row).collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(&mut manager);
    manager.initial_member_replays.min_routes = Some(1);
    let mut founder = join_pcb(&mut manager, 9, 1, RS, 512);
    settle(&mut manager);
    let mut rx = join_pcb(&mut manager, 1, 1, RS, SLOTS);
    let peer = receiver(1);
    assert!(manager.is_initial_member_replay(peer));
    let writer = manager.outbound_peers[&peer].clone();
    let hot = prefixes(0)[0];
    let (mut paged, mut taken) = (false, 0);
    for turn in 0..u32::try_from(3 * SLOTS).unwrap() {
        Change {
            source: 0,
            prefix: hot,
            pref: Some(400 + turn),
            suppress: false,
        }
        .apply(&mut manager);
        while !paged && writer.capacity() > 1 {
            writer.try_send(OutboundRouteUpdate::default()).unwrap();
        }
        let free = writer.capacity();
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        if writer.capacity() < free {
            assert!(!paged || free == SLOTS, "a page behind {free} free slots");
            paged = true;
        }
        while founder.try_recv().is_ok() {}
        if let Ok(update) = rx.try_recv() {
            taken += 1;
            if !update.end_of_rib.is_empty() {
                assert!(paged, "End-of-RIB ahead of the first page");
                assert!(!manager.is_initial_member_replay(peer));
                return;
            }
        }
    }
    panic!("no End-of-RIB in {taken} messages");
}

// A direct row that a replay's change already sent settles that key's queued
// repair, so the replay neither resends it nor holds it behind End-of-RIB.
#[test]
fn a_direct_row_settles_its_queued_repair() {
    let mut run = Run::start(true, PCB);
    while run.table.is_empty() {
        run.turn();
    }
    assert!(run.replaying());
    let peer = receiver(1);
    let key = *run.table.keys().next().expect("the member has a row");
    Change {
        source: 0,
        prefix: key,
        pref: Some(400),
        suppress: false,
    }
    .apply(&mut run.manager);
    assert!(
        run.manager.initial_member_replay_changes_pending(peer),
        "the change did not queue a repair"
    );
    let update = OutboundRouteUpdate {
        withdraw: vec![(key, 0)],
        ..OutboundRouteUpdate::default()
    };
    run.manager.settle_direct_rows(peer, &update);
    assert!(
        !run.manager.initial_member_replay_changes_pending(peer),
        "the direct row left its repair queued"
    );
}
