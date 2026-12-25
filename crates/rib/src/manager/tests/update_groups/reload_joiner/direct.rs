//! Reloads driven one manager call at a time, for states a whole actor run
//! cannot place exactly: several joiners that finish and then miss a change,
//! members that change state more than once, a deferred refresh, limits and
//! the build's fallbacks. Session events reach the manager directly here, so
//! none of these cases replaces or ends a session mid-build.

mod handback;

use super::*;
use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
use std::num::NonZeroU32;

type Rx = oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>;

/// `ready` members with the whole table, then `joiners` that hold the replay
/// page that brings each to `near` rows.
fn setup(ready: usize, joiners: usize, near: usize) -> (RibManager, Vec<Feed>, Case) {
    let case = case(ready, &[], Quiet);
    let (mut manager, mut feeds) = fleet(&case.table, ready, None);
    for n in 0..joiners {
        let feed = join(&mut manager, &case, n, near);
        feeds.push(feed);
    }
    (manager, feeds, case)
}

fn counts(manager: &RibManager) -> [usize; 2] {
    [manager.adj_rib_out_commit_stats.resync_builds, work()[1]]
}

fn since(manager: &RibManager, before: [usize; 2]) -> [usize; 2] {
    let now = counts(manager);
    [now[0] - before[0], now[1] - before[1]]
}

/// The peer manager's session policies and batch. Returns the reply and the
/// counts before the call, which is the commit turn of a batch it does not
/// page.
fn accept(manager: &mut RibManager, feeds: &[Feed], policy: &PolicyChain) -> (Rx, [usize; 2]) {
    let targets: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    for &peer in &targets {
        manager.handle_update(RibUpdate::SetPeerSessionExportPolicy {
            peer,
            session_id: 0,
            export_policy: Some(policy.clone()),
        });
    }
    let before = counts(manager);
    let (reply, rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&targets, policy),
        reply,
    });
    run_held_reload(manager);
    (rx, before)
}

/// Page the build to its reply. Returns the members handed back, and the
/// whole-table resyncs and built rows of the turn that replied.
fn commit(
    manager: &mut RibManager,
    (rx, before): &mut (Rx, [usize; 2]),
) -> (Vec<PeerId>, [usize; 2]) {
    let mut before = *before;
    for _ in 0..512 {
        if let Ok(back) = rx.try_recv() {
            return (back.unwrap(), since(manager, before));
        }
        before = counts(manager);
        assert!(manager.first_group_build.is_some(), "no build and no reply");
        manager.advance_first_group_build();
    }
    panic!("no reply");
}

fn at(feeds: &mut [Feed], peer: PeerId) -> &mut Feed {
    feeds.iter_mut().find(|f| f.peer == peer).unwrap()
}

/// Serve replays until `peer` leaves the replay map.
fn finish_replay(manager: &mut RibManager, feeds: &mut [Feed], peer: PeerId) {
    for _ in 0..4096 {
        if !manager.is_initial_member_replay(peer) {
            at(feeds, peer).read();
            return;
        }
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        at(feeds, peer).read();
    }
    panic!("replay of {peer} did not end");
}

/// `peer`'s writer is full and it misses a change of row `a` and a
/// withdrawal of row `b`, then the resync tick moves it into a reconcile.
fn miss_and_reconcile(manager: &mut RibManager, feeds: &mut [Feed], peer: PeerId, a: u32, b: u32) {
    at(feeds, peer).full = true;
    for n in 0..8 {
        let route = make_route_with_lp(row(2), OVERLAP_SOURCE, 101 - n % 2);
        churn_fixture_source(manager, vec![route], vec![]);
        feeds.iter_mut().for_each(Feed::read);
    }
    churn_fixture_source(
        manager,
        vec![make_route_with_lp(row(a), OVERLAP_SOURCE, 150)],
        vec![Prefix::V4(row(b))],
    );
    feeds.iter_mut().for_each(Feed::read);
    assert!(manager.dirty_peers.contains(&peer), "dirty");
    at(feeds, peer).full = false;
    at(feeds, peer).read();
    manager.resync_dirty_peers_bounded();
    assert!(manager.is_initial_member_replay(peer), "reconciling");
}

fn settle(manager: &mut RibManager, feeds: &mut [Feed]) {
    for _ in 0..4096 {
        for f in feeds.iter_mut() {
            f.held = None;
            f.full = false;
            f.read();
        }
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        if !manager.dirty_peers.is_empty() {
            manager.resync_dirty_peers_bounded();
        }
        if manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
    }
    feeds.iter_mut().for_each(Feed::read);
}

/// Each member handed back gets its own command, as the peer manager sends.
async fn apply_back(
    manager: &mut RibManager,
    feeds: &mut [Feed],
    back: &[PeerId],
    policy: &PolicyChain,
) {
    for &peer in back {
        let (reply, done) = oneshot::channel();
        manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
            replacements: batch_replacements(&[peer], policy),
            cost: None,
            reply,
        });
        settle(manager, feeds);
        let outcome = done.await.unwrap().unwrap();
        assert_eq!(outcome.applied + outcome.skipped.len(), 1, "{peer}");
        assert_eq!(outcome.pending, Vec::<PeerId>::new());
    }
    settle(manager, feeds);
}

fn expected(case: &Case, tag: u32, changed: &[(u32, u32)], gone: &[u32]) -> Wire {
    let mut wire = case.table.wire(tag, None);
    for &(i, lp) in changed {
        wire.get_mut(&Prefix::V4(row(i))).unwrap().3 = lp;
    }
    for &i in gone {
        wire.remove(&Prefix::V4(row(i)));
    }
    wire
}

/// Exact routes, and one End-of-RIB for each joiner and none for the others.
fn exact(feeds: &[Feed], want: &Wire, joiners: &[PeerId]) {
    for f in feeds {
        assert_eq!(f.wire, *want, "{}", f.peer);
        let marker = usize::from(joiners.contains(&f.peer));
        assert_eq!(f.sent[2], marker, "End-of-RIB {}", f.peer);
    }
}

/// K joiners finish their replays during the build, each misses one change
/// behind a full writer, and the writers drain before the commit and before
/// the next resync tick. The commit hands all K back and resyncs none of
/// them in its turn.
#[tokio::test(start_paused = true)]
async fn joiners_that_finish_then_miss_a_change_are_handed_back() {
    for k in [1, 4, 8] {
        let (mut manager, mut feeds, case) = setup(8, k, 1);
        let joiners: Vec<_> = (0..k).map(joiner).collect();
        let mut reply = accept(&mut manager, &feeds, &case.table.policies[1]);
        let paged = manager.accepted_reload_build();
        if paged {
            manager.advance_first_group_build();
            for f in &mut feeds {
                f.held = None;
            }
            for &peer in &joiners {
                finish_replay(&mut manager, &mut feeds, peer);
            }
            for &peer in &joiners {
                at(&mut feeds, peer).full = true;
            }
            for n in 0..9 {
                let route = make_route_with_lp(row(2), OVERLAP_SOURCE, 101 - n % 2);
                churn_fixture_source(&mut manager, vec![route], vec![]);
                feeds.iter_mut().for_each(Feed::read);
            }
            assert!(joiners.iter().all(|p| manager.dirty_peers.contains(p)));
            for f in &mut feeds {
                f.full = false;
                f.read();
            }
        }
        let (back, turn) = commit(&mut manager, &mut reply);
        assert_eq!(
            turn,
            [0, 0],
            "k={k}: resyncs and built rows in the commit turn"
        );
        assert!(paged, "k={k}");
        assert_eq!(back, joiners, "k={k}");
        apply_back(&mut manager, &mut feeds, &back, &case.table.policies[1]).await;
        exact(&feeds, &expected(&case, NEW, &[(2, 101)], &[]), &joiners);
    }
}

/// A ready member, the exemplar and a joiner each miss changes and reconcile
/// twice before the commit. All three finish clean and take the shared delta.
#[tokio::test(start_paused = true)]
async fn members_that_change_state_twice() {
    for who in ["ready", "exemplar", "joiner"] {
        let (mut manager, mut feeds, case) = setup(4, 1, ROWS as usize / 4 * 3);
        let j = joiner(0);
        let peer = match who {
            "ready" => feeds[2].peer,
            "exemplar" => feeds[0].peer,
            _ => j,
        };
        let mut reply = accept(&mut manager, &feeds, &case.table.policies[1]);
        assert!(manager.accepted_reload_build(), "{who}");
        manager.advance_first_group_build();
        manager.advance_first_group_build();
        if who == "joiner" {
            at(&mut feeds, j).held = None;
            finish_replay(&mut manager, &mut feeds, j);
        }
        miss_and_reconcile(&mut manager, &mut feeds, peer, 5, ROWS - 3);
        manager.advance_first_group_build();
        finish_replay(&mut manager, &mut feeds, peer);
        // It misses again, in rows the first reconcile already passed.
        miss_and_reconcile(&mut manager, &mut feeds, peer, 6, ROWS - 4);
        manager.advance_first_group_build();
        finish_replay(&mut manager, &mut feeds, peer);
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(manager.accepted_reload_build());
        let changed = [(5, 150), (6, 150)];
        let gone = [ROWS - 3, ROWS - 4];
        assert_eq!(
            at(&mut feeds, peer).wire,
            expected(&case, OLD, &changed, &gone)
        );
        let mid = at(&mut feeds, peer).sent;
        let (back, turn) = commit(&mut manager, &mut reply);
        assert_eq!(turn, [0, 0], "{who}");
        at(&mut feeds, peer).read();
        let delta = at(&mut feeds, peer).sent[0] - mid[0];
        let expected_back = if who == "joiner" { vec![] } else { vec![j] };
        assert_eq!(back, expected_back, "{who}");
        assert_eq!(delta, 1, "{who}");
        apply_back(&mut manager, &mut feeds, &back, &case.table.policies[1]).await;
        exact(&feeds, &expected(&case, NEW, &changed, &gone), &[j]);
    }
}

/// A refresh the joiner asked for before acceptance waits behind its replay.
/// The replay ends during the build, and the refresh is answered before or
/// after the commit. Only a pending answer keeps it on the handback path.
#[tokio::test(start_paused = true)]
async fn a_refresh_deferred_behind_the_joiners_replay() {
    for answered in ["before commit", "after commit"] {
        let (mut manager, mut feeds, case) = setup(4, 1, ROWS as usize / 4 * 3);
        let j = joiner(0);
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer: j,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::default(),
        });
        assert!(manager.pending_refresh.contains_key(&j));
        let mut reply = accept(&mut manager, &feeds, &case.table.policies[1]);
        assert!(manager.accepted_reload_build(), "{answered}");
        manager.advance_first_group_build();
        at(&mut feeds, j).held = None;
        finish_replay(&mut manager, &mut feeds, j);
        if answered == "before commit" {
            manager.resync_dirty_peers_bounded();
            at(&mut feeds, j).read();
            assert!(!manager.pending_refresh.contains_key(&j));
        }
        let (back, turn) = commit(&mut manager, &mut reply);
        assert_eq!(turn, [0, 0]);
        let deferred = if answered == "before commit" {
            vec![]
        } else {
            vec![j]
        };
        assert_eq!(back, deferred);
        apply_back(&mut manager, &mut feeds, &back, &case.table.policies[1]).await;
        assert!(!manager.pending_refresh.contains_key(&j), "{answered}");
        for f in &feeds {
            assert_eq!(
                f.wire,
                expected(&case, NEW, &[], &[]),
                "{answered} {}",
                f.peer
            );
        }
    }
}

fn limit(manager: &mut RibManager, peers: &[PeerId]) {
    let mut limits = crate::update::OutboundPrefixLimitConfig::default();
    for peer in peers {
        limits.neighbors.insert(
            peer.endpoint().unwrap(),
            crate::update::OutboundPrefixLimitPair {
                ipv4: NonZeroU32::new(4 * ROWS),
                ipv6: None,
            },
        );
    }
    super::super::super::outbound_prefix_limits::prepare(manager, 1, limits).unwrap();
    super::super::super::outbound_prefix_limits::apply(manager, 1, true).unwrap();
    assert!(
        peers
            .iter()
            .all(|p| manager.outbound_prefix_limits.contains_key(p))
    );
}

/// A joiner that gets a limit mid-replay, and finishes its replay mid-build,
/// is handed back. A limit on another member does not exclude the joiner.
#[tokio::test(start_paused = true)]
async fn limited_and_replaying_members_are_handed_back() {
    for limited_ready in [false, true] {
        let (mut manager, mut feeds, case) = setup(4, 1, ROWS as usize / 4 * 3);
        let j = joiner(0);
        let limited = if limited_ready { feeds[1].peer } else { j };
        limit(&mut manager, &[limited]);
        assert!(manager.is_initial_member_replay(j));
        let mut reply = accept(&mut manager, &feeds, &case.table.policies[1]);
        assert!(manager.accepted_reload_build(), "{limited_ready}");
        manager.advance_first_group_build();
        at(&mut feeds, j).held = None;
        finish_replay(&mut manager, &mut feeds, j);
        let (back, turn) = commit(&mut manager, &mut reply);
        let want = vec![limited];
        assert_eq!((back.clone(), turn), (want, [0, 0]), "{limited_ready}");
        apply_back(&mut manager, &mut feeds, &back, &case.table.policies[1]).await;
        exact(&feeds, &expected(&case, NEW, &[], &[]), &[j]);
    }
}

/// The build retires to its fallback commit on a repair-log overflow and on
/// lag. The fallback commit hands the joiner back, whether it is still
/// replaying or its replay has ended. A second reload after it pages its
/// build again.
#[tokio::test(start_paused = true)]
async fn fallback_commits_hand_the_joiner_back() {
    for cause in ["scan_repair_limit", "lag"] {
        for ended in [false, true] {
            let (mut manager, mut feeds, case) = setup(8, 1, ROWS as usize / 4 * 3);
            let j = joiner(0);
            let mut reply = accept(&mut manager, &feeds, &case.table.policies[1]);
            assert!(manager.accepted_reload_build());
            manager.advance_first_group_build();
            if ended {
                at(&mut feeds, j).held = None;
                finish_replay(&mut manager, &mut feeds, j);
            }
            let mut want = expected(&case, NEW, &[], &[]);
            if cause == "lag" {
                let gid = manager.first_group_build.as_ref().unwrap().gid;
                manager
                    .loc_rib
                    .set_policy_discovery_rewinds(gid, BEHIND_TURNS_BEFORE_SEAL);
            } else {
                let rows = ROWS..ROWS + 8192;
                let source = peer_v4(OVERLAP_SOURCE);
                let routes = rows.map(|index| {
                    let value = (source, 0, source.addr(), 100, vec![]);
                    want.insert(Prefix::V4(row(index)), value);
                    make_route_with_lp(row(index), OVERLAP_SOURCE, 100)
                });
                churn_fixture_source(&mut manager, routes.collect(), vec![]);
                feeds.iter_mut().for_each(Feed::read);
            }
            let (back, _) = commit(&mut manager, &mut reply);
            let name = format!("{cause}/reload_build");
            assert_eq!(metrics(&manager.metrics).get(&name), Some(&1.0), "{cause}");
            let expected_back: &[PeerId] = if cause == "scan_repair_limit" && ended {
                &[]
            } else {
                &[j]
            };
            assert_eq!(back, expected_back, "{cause} ended={ended}");
            apply_back(&mut manager, &mut feeds, &back, &case.table.policies[1]).await;
            exact(&feeds, &want, &[j]);

            let pages = crate::manager::first_group_build::authoritative_reload_build_pages();
            let mut reply = accept(&mut manager, &feeds, &case.table.policies[0]);
            assert!(manager.accepted_reload_build(), "{cause}: second reload");
            let (back, turn) = commit(&mut manager, &mut reply);
            let now = crate::manager::first_group_build::authoritative_reload_build_pages();
            assert!(now > pages && back.is_empty() && turn == [0, 0]);
            settle(&mut manager, &mut feeds);
            for (key, value) in &mut want {
                if *key == Prefix::V4(row(0)) {
                    value.4 = vec![OLD];
                }
            }
            for f in &feeds {
                assert_eq!(f.wire, want, "{cause} second reload {}", f.peer);
            }
        }
    }
}

/// A full writer can lose its place in the cohort scan without ever being
/// marked dirty. A reconcile already running at acceptance stays excluded.
#[tokio::test(start_paused = true)]
async fn clean_cohort_eviction_before_acceptance_still_hands_back() {
    let (mut m, mut feeds, case) = setup(2, 2, 1);
    let (slow, fast) = (joiner(0), joiner(1));
    m.initial_member_replays.cohort_log_pages = Some(2);
    assert!(m.rides_cohort_scan(slow));
    at(&mut feeds, fast).held = None;
    finish_replay(&mut m, &mut feeds, fast);
    assert!(!m.rides_cohort_scan(slow));
    assert!(m.is_initial_member_replay(slow));
    assert!(m.resync_reconcile_since(slow).is_none());
    crate::manager::tests::assert_paced_fallbacks(
        &m.metrics,
        &[("initial_replay", "cohort_lag", 1.0)],
    );

    let target = &case.table.policies[1];
    let mut reply = accept(&mut m, &feeds, target);
    assert!(m.accepted_reload_build());
    m.advance_first_group_build();
    at(&mut feeds, slow).held = None;
    finish_replay(&mut m, &mut feeds, slow);
    let (back, turn) = commit(&mut m, &mut reply);
    assert_eq!((back.as_slice(), turn), (&[slow][..], [0, 0]));
    assert!(at(&mut feeds, slow).rx.is_empty());
    apply_back(&mut m, &mut feeds, &back, target).await;
    exact(&feeds, &case.table.wire(NEW, None), &[slow, fast]);
}

/// Finish OLD, then change just one part of the registration, or lose
/// delivery capacity. No shared delta may escape on either writer.
#[tokio::test(start_paused = true)]
async fn completed_join_requires_the_original_registration() {
    for change in ["session", "writer", "closed", "full"] {
        let (mut m, mut feeds, case) = setup(2, 1, 1);
        let j = joiner(0);
        let old = m.grouped_member_of(j);
        let mut reply = accept(&mut m, &feeds, &case.table.policies[1]);
        m.advance_first_group_build();
        at(&mut feeds, j).held = None;
        finish_replay(&mut m, &mut feeds, j);
        let (writer, mut rx) = mpsc::channel(8);
        let original = m.outbound_peers[&j].clone();
        let _permits = match change {
            "session" => {
                m.outbound_session_ids.insert(j, 1);
                None
            }
            "writer" => {
                m.outbound_peers.insert(j, writer);
                None
            }
            "closed" => {
                at(&mut feeds, j).rx.close();
                None
            }
            "full" => Some(original.try_reserve_many(8).unwrap()),
            _ => unreachable!(),
        };
        let (back, turn) = commit(&mut m, &mut reply);
        assert_eq!((back, turn), (vec![j], [0, 0]));
        assert_eq!(m.grouped_member_of(j), old);
        assert!(rx.try_recv().is_err());
        assert!(at(&mut feeds, j).rx.is_empty());
    }
}

/// Miss a change and make room again before the resync tick. A completed
/// join cannot stand in for the last original ready member.
#[tokio::test(start_paused = true)]
async fn completed_join_needs_an_anchor_even_before_the_resync_tick() {
    for ready in [1, 2] {
        let (mut m, mut feeds, case) = setup(ready, 1, 1);
        let (first, j) = (feeds[0].peer, joiner(0));
        let target = &case.table.policies[1];
        let mut reply = accept(&mut m, &feeds, target);
        m.advance_first_group_build();
        at(&mut feeds, j).held = None;
        finish_replay(&mut m, &mut feeds, j);

        let tx = m.outbound_peers[&first].clone();
        let full = tx.try_reserve_many(tx.max_capacity()).unwrap();
        churn_fixture_source(&mut m, vec![], vec![Prefix::V4(row(5))]);
        drop(full);
        feeds.iter_mut().for_each(Feed::read);
        assert!(m.dirty_peers.contains(&first));
        assert!(!m.is_initial_member_replay(first));
        let (back, turn) = commit(&mut m, &mut reply);
        assert_eq!(turn, [0, 0]);
        let fallback = metrics(&m.metrics).contains_key("source_changed/reload_build");
        assert_eq!(fallback, ready == 1);
        let expected_back = if ready == 1 {
            vec![first, j]
        } else {
            vec![first]
        };
        assert_eq!(back, expected_back);
        apply_back(&mut m, &mut feeds, &back, target).await;
        exact(&feeds, &expected(&case, NEW, &[], &[5]), &[j]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_recovered_writer_was_not_ready_at_acceptance() {
    let (mut m, mut feeds, case) = setup(1, 1, 1);
    let (first, j) = (feeds[0].peer, joiner(0));
    let tx = m.outbound_peers[&first].clone();
    let full = tx.try_reserve_many(tx.max_capacity()).unwrap();
    churn_fixture_source(&mut m, vec![], vec![Prefix::V4(row(5))]);
    drop(full);
    assert!(m.dirty_peers.contains(&first));
    let target = &case.table.policies[1];
    let mut reply = accept(&mut m, &feeds, target);
    assert!(m.accepted_reload_build());
    m.advance_first_group_build();
    m.resync_dirty_peers_bounded();
    assert!(m.is_initial_member_replay(first));
    at(&mut feeds, j).held = None;
    finish_replay(&mut m, &mut feeds, first);
    finish_replay(&mut m, &mut feeds, j);
    let (back, _) = commit(&mut m, &mut reply);
    assert!(back.contains(&j));
    apply_back(&mut m, &mut feeds, &back, target).await;
    exact(&feeds, &expected(&case, NEW, &[], &[5]), &[j]);
}

#[tokio::test(start_paused = true)]
async fn an_original_member_must_reserve_the_delta() {
    for ready in [1, 2] {
        let (mut m, mut feeds, case) = setup(ready, 1, 1);
        let (first, j) = (feeds[0].peer, joiner(0));
        let target = &case.table.policies[1];
        let mut reply = accept(&mut m, &feeds, target);
        m.advance_first_group_build();
        at(&mut feeds, j).held = None;
        finish_replay(&mut m, &mut feeds, j);
        let tx = m.outbound_peers[&first].clone();
        let full = tx.try_reserve_many(tx.max_capacity()).unwrap();
        let (back, turn) = commit(&mut m, &mut reply);
        drop(full);
        assert_eq!(turn, [0, 0]);
        assert_eq!(back.first(), Some(&first));
        assert_eq!(back.contains(&j), ready == 1);
        assert_eq!(at(&mut feeds, j).rx.is_empty(), ready == 1);
        let receipt = m.authoritative_transition_receipts.last().unwrap();
        assert_eq!(receipt.emits_attempted, ready + 1);
        assert_eq!(receipt.emits_succeeded, if ready == 1 { 0 } else { 2 });
        assert_eq!(receipt.emits_degraded, if ready == 1 { 2 } else { 1 });
        let counts = metrics(&m.metrics);
        assert_eq!(
            counts.get("writer_unavailable/authoritative_cohort"),
            Some(&1.0)
        );
        assert_eq!(
            counts.get("source_changed/authoritative_cohort"),
            (ready == 1).then_some(&1.0)
        );
        apply_back(&mut m, &mut feeds, &back, target).await;
        exact(&feeds, &case.table.wire(NEW, None), &[j]);
    }
}

/// Cross the paging threshold during the build. The repaired destination
/// denies a route the joiner held at End-of-RIB, distinct from the intervening loss.
#[tokio::test(start_paused = true)]
async fn crossing_the_threshold_keeps_the_paged_policy_withdrawal() {
    let mut case = case(1, &[], Quiet);
    case.table = Table::one_row(10_000);
    let (mut m, mut feeds) = fleet(&case.table, 1, None);
    feeds.push(join(&mut m, &case, 0, 1));
    let j = joiner(0);
    let target = PolicyChain::new(vec![Policy {
        entries: vec![deny_statement(row(0))],
        default_action: PolicyAction::Permit,
    }]);
    let mut reply = accept(&mut m, &feeds, &target);
    assert!(m.accepted_reload_build());
    m.advance_first_group_build();
    at(&mut feeds, j).held = None;
    finish_replay(&mut m, &mut feeds, j);
    let denied = Prefix::V4(row(0));
    assert!(at(&mut feeds, j).at_marker.contains_key(&denied));
    churn_fixture_source(&mut m, vec![], vec![Prefix::V4(row(5))]);
    feeds.iter_mut().for_each(Feed::read);
    assert_eq!(m.loc_rib.len(), 9_999);
    assert_eq!(at(&mut feeds, j).sent[1], 1);
    assert!(at(&mut feeds, j).wire.contains_key(&denied));
    assert_eq!(commit(&mut m, &mut reply), (vec![], [0, 0]));
    settle(&mut m, &mut feeds);
    exact(&feeds, &expected(&case, OLD, &[], &[0, 5]), &[j]);
    assert!(feeds.iter().all(|f| f.sent[1] == 2));
}

/// The only ready member enters a reconcile during the build, after the
/// joiner's replay ends. The joiner could now pass the build's other checks,
/// but the commit hands it back, so no target would use the table: the build
/// aborts (`reload_build/source_changed`) and hands both back.
#[tokio::test(start_paused = true)]
async fn a_build_needs_a_ready_member_from_acceptance_at_its_commit() {
    let (mut manager, mut feeds, case) = setup(1, 1, ROWS as usize / 4 * 3);
    let (ready, j) = (feeds[0].peer, joiner(0));
    let mut reply = accept(&mut manager, &feeds, &case.table.policies[1]);
    assert!(manager.accepted_reload_build());
    manager.advance_first_group_build();
    at(&mut feeds, j).held = None;
    finish_replay(&mut manager, &mut feeds, j);
    miss_and_reconcile(&mut manager, &mut feeds, ready, 5, ROWS - 3);
    let (back, _) = commit(&mut manager, &mut reply);
    let fallbacks = metrics(&manager.metrics);
    assert_eq!(fallbacks.get("source_changed/reload_build"), Some(&1.0));
    assert_eq!(back, [ready, j]);
    apply_back(&mut manager, &mut feeds, &back, &case.table.policies[1]).await;
    exact(
        &feeds,
        &expected(&case, NEW, &[(5, 150)], &[ROWS - 3]),
        &[j],
    );
}
