use super::*;
use crate::adj_rib_in::AdjRibIn;
use crate::manager::tests::assert_paced_fallbacks;
use crate::route::Route;
use crate::test_support::{make_route, make_v6_route, peer_v4};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};
use std::cell::{Cell, RefCell};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::sync::mpsc;

thread_local! {
    static POLL_STEPS: RefCell<Option<Vec<usize>>> = const { RefCell::new(None) };
    // Counts discards independently of the walk's own limit.
    static DISCARDS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn note_discard() {
    DISCARDS.set(DISCARDS.get() + 1);
}

pub(super) fn note_poll_steps(steps: usize) {
    POLL_STEPS.with_borrow_mut(|capture| {
        if let Some(polls) = capture {
            polls.push(steps);
        }
    });
}

impl UnicastReleases {
    pub(in crate::manager) fn start_step_capture() {
        POLL_STEPS.with_borrow_mut(|capture| *capture = Some(Vec::new()));
    }

    pub(in crate::manager) fn take_step_capture() -> Vec<usize> {
        POLL_STEPS.with_borrow_mut(|capture| capture.take().expect("step capture enabled"))
    }

    pub(in crate::manager) fn take_discards() -> usize {
        DISCARDS.take()
    }

    pub(in crate::manager) fn seed_walk_discards(&mut self, afi: Afi, discards: u16) {
        assert!(discards <= MAX_REARMS);
        let job = self.jobs.iter_mut().find(|job| job.afi == afi).unwrap();
        let Phase::Walk(walk) = &mut job.phase else {
            panic!("expected an active selection walk");
        };
        walk.discards = discards;
    }

    /// Whether `afi` has a distribution page open, wherever its job queues.
    pub(in crate::manager) fn page_open(&self, afi: Afi) -> bool {
        self.jobs.iter().any(|job| {
            job.afi == afi && matches!(&job.phase, Phase::Walk(walk) if walk.distribution.is_some())
        })
    }
}

fn manager() -> RibManager {
    RibManager::new(
        mpsc::channel(1).1,
        mpsc::channel(1).1,
        None,
        None,
        BgpMetrics::new(),
    )
}

fn v4_route(n: u8) -> Route {
    make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32),
        Ipv4Addr::new(192, 0, 2, 1),
    )
}

fn insert_paths(manager: &mut RibManager, route: &Route, count: u32) {
    manager.register_unicast_announcer(route.peer, route.prefix);
    let rib = manager
        .ribs
        .entry(route.peer)
        .or_insert_with(|| AdjRibIn::new(route.peer));
    for path_id in 0..count {
        let mut candidate = route.clone();
        candidate.path_id = path_id;
        rib.insert(candidate);
    }
}

// Start with the inventory already collected, fixing the key order for each poll assertion.
fn enqueue_walk(manager: &mut RibManager, afi: Afi, keys: &[Prefix], discards: u16) {
    manager.release_readiness_count = Some(manager.loc_rib.total_best_routes());
    manager.set_owed_release_open((afi, Safi::Unicast), true);
    let walk = Walk {
        inventory: manager.unicast_release_inventory(afi),
        exhausted: true,
        keys: keys.iter().copied().collect(),
        retry: None,
        selection: None,
        discards,
        distribution: None,
        rejection_retirement: None,
        covered: HashSet::new(),
    };
    manager.unicast_release.jobs.push_back(Release {
        afi,
        terminal: None,
        reason: "stage",
        phase: Phase::Walk(Box::new(walk)),
    });
}

fn walk(manager: &RibManager) -> &Walk {
    let Phase::Walk(walk) = &manager.unicast_release.jobs.front().unwrap().phase else {
        panic!("expected an active selection walk");
    };
    walk
}

#[test]
fn shared_discard_limit_finishes_one_crowded_prefix_per_call() {
    let mut manager = manager();
    let first = v4_route(1);
    let second = v4_route(2);
    let cold = v4_route(3);
    insert_paths(&mut manager, &first, 1_100);
    insert_paths(&mut manager, &second, 2_200);
    insert_paths(&mut manager, &cold, 1);
    enqueue_walk(
        &mut manager,
        Afi::Ipv4,
        &[first.prefix, cold.prefix, second.prefix],
        MAX_REARMS - 1,
    );

    UnicastReleases::start_step_capture();
    AdjRibIn::take_path_visits();
    manager.advance_unicast_release();
    assert_eq!(AdjRibIn::take_path_visits(), SELECTION_STEPS);
    assert!(walk(&manager).selection.is_some());
    manager.invalidate_release_selection(&HashSet::from([second.prefix]));
    assert_eq!(walk(&manager).discards, MAX_REARMS - 1);

    // Export reevaluation targets this key without changing any candidate.
    manager.distribute_changes_to_targets(&HashSet::from([first.prefix]), &HashSet::new());
    assert_eq!(walk(&manager).discards, MAX_REARMS);
    assert_eq!(walk(&manager).retry, Some(first.prefix));
    assert_paced_fallbacks(&manager.metrics, &[]);

    AdjRibIn::take_path_visits();
    manager.advance_unicast_release();
    assert_eq!(AdjRibIn::take_path_visits(), 2_201);
    assert!(manager.loc_rib.get(&cold.prefix).is_some());
    assert!(manager.loc_rib.get(&second.prefix).is_some());
    assert!(manager.loc_rib.get(&first.prefix).is_none());
    assert!(walk(&manager).selection.is_none());
    assert_eq!(walk(&manager).keys.front(), Some(&first.prefix));
    assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);

    manager.advance_unicast_release();
    assert_eq!(AdjRibIn::take_path_visits(), 1_100);
    assert!(manager.loc_rib.get(&first.prefix).is_some());
    assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 2.0)]);
    // Each prefix charges its paths, one source end and one commit.
    assert_eq!(
        UnicastReleases::take_step_capture(),
        [SELECTION_STEPS, 3 + 2_202, 1_102]
    );
}

#[test]
fn ipv6_prefix_after_limit_counts_only_an_over_budget_finish() {
    // Paths plus one source end and one commit land exactly on or one step above budget.
    for paths in [1_022, 1_023] {
        let mut manager = manager();
        let route = make_v6_route(
            Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128),
            Ipv6Addr::LOCALHOST,
        );
        insert_paths(&mut manager, &route, paths);
        enqueue_walk(&mut manager, Afi::Ipv6, &[route.prefix], MAX_REARMS);
        UnicastReleases::start_step_capture();
        manager.advance_unicast_release();
        assert!(manager.loc_rib.get(&route.prefix).is_some());
        assert_eq!(UnicastReleases::take_step_capture(), [paths as usize + 2]);
        if paths == 1_022 {
            assert_paced_fallbacks(&manager.metrics, &[]);
        } else {
            assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);
        }
    }
}

#[test]
fn small_prefix_after_limit_counts_when_it_crosses_the_remaining_budget() {
    // The first prefix leaves 22 steps. Each prefix charges its paths, one
    // source end and one commit.
    for (paths, steps) in [(100, 1_104), (20, SELECTION_STEPS)] {
        let mut manager = manager();
        let first = v4_route(7);
        let second = v4_route(8);
        insert_paths(&mut manager, &first, 1_000);
        insert_paths(&mut manager, &second, paths);
        enqueue_walk(
            &mut manager,
            Afi::Ipv4,
            &[first.prefix, second.prefix],
            MAX_REARMS,
        );
        UnicastReleases::start_step_capture();
        manager.advance_unicast_release();
        assert!(manager.loc_rib.get(&first.prefix).is_some());
        assert!(manager.loc_rib.get(&second.prefix).is_some());
        assert_eq!(UnicastReleases::take_step_capture(), [steps]);
        if steps > SELECTION_STEPS {
            assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);
        } else {
            assert_paced_fallbacks(&manager.metrics, &[]);
        }
    }
}

#[test]
fn over_budget_withdrawal_flushes_an_overflowed_family_before_the_next_key() {
    let mut manager = manager();
    let frozen = v4_route(4);
    let cold = v4_route(5);
    let family = (Afi::Ipv4, Safi::Unicast);
    assert!(
        manager
            .loc_rib
            .recompute(frozen.prefix, [&frozen].into_iter())
    );
    // Dead announcer entries still each charge a step. No live path replaces the frozen row.
    for n in 1..=1_100 {
        manager
            .register_unicast_announcer(peer_v4(Ipv4Addr::from(0x0A00_0000u32 + n)), frozen.prefix);
    }
    insert_paths(&mut manager, &cold, 1);
    manager
        .deferred_selection_keys
        .overflowed_families
        .insert(family);
    enqueue_walk(
        &mut manager,
        family.0,
        &[frozen.prefix, cold.prefix],
        MAX_REARMS,
    );
    UnicastReleases::start_step_capture();
    manager.advance_unicast_release();
    assert_eq!(UnicastReleases::take_step_capture(), [1_101]);
    assert!(manager.loc_rib.get(&frozen.prefix).is_none());
    assert!(manager.loc_rib.get(&cold.prefix).is_none());
    let distribution = walk(&manager)
        .distribution
        .as_ref()
        .expect("removed frozen row starts fenced delivery");
    assert_eq!(distribution.prefixes, HashSet::from([frozen.prefix]));
    assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);
}

#[test]
fn cancelled_stage_releases_its_discard_count() {
    use crate::manager::tests::paced_selection_release::gated_source;

    let mut manager = gated_source(mpsc::channel(1).1);
    let route = v4_route(6);
    insert_paths(&mut manager, &route, 1_100);
    let family = (Afi::Ipv4, Safi::Unicast);
    let stage = SelectionDeferralTransition::Stage { family };
    assert!(manager.start_unicast_release(stage, "stage"));
    manager.advance_unicast_release();
    manager
        .unicast_release
        .seed_walk_discards(family.0, MAX_REARMS - 1);
    manager.invalidate_release_selection(&HashSet::from([route.prefix]));
    assert_eq!(walk(&manager).discards, MAX_REARMS);
    manager.cancel_rearmed_release(family);
    assert!(manager.unicast_release.jobs.is_empty());

    assert!(manager.start_unicast_release(stage, "stage"));
    UnicastReleases::start_step_capture();
    manager.advance_unicast_release();
    assert_eq!(UnicastReleases::take_step_capture(), [SELECTION_STEPS]);
    assert_eq!(walk(&manager).discards, 0);
    assert!(walk(&manager).selection.is_some());
    assert!(manager.loc_rib.get(&route.prefix).is_none());
}

/// A prefix whose selection takes two turns, and its source restarts between
/// them. The first turn copied a path that was not stale yet.
#[test]
fn a_restart_starts_an_unfinished_selection_again() {
    for page in [1, usize::MAX] {
        let mut manager = manager();
        manager.retention_page_rows = page;
        let route = v4_route(1);
        insert_paths(&mut manager, &route, 1_100);
        enqueue_walk(&mut manager, Afi::Ipv4, &[route.prefix], 0);
        manager.advance_unicast_release();
        assert!(walk(&manager).selection.is_some());

        let families = vec![(Afi::Ipv4, Safi::Unicast)];
        manager.handle_update(crate::RibUpdate::PeerGracefulRestart {
            peer: route.peer,
            session_id: 0,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: families,
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        assert_eq!(manager.paging_retention(), page == 1);
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
        }
        let discards = walk(&manager).discards;
        while manager.loc_rib.get(&route.prefix).is_none() {
            manager.advance_unicast_release();
        }
        assert!(manager.loc_rib.get(&route.prefix).unwrap().is_stale);
        assert_eq!(discards, 1);
    }
}

#[test]
fn distinct_discarded_keys_share_one_walk_limit() {
    let mut manager = manager();
    let routes: Vec<_> = (1..=9).map(v4_route).collect();
    let (last, earlier) = routes.split_last().unwrap();
    assert_eq!(earlier.len(), usize::from(MAX_REARMS));
    for route in earlier {
        insert_paths(&mut manager, route, 1);
    }
    insert_paths(&mut manager, last, 1_100);
    let keys: Vec<_> = routes.iter().map(|route| route.prefix).collect();
    enqueue_walk(&mut manager, Afi::Ipv4, &keys, 0);

    // Seed a single visited path per cursor to exercise the discard bookkeeping independently of intake.
    for (index, route) in earlier.iter().enumerate() {
        let mut partial = ReleaseSelection::new(route.prefix);
        assert!(
            manager
                .poll_release_selection(&mut partial, &mut 1)
                .is_pending()
        );
        let job = manager.unicast_release.jobs.front_mut().unwrap();
        let Phase::Walk(walk) = &mut job.phase else {
            unreachable!()
        };
        assert_eq!(walk.keys.front(), Some(&route.prefix));
        walk.selection = Some(partial);
        let affected = HashSet::from([route.prefix]);
        manager.invalidate_release_selection(&affected);
        manager.invalidate_release_selection(&affected);
        let job = manager.unicast_release.jobs.front_mut().unwrap();
        let Phase::Walk(walk) = &mut job.phase else {
            unreachable!()
        };
        assert_eq!(usize::from(walk.discards), index + 1);
        assert!(walk.selection.is_none());
        let retry = walk.retry.take().unwrap();
        assert_eq!(retry, route.prefix);
        walk.keys.push_back(retry);
    }
    assert_paced_fallbacks(&manager.metrics, &[]);
    UnicastReleases::start_step_capture();
    manager.advance_unicast_release();
    assert_eq!(UnicastReleases::take_step_capture(), [1_102]);
    assert!(manager.loc_rib.get(&last.prefix).is_some());
    assert!(
        earlier
            .iter()
            .all(|route| manager.loc_rib.get(&route.prefix).is_none())
    );
    assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);
}
