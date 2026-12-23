use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE as PAGE;
use crate::manager::vrp_validation::{ASPA_PREFIX_REFRESHES, VALIDATION_WORK};
use rustbgpd_rpki::VrpTable;
use rustbgpd_wire::AspaValidation;

const A: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 2);
const B: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const NET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 0);

fn routes(m: &mut RibManager, source: Ipv4Addr, rows: Vec<Route>) {
    receive_batch(m, peer_v4(source), rows, None);
    drain_route_chunks(m);
}

fn row(source: Ipv4Addr, asns: Vec<u32>) -> Route {
    make_route_with_as_path(Ipv4Prefix::new(NET, 24), source, asns)
}

fn baseline() -> RibManager {
    let mut m = delta_manager();
    m.handle_rpki_cache_update(delta_table(&[delta_vrp(NET, 24, 32, 65001)]), None);
    routes(&mut m, A, vec![row(A, vec![64512, 65001])]);
    m
}

// Force the first page to finish before the covering entry, independent of
// source order. An empty range must spend work even though it selects nothing.
fn pending(m: &mut RibManager) -> Arc<VrpTable> {
    let new = delta_vrp(NET, 24, 32, 65002);
    let mut delta = vec![delta_vrp(Ipv4Addr::LOCALHOST, 32, 32, 65003); PAGE];
    delta.extend([delta_vrp(NET, 24, 32, 65001), new.clone()]);
    let table = delta_table(&[new]);
    m.handle_update(RibUpdate::RpkiCacheUpdate {
        table: table.clone(),
        delta: Some(delta),
        admission: None,
    });
    assert!(m.validation_walk.is_some());
    assert_eq!(
        m.loc_rib
            .get(&Prefix::V4(Ipv4Prefix::new(NET, 24)))
            .unwrap()
            .validation_state,
        RpkiValidation::Valid
    );
    table
}

#[test]
fn pending_cover_never_mixes_identical_origins_on_announce() {
    let mut m = baseline();
    let child = Ipv4Prefix::new(NET, 25);
    routes(
        &mut m,
        A,
        vec![make_route_with_as_path(child, A, vec![65001])],
    );
    pending(&mut m);
    let challenger = row(B, vec![65001]);
    let key = challenger.prefix;
    routes(&mut m, B, vec![challenger]);
    assert_eq!(state_of(&m, peer_v4(A), key), RpkiValidation::Invalid);
    assert_eq!(m.loc_rib.get(&key).unwrap().peer, peer_v4(B));
    // First touch is exact: no change behind the child's frozen winner.
    assert_eq!(
        state_of(&m, peer_v4(A), Prefix::V4(child)),
        RpkiValidation::Valid
    );
    while m.advance_validation_walk() {}
    assert_eq!(
        m.loc_rib.get(&Prefix::V4(child)).unwrap().validation_state,
        RpkiValidation::Invalid
    );
}

fn withdraw(m: &mut RibManager, source: Ipv4Addr, key: Prefix) {
    let mut update = super::super::lifecycle::test_routes_received(peer_v4(source), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((key, 0));
    m.handle_update(update);
    drain_route_chunks(m);
}

#[test]
fn withdrawing_a_loser_reselects_the_surviving_winner_and_siblings() {
    let mut m = baseline();
    let c = Ipv4Addr::new(10, 1, 0, 3);
    let survivor = row(B, vec![65002]);
    let key = survivor.prefix;
    routes(&mut m, B, vec![survivor]);
    routes(&mut m, c, vec![row(c, vec![65003])]);
    pending(&mut m);
    withdraw(&mut m, c, key);
    assert_eq!(m.loc_rib.get(&key).unwrap().peer, peer_v4(B));
    assert_eq!(state_of(&m, peer_v4(A), key), RpkiValidation::Invalid);
}

#[test]
fn retained_add_paths_change_together_before_selection() {
    let mut m = baseline();
    let mut retained = row(A, vec![65002]);
    let key = retained.prefix;
    retained.path_id = 7;
    routes(&mut m, A, vec![retained]);
    m.ribs
        .get_mut(&peer_v4(A))
        .unwrap()
        .mark_stale((Afi::Ipv4, Safi::Unicast));
    pending(&mut m);
    m.recompute_best(&HashSet::from([key]));
    let rib = &m.ribs[&peer_v4(A)];
    assert!(rib.iter_prefix(&key).all(|r| r.is_stale));
    assert_eq!(
        rib.get(&key, 0).unwrap().validation_state,
        RpkiValidation::Invalid
    );
    assert_eq!(
        rib.get(&key, 7).unwrap().validation_state,
        RpkiValidation::Valid
    );
    assert_eq!(m.loc_rib.get(&key).unwrap().path_id, 7);
}

#[test]
fn a_refresh_ending_during_validation_keeps_only_the_repeated_path() {
    let mut m = baseline();
    let peer = peer_v4(A);
    let mut repeated = row(A, vec![64512, 65002]);
    let key = repeated.prefix;
    repeated.path_id = 7;
    routes(&mut m, A, vec![repeated.clone()]);
    assert_eq!(m.loc_rib.get(&key).unwrap().path_id, 0);
    m.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    pending(&mut m);
    routes(&mut m, A, vec![repeated]);
    assert!(m.validation_walk.is_some());
    assert_eq!(
        m.ribs[&peer].get(&key, 7).unwrap().validation_state,
        RpkiValidation::Valid
    );
    m.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    while m.advance_validation_walk() {}
    assert!(m.ribs[&peer].get(&key, 0).is_none());
    let best = m.loc_rib.get(&key).unwrap();
    assert_eq!(
        (best.path_id, best.validation_state),
        (7, RpkiValidation::Valid)
    );
}

#[test]
fn changed_loser_reaches_the_first_group_candidate_journal() {
    let mut m = baseline();
    let loser = row(B, vec![64512, 65001, 65002]);
    let key = loser.prefix;
    routes(&mut m, B, vec![loser]);
    m.loc_rib.start_registration_scan();
    m.loc_rib.track_registration_candidates();
    let extra = delta_vrp(NET, 24, 32, 65002);
    m.handle_rpki_cache_update(
        delta_table(&[delta_vrp(NET, 24, 32, 65001), extra.clone()]),
        Some(vec![extra]),
    );
    assert_eq!(m.loc_rib.get(&key).unwrap().peer, peer_v4(A));
    assert_eq!(state_of(&m, peer_v4(B), key), RpkiValidation::Valid);
    assert!(m.loc_rib.registration_candidate_queued(&key));
}

fn host(i: u32) -> Route {
    make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32),
        A,
        vec![65001],
    )
}

fn full_swap_path_work(prefixes: u32, paths: u32) -> u64 {
    let mut m = delta_manager();
    // One wave per path ID, so siblings can be many pages apart. No
    // path ID zero: discovery must also handle a nonzero representative.
    let rows = (1..=paths)
        .flat_map(|id| {
            (0..prefixes).map(move |i| {
                let mut route = host(i);
                route.path_id = id;
                route
            })
        })
        .collect();
    insert_routes(&mut m, A, rows);
    VALIDATION_WORK.set((0, 0));
    m.handle_rpki_cache_update(
        delta_table(&[delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001)]),
        None,
    );
    VALIDATION_WORK.get().0
}

#[test]
fn validation_visits_a_crowded_add_path_key_once_across_pages() {
    let paths = u32::try_from(8 * PAGE).unwrap();
    assert_eq!(full_swap_path_work(1, paths), u64::from(paths));
}

#[test]
fn validation_visits_each_path_once_in_add_path_waves() {
    let prefixes = u32::try_from(3 * PAGE + 1).unwrap();
    for paths in [1, 8] {
        assert_eq!(
            full_swap_path_work(prefixes, paths),
            u64::from(prefixes * paths)
        );
    }
}

#[test]
fn validation_withdraws_unvisited_representative_after_passing_its_siblings() {
    let mut m = delta_manager();
    let mut rows: Vec<_> = (1..=2)
        .map(|id| {
            let mut route = host(0);
            route.path_id = id;
            route
        })
        .collect();
    let key = rows[0].prefix;
    rows.extend((1..=u32::try_from(PAGE).unwrap()).map(host));
    rows.push(host(0)); // lowest ID, beyond page one
    routes(&mut m, A, rows);
    m.start_vrp_walk(
        delta_table(&[delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001)]),
        None,
        None,
    );
    assert!(m.validation_walk.is_some());
    assert_eq!(
        m.ribs[&peer_v4(A)].get(&key, 1).unwrap().validation_state,
        RpkiValidation::NotFound
    );
    withdraw(&mut m, A, key);
    while m.advance_validation_walk() {}
    let rib = &m.ribs[&peer_v4(A)];
    assert!(rib.get(&key, 0).is_none());
    for id in [1, 2] {
        assert_eq!(
            rib.get(&key, id).unwrap().validation_state,
            RpkiValidation::Valid
        );
    }
    assert_eq!(
        m.loc_rib.get(&key).unwrap().validation_state,
        RpkiValidation::Valid
    );
}

#[test]
fn validation_new_representative_reuses_an_already_scanned_slot() {
    let mut m = delta_manager();
    let mut rows: Vec<_> = (1..=u32::try_from(PAGE).unwrap()).map(host).collect();
    let mut sibling = host(0);
    sibling.path_id = 7;
    let key = sibling.prefix;
    rows.push(sibling);
    routes(&mut m, A, rows);
    m.start_vrp_walk(
        delta_table(&[delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001)]),
        None,
        None,
    );
    assert!(m.validation_walk.is_some());
    withdraw(&mut m, A, host(1).prefix);
    routes(&mut m, A, vec![host(0)]);
    let rib = &m.ribs[&peer_v4(A)];
    assert_eq!(rib.unicast_slot(0).unwrap().prefix, key);
    assert_eq!(
        rib.get(&key, 7).unwrap().validation_state,
        RpkiValidation::Valid
    );
    while m.advance_validation_walk() {}
    assert_eq!(
        m.loc_rib.get(&key).unwrap().validation_state,
        RpkiValidation::Valid
    );
}

#[test]
fn validation_page_charges_each_source_path_not_just_the_shared_key() {
    let mut maxima = Vec::new();
    for sources in [8, 32] {
        let mut m = delta_manager();
        let n = u32::try_from(PAGE + 1).unwrap();
        for s in 0..sources {
            let source = Ipv4Addr::from(u32::from(A) + s);
            insert_routes(
                &mut m,
                source,
                (0..n).map(|i| path(source, i, 65002)).collect(),
            );
        }
        for full in [true, false] {
            let all = delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65003);
            VALIDATION_WORK.set((0, 0));
            m.start_vrp_walk(
                delta_table(std::slice::from_ref(&all)),
                (!full).then_some(vec![all]),
                None,
            );
            let mut peak = 0;
            let mut total = 0;
            loop {
                let paths = VALIDATION_WORK.replace((0, 0)).0;
                peak = peak.max(paths);
                total += paths;
                if !m.advance_validation_walk() {
                    break;
                }
            }
            assert_eq!(total, u64::from(sources * n));
            maxima.push(peak);
        }
    }
    assert_eq!(maxima, [PAGE as u64; 4]);
}

#[test]
fn overlapping_sparse_updates_keep_their_own_work_in_either_order() {
    let n = 20_000;
    let mut counts = Vec::new();
    for aspa_first in [false, true] {
        let mut m = delta_manager();
        m.handle_rpki_cache_update(delta_table(&[]), None);
        m.handle_aspa_cache_update(provenance_aspa(65002), None);
        for s in [A, B] {
            routes(&mut m, s, (0..n / 2).map(|i| path(s, i, 65002)).collect());
        }
        let delta: Vec<_> = (0..1500)
            .map(|i| delta_vrp(Ipv4Addr::from(0x6400_0000 + i), 32, 32, 1))
            .collect();
        let mut pair = [
            RibUpdate::RpkiCacheUpdate {
                table: delta_table(&delta),
                delta: Some(delta),
                admission: None,
            },
            RibUpdate::AspaTableUpdate {
                table: Arc::new(rustbgpd_rpki::AspaTable::new(vec![
                    rustbgpd_rpki::AspaRecord {
                        customer_asn: 65003,
                        provider_asns: vec![65002],
                    },
                    rustbgpd_rpki::AspaRecord {
                        customer_asn: 64999,
                        provider_asns: vec![1],
                    },
                ])),
                changed_customer_asns: Some([64999].into_iter().collect()),
                admission: None,
            },
        ];
        if aspa_first {
            pair.reverse();
        }
        VALIDATION_WORK.set((0, 0));
        for update in pair {
            m.handle_update(update);
            assert!(m.validation_walk.is_some());
        }
        while m.advance_validation_walk() {}
        counts.push(VALIDATION_WORK.get());
    }
    assert_eq!(counts, [(0, u64::from(n)); 2]);
}

#[test]
fn aspa_join_covers_new_source_outside_the_pending_vrp_range() {
    let mut m = baseline();
    m.handle_aspa_cache_update(provenance_aspa(65004), None);
    pending(&mut m);
    routes(&mut m, B, vec![path(B, 1, 65002)]);
    let key = host(1).prefix;
    assert_eq!(
        m.loc_rib.get(&key).unwrap().aspa_state,
        AspaValidation::Invalid
    );
    m.start_aspa_walk(provenance_aspa(65002), None, None);
    while m.advance_validation_walk() {}
    assert_eq!(
        m.loc_rib.get(&key).unwrap().aspa_state,
        AspaValidation::Valid
    );
}

#[test]
fn validation_no_op_pages_preserve_list_continuations() {
    let mut m = delta_manager();
    routes(
        &mut m,
        A,
        (0..=u32::try_from(PAGE * 2).unwrap()).map(host).collect(),
    );
    // Establish the initial verdicts first: even a one-AS path can
    // change on installation of the first ASPA authority.
    for update in reset_updates() {
        m.handle_update(update);
        while m.advance_validation_walk() {}
    }
    for update in reset_updates() {
        let before = m.route_page_versions_snapshot();
        m.handle_update(update);
        while m.advance_validation_walk() {}
        assert_eq!(m.route_page_versions_snapshot(), before);
    }
}

#[test]
fn stale_first_announcer_cannot_hide_a_live_validation_source() {
    let mut m = baseline();
    let key = row(A, vec![65001]).prefix;
    routes(&mut m, B, vec![row(B, vec![65001])]);
    // The reverse index is pruned lazily on the next selection.
    assert!(m.ribs.get_mut(&peer_v4(A)).unwrap().withdraw(&key, 0));
    assert_eq!(m.unicast_prefix_peers.peers(&key).next(), Some(peer_v4(A)));
    m.handle_rpki_cache_update(delta_table(&[]), None);
    assert_eq!(state_of(&m, peer_v4(B), key), RpkiValidation::NotFound);
}

#[test]
fn validation_does_not_publish_a_partially_received_batch() {
    let mut m = baseline();
    pending(&mut m);
    receive_batch(&mut m, peer_v4(B), vec![row(B, vec![65002])], None);
    assert!(!m.advance_validation_walk());
    let key = row(A, vec![65001]).prefix;
    assert_eq!(state_of(&m, peer_v4(A), key), RpkiValidation::Valid);
    drain_route_chunks(&mut m);
    while m.advance_validation_walk() {}
    assert_eq!(m.loc_rib.get(&key).unwrap().peer, peer_v4(B));
}

#[test]
fn admission_and_received_fences_follow_every_page_through_the_last_publication() {
    let len = u32::try_from(PAGE).unwrap();
    for full in [false, true] {
        let mut m = delta_manager();
        m.handle_rpki_cache_update(delta_table(&[]), None);
        routes(&mut m, A, (0..=2 * len).map(host).collect());
        let all = delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001);
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        m.handle_update(RibUpdate::RpkiCacheUpdate {
            table: delta_table(std::slice::from_ref(&all)),
            delta: (!full).then_some(vec![all]),
            admission: Some(gate.clone().try_acquire_owned().unwrap()),
        });
        for n in [len, 2 * len] {
            assert_eq!(gate.available_permits(), 0);
            assert_eq!(
                m.loc_rib.get(&host(n - 1).prefix).unwrap().validation_state,
                RpkiValidation::Valid
            );
            assert_eq!(
                m.loc_rib.get(&host(n).prefix).unwrap().validation_state,
                RpkiValidation::NotFound
            );
            let stamp = m.ribs[&peer_v4(A)].last_unicast_write;
            assert!(m.advance_validation_walk());
            assert_ne!(stamp, m.ribs[&peer_v4(A)].last_unicast_write);
        }
        assert_eq!(
            m.loc_rib
                .get(&host(2 * len).prefix)
                .unwrap()
                .validation_state,
            RpkiValidation::Valid
        );
        assert_eq!(gate.available_permits(), 1);
        assert_paced_fallbacks(&m.metrics, &[]);
    }
}

#[test]
fn growth_ahead_of_a_delta_cursor_cannot_strand_the_original_tail() {
    let mut m = delta_manager();
    let len = u32::try_from(PAGE).unwrap();
    m.handle_rpki_cache_update(delta_table(&[]), None);
    routes(&mut m, A, (0..len).chain([10 * len]).map(host).collect());
    let all = delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001);
    m.start_vrp_walk(
        delta_table(std::slice::from_ref(&all)),
        Some(vec![all]),
        None,
    );
    for n in 1..=4 {
        routes(&mut m, A, (n * len..(n + 1) * len).map(host).collect());
        if !m.advance_validation_walk() {
            break;
        }
    }
    assert!(m.validation_walk.is_none());
    assert_eq!(
        m.loc_rib
            .get(&host(10 * len).prefix)
            .unwrap()
            .validation_state,
        RpkiValidation::Valid
    );
    assert_paced_fallbacks(&m.metrics, &[("vrp_validation", "lag", 1.0)]);
}

#[test]
fn random_touches_match_a_completed_full_scan_after_each_event() {
    let mut m = baseline();
    let mut oracle = baseline();
    let n = u32::try_from(PAGE).unwrap();
    let key = |i| Ipv4Prefix::new(Ipv4Addr::from(u32::from(NET) + i), 32);
    for manager in [&mut m, &mut oracle] {
        routes(
            manager,
            A,
            (0..128)
                .map(|i| make_route_with_as_path(key(i), A, vec![64512, 65001]))
                .collect(),
        );
    }
    let table = pending(&mut m);
    oracle.handle_rpki_cache_update(table, None);
    let mut rng = 0x2807_u32;
    for _ in 0..n {
        rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let p = key((rng >> 16) % 128);
        let k = Prefix::V4(p);
        let src = if rng & 1 == 0 { A } else { B };
        if rng & 6 == 0
            && oracle
                .ribs
                .get(&peer_v4(src))
                .is_some_and(|r| r.get(&k, 0).is_some())
        {
            for mgr in [&mut m, &mut oracle] {
                withdraw(mgr, src, k);
            }
        } else {
            let route = make_route_with_as_path(p, src, vec![65001 + (rng >> 8) % 3]);
            for mgr in [&mut m, &mut oracle] {
                routes(mgr, src, vec![route.clone()]);
            }
        }
        let winner = |mgr: &RibManager| mgr.loc_rib.get(&k).map(|r| (r.peer, r.validation_state));
        assert_eq!(winner(&m), winner(&oracle));
        for peer in [peer_v4(A), peer_v4(B)] {
            let state =
                |mgr: &RibManager| mgr.ribs.get(&peer)?.get(&k, 0).map(|r| r.validation_state);
            assert_eq!(state(&m), state(&oracle));
        }
    }
    while m.advance_validation_walk() {}
    assert_eq!(rpki_states(&m), rpki_states(&oracle));
}

fn path(source: Ipv4Addr, i: u32, provider: u32) -> Route {
    let mut r = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32),
        source,
        vec![provider, 65003],
    );
    r.aspa_context = provenance_route(0, provider).aspa_context;
    r
}

fn reset_updates() -> [RibUpdate; 2] {
    [
        RibUpdate::RpkiCacheUpdate {
            table: delta_table(&[delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65003)]),
            delta: None,
            admission: None,
        },
        RibUpdate::AspaTableUpdate {
            table: provenance_aspa(65002),
            // A first table must not filter on this unrelated customer.
            changed_customer_asns: Some(crate::fast_hash::AspaAsnSet::from_iter([64512])),
            admission: None,
        },
    ]
}

#[tokio::test(start_paused = true)]
async fn joined_publication_precedes_startup_ranking_despite_departures_and_updates() {
    use crate::manager::tests::paced_selection_release::gated_source;
    const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    let mut rng = 0x2807_u32;
    for round in 0..6 {
        let (tx, rx) = mpsc::channel(64);
        let mut m = gated_source(rx);
        let n = u32::try_from(PAGE * 5).unwrap();
        let input = |rows| RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 1,
            announced: rows,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        };
        m.handle_update(input((0..n).map(|i| path(SOURCE, i, 65002)).collect()));
        drain_route_chunks(&mut m);
        routes(
            &mut m,
            B,
            (0..n).step_by(2).map(|i| path(B, i, 65004)).collect(),
        );
        let mut pair = reset_updates();
        if round % 2 == 0 {
            pair.reverse();
        }
        for update in pair {
            m.handle_update(update);
        }
        m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(SOURCE),
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        assert!(m.release_owns_selection() && m.validation_walk.is_some());
        m.actor_turn_check = Some(|m| {
            if m.validation_walk.is_some() {
                assert!(
                    m.loc_rib.is_empty(),
                    "startup selection ran before publication finished"
                );
            }
        });
        let mut changed = HashSet::new();
        for step in 0..16 {
            if step == round % 3 {
                tx.try_send(RibUpdate::PeerDown {
                    peer: peer_v4(B),
                    session_id: 0,
                })
                .unwrap();
            }
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = rng % n;
            changed.insert(i);
            tx.try_send(input(vec![path(SOURCE, i, 65004)])).unwrap();
        }
        drop(tx);
        let m = Box::pin(m.run_actor()).await;
        assert!(m.validation_walk.is_none() && !m.release_owns_selection());
        assert_eq!(m.loc_rib.len(), n as usize);
        for i in 0..n {
            let best = m.loc_rib.get(&host(i).prefix).unwrap();
            assert_eq!(best.peer, peer_v4(SOURCE));
            assert_eq!(best.validation_state, RpkiValidation::Valid);
            assert_eq!(
                best.aspa_state,
                if changed.contains(&i) {
                    AspaValidation::Invalid
                } else {
                    AspaValidation::Valid
                }
            );
        }
    }
}

#[test]
fn reset_joins_once_and_publishes_the_last_page_before_releasing_both_permits() {
    let len = u32::try_from(PAGE).unwrap();
    for aspa_first in [false, true] {
        let (tx, rx) = mpsc::channel(4);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let last = 8 * len;
        routes(&mut m, A, (0..=last).map(|i| path(A, i, 65002)).collect());
        let gates = [(); 2].map(|()| Arc::new(tokio::sync::Semaphore::new(1)));
        let mut pair = reset_updates();
        for (update, gate) in pair.iter_mut().zip(&gates) {
            match update {
                RibUpdate::RpkiCacheUpdate { admission, .. }
                | RibUpdate::AspaTableUpdate { admission, .. } => {
                    *admission = Some(gate.clone().try_acquire_owned().unwrap());
                }
                _ => unreachable!(),
            }
        }
        if aspa_first {
            pair.reverse();
        }
        for update in pair {
            tx.try_send(update).unwrap();
            let cache = m.try_recv_primary().expect("other kind can join");
            m.handle_update(cache);
            let untouched = m.loc_rib.get(&host(len).prefix).unwrap();
            assert_eq!(untouched.aspa_state, AspaValidation::Unknown);
            assert_eq!(untouched.validation_state, RpkiValidation::NotFound);
        }
        for update in reset_updates() {
            assert!(
                m.validation_waits(&update),
                "neither kind can restart again"
            );
        }
        // Back-to-back arrivals spend one extra page, not two complete scans.
        for i in 1..=8 {
            assert!(gates.iter().all(|g| g.available_permits() == 0));
            let done = m.loc_rib.get(&host(i * len - 1).prefix).unwrap();
            assert_eq!(done.aspa_state, AspaValidation::Valid);
            assert_eq!(done.validation_state, RpkiValidation::Valid);
            let next = m.loc_rib.get(&host(i * len).prefix).unwrap();
            assert_eq!(next.aspa_state, AspaValidation::Unknown);
            assert_eq!(next.validation_state, RpkiValidation::NotFound);
            let stamp = m.ribs[&peer_v4(A)].last_unicast_write;
            assert!(m.advance_validation_walk());
            assert_ne!(stamp, m.ribs[&peer_v4(A)].last_unicast_write);
        }
        let tail = m.loc_rib.get(&host(last).prefix).unwrap();
        assert_eq!(tail.aspa_state, AspaValidation::Valid);
        assert_eq!(tail.validation_state, RpkiValidation::Valid);
        assert!(gates.iter().all(|g| g.available_permits() == 1));
    }
}

#[test]
fn joined_walk_recaptures_new_sources_and_revalidates_all_retained_siblings() {
    let mut m = delta_manager();
    let len = u32::try_from(PAGE).unwrap();
    routes(&mut m, A, (0..=len).map(|i| path(A, i, 65002)).collect());
    let [vrp, aspa] = reset_updates();
    m.handle_update(vrp);
    let mut sibling = path(B, len, 65004);
    sibling.path_id = 7;
    routes(
        &mut m,
        B,
        vec![path(B, len, 65002), sibling, path(B, len + 1, 65002)],
    );
    m.ribs
        .get_mut(&peer_v4(B))
        .unwrap()
        .mark_stale((Afi::Ipv4, Safi::Unicast));
    m.handle_update(aspa);
    let key = host(len).prefix;
    withdraw(&mut m, A, key);
    let rib = &m.ribs[&peer_v4(B)];
    assert_eq!(rib.get(&key, 0).unwrap().aspa_state, AspaValidation::Valid);
    assert_eq!(
        rib.get(&key, 7).unwrap().aspa_state,
        AspaValidation::Invalid
    );
    assert_eq!(m.loc_rib.get(&key).unwrap().path_id, 0);
    while m.advance_validation_walk() {}
    assert_eq!(
        m.loc_rib.get(&host(len + 1).prefix).unwrap().aspa_state,
        AspaValidation::Valid
    );
}

#[test]
fn random_aspa_and_joined_touches_match_an_independent_full_scan() {
    use crate::manager::helpers::{validate_route_aspa, validate_route_rpki};
    let len = u32::try_from(PAGE).unwrap();
    for joined in [false, true] {
        let mut m = delta_manager();
        let mut oracle = delta_manager();
        for mgr in [&mut m, &mut oracle] {
            mgr.handle_aspa_cache_update(provenance_aspa(65004), None);
            routes(mgr, A, (0..len + 128).map(|i| path(A, i, 65002)).collect());
        }
        let [vrp, _] = reset_updates();
        if joined {
            m.handle_update(vrp);
            oracle.vrp_table = m.vrp_table.clone();
        }
        m.start_aspa_walk(
            provenance_aspa(65002),
            Some(crate::fast_hash::AspaAsnSet::from_iter([65003])),
            None,
        );
        oracle.aspa_table = m.aspa_table.clone();
        let contexts = crate::route::AspaContextId::snapshot();
        let mut all = HashSet::new();
        for rib in oracle.ribs.values_mut() {
            rib.for_each_route_mut_accounting_rpki(|route| {
                route.aspa_state =
                    validate_route_aspa(route, oracle.aspa_table.as_deref().unwrap(), &contexts);
                if let Some(table) = &oracle.vrp_table {
                    route.validation_state = validate_route_rpki(route, table, oracle.local_as);
                }
                all.insert(route.prefix);
            });
        }
        oracle.recompute_best(&all);
        let mut rng = 0x2807_u32;
        for _ in 0..len {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = len + (rng >> 16) % 128;
            let key = host(i).prefix;
            let src = if rng & 1 == 0 { A } else { B };
            let remove = rng & 6 == 0
                && oracle
                    .ribs
                    .get(&peer_v4(src))
                    .is_some_and(|r| r.get(&key, 0).is_some());
            for mgr in [&mut m, &mut oracle] {
                if remove {
                    withdraw(mgr, src, key);
                } else {
                    routes(mgr, src, vec![path(src, i, 65002 + (rng >> 8) % 3)]);
                }
            }
            let winner = |mgr: &RibManager| {
                mgr.loc_rib
                    .get(&key)
                    .map(|r| (r.peer, r.validation_state, r.aspa_state))
            };
            assert_eq!(winner(&m), winner(&oracle));
            for peer in [peer_v4(A), peer_v4(B)] {
                let state = |mgr: &RibManager| {
                    mgr.ribs
                        .get(&peer)?
                        .get(&key, 0)
                        .map(|r| (r.validation_state, r.aspa_state))
                };
                assert_eq!(state(&m), state(&oracle));
            }
        }
        while m.advance_validation_walk() {}
        for peer in [peer_v4(A), peer_v4(B)] {
            assert_eq!(stored_verdicts(&m, peer), stored_verdicts(&oracle, peer));
        }
    }
}

/// An RPKI cache update dispatched on the owed-intake path publishes page one
/// synchronously and must hand off before `advance_validation_walk` publishes
/// page two in the same actor poll.
#[tokio::test]
async fn owed_resume_hands_off_before_second_validation_page() {
    use std::task::{Context, Waker};

    let (tx, rx) = mpsc::channel(4);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    m.flush_poll_budget = Duration::MAX;
    let total = u32::try_from(3 * PAGE).unwrap();
    insert_routes(&mut m, A, (0..total).map(host).collect());
    m.after_owed_cut().await;

    VALIDATION_WORK.set((0, 0));
    tx.try_send(RibUpdate::RpkiCacheUpdate {
        table: delta_table(&[delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001)]),
        delta: None,
        admission: None,
    })
    .unwrap();

    let mut actor = Box::pin(m.run_actor());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(tx.capacity(), 4, "VRP update dispatched");
    assert_eq!(
        VALIDATION_WORK.get().0,
        PAGE as u64,
        "page two of validation must not run in the VRP dispatch poll"
    );

    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        VALIDATION_WORK.get().0,
        (2 * PAGE) as u64,
        "page two must run on the following poll"
    );

    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        VALIDATION_WORK.get().0,
        (3 * PAGE) as u64,
        "page three must finish validation"
    );

    drop(tx);
    let m = actor.await;
    assert_eq!(m.loc_rib.len(), 3 * PAGE);
    for i in 0..total {
        assert_eq!(
            m.loc_rib.get(&host(i).prefix).unwrap().validation_state,
            RpkiValidation::Valid
        );
    }
}

#[test]
fn vrp_delta_page_refreshes_overlapping_aspa_verdict() {
    use crate::update::{RouteQueryFilter, RouteQueryScope};

    let mut m = delta_manager();
    m.handle_rpki_cache_update(delta_table(&[]), None);
    m.handle_aspa_cache_update(provenance_aspa(65002), None);
    let page = u32::try_from(PAGE).unwrap();
    let target = path(A, page, 65002);
    let target_key = target.prefix;
    let mut rows: Vec<_> = (0..page).map(|i| path(A, i, 65002)).collect();
    rows.push(target);
    let target_peer = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    let (outbound_tx, _outbound_rx) = mpsc::channel(8192);
    m.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target_peer,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(1, 0, 0, 2),
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        add_path_send_families: vec![((Afi::Ipv4, Safi::Unicast), 8)],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    receive_batch(&mut m, peer_v4(A), rows, None);
    drain_route_chunks(&mut m);
    m.start_aspa_walk(provenance_aspa(65005), None, None);
    assert!(m.validation_walk.is_some(), "the ASPA sweep stays open");

    let Prefix::V4(prefix) = target_key else {
        unreachable!();
    };
    let vrp = delta_vrp(prefix.addr, prefix.len, prefix.len, 65003);
    let table = delta_table(std::slice::from_ref(&vrp));
    m.start_vrp_walk(table, Some(vec![vrp]), None);

    let best = m.loc_rib.get(&target_key).unwrap();
    assert_eq!(best.validation_state, RpkiValidation::Valid);
    assert_eq!(
        best.aspa_state,
        AspaValidation::Invalid,
        "selection used the stale ASPA verdict while the VRP delta page ran"
    );
    let target_filter: RouteQueryFilter = Box::new(move |route| route.prefix == target_key);
    let (reply, mut response) = oneshot::channel();
    m.handle_query_routes_page_versioned(
        RouteQueryScope::Advertised { peer: target_peer },
        Some(&target_filter),
        None,
        None,
        10,
        reply,
    );
    let advertised = response.try_recv().unwrap().unwrap().routes;
    let row = advertised
        .iter()
        .find(|route| route.prefix == target_key)
        .expect("target advertises the refreshed prefix");
    assert_eq!(row.validation_state, RpkiValidation::Valid);
    assert_eq!(
        row.aspa_state,
        AspaValidation::Invalid,
        "exported rows carried the stale ASPA verdict"
    );
}

#[test]
fn sparse_aspa_revalidates_a_non_owner_source() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};

    let mut m = delta_manager();
    m.handle_aspa_cache_update(Arc::new(AspaTable::new(vec![])), None);
    for (source, customer) in [(A, 65003), (B, 65004)] {
        let mut route = row(source, vec![65002, customer]);
        route.aspa_context = provenance_route(0, 65002).aspa_context;
        routes(&mut m, source, vec![route]);
    }
    let key = Prefix::V4(Ipv4Prefix::new(NET, 24));
    let owner = m.unicast_prefix_peers.peers(&key).next().unwrap();
    let (other, customer) = if owner == peer_v4(A) {
        (peer_v4(B), 65004)
    } else {
        (peer_v4(A), 65003)
    };
    m.handle_aspa_cache_update(
        Arc::new(AspaTable::new(vec![AspaRecord {
            customer_asn: customer,
            provider_asns: vec![65005],
        }])),
        Some([customer].into_iter().collect()),
    );
    assert_eq!(
        m.ribs[&other].get(&key, 0).unwrap().aspa_state,
        AspaValidation::Invalid
    );
    assert_eq!(
        m.ribs[&owner].get(&key, 0).unwrap().aspa_state,
        AspaValidation::Unknown
    );
    assert_eq!(m.loc_rib.get(&key).unwrap().peer, owner);
}

#[test]
fn full_vrp_and_sparse_aspa_join_in_either_order() {
    for aspa_first in [false, true] {
        let mut m = delta_manager();
        m.handle_rpki_cache_update(delta_table(&[]), None);
        m.handle_aspa_cache_update(provenance_aspa(65002), None);
        let last = u32::try_from(PAGE).unwrap();
        let mut rows: Vec<_> = (0..last).map(|i| path(A, i, 65002)).collect();
        // The tail needs origin validation but names no changed ASPA customer.
        rows.push(host(last));
        routes(&mut m, A, rows);
        let mut updates = [
            RibUpdate::RpkiCacheUpdate {
                table: delta_table(&[delta_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001)]),
                delta: None, // also the forwarder's overflow fallback
                admission: None,
            },
            RibUpdate::AspaTableUpdate {
                table: provenance_aspa(65005),
                changed_customer_asns: Some([65003].into_iter().collect()),
                admission: None,
            },
        ];
        if aspa_first {
            updates.reverse();
        }
        for update in updates {
            m.handle_update(update);
            assert!(m.validation_walk.is_some());
        }
        while m.advance_validation_walk() {}
        assert_eq!(
            m.loc_rib.get(&host(0).prefix).unwrap().aspa_state,
            AspaValidation::Invalid
        );
        assert_eq!(
            m.loc_rib.get(&host(last).prefix).unwrap().validation_state,
            RpkiValidation::Valid,
            "aspa_first={aspa_first}"
        );
    }
}

#[test]
fn sparse_aspa_update_skips_unaffected_prefix_refresh() {
    let mut m = delta_manager();
    m.handle_aspa_cache_update(provenance_aspa(65002), None);
    let rows: Vec<_> = (0..32).map(|i| path(A, i, 65002)).collect();
    insert_routes(&mut m, A, rows);
    let new_table = Arc::new(rustbgpd_rpki::AspaTable::new(vec![
        rustbgpd_rpki::AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        },
        rustbgpd_rpki::AspaRecord {
            customer_asn: 64999,
            provider_asns: vec![1],
        },
    ]));
    VALIDATION_WORK.set((0, 0));
    ASPA_PREFIX_REFRESHES.set(0);
    m.handle_aspa_cache_update(
        new_table,
        Some(crate::fast_hash::AspaAsnSet::from_iter([64999])),
    );
    assert_eq!(
        ASPA_PREFIX_REFRESHES.get(),
        0,
        "an unaffected sparse update refreshed exact prefixes across announcing peers"
    );
    assert_eq!(
        VALIDATION_WORK.get().1,
        32,
        "each route still gets one customer-ASN filter visit"
    );
}

#[test]
fn mixed_vrp_delta_log_counts_only_vrp_revalidations() {
    use crate::manager::tests::{CaptureSubscriber, CapturedFields};

    let mut m = delta_manager();
    m.handle_rpki_cache_update(delta_table(&[]), None);
    m.handle_aspa_cache_update(provenance_aspa(65002), None);
    let page = u32::try_from(PAGE).unwrap();
    let target = path(A, 0, 65002);
    let target_key = target.prefix;
    let rows: Vec<_> = (0..=page).map(|i| path(A, i, 65002)).collect();
    insert_routes(&mut m, A, rows);
    m.start_aspa_walk(provenance_aspa(65005), None, None);
    assert!(m.validation_walk.is_some(), "the ASPA sweep stays open");

    let Prefix::V4(prefix) = target_key else {
        unreachable!();
    };
    let vrp = delta_vrp(prefix.addr, prefix.len, prefix.len, 65003);
    let table = delta_table(std::slice::from_ref(&vrp));

    let events = Arc::new(std::sync::Mutex::new(Vec::<CapturedFields>::new()));
    let _subscriber = CaptureSubscriber {
        level: tracing::Level::INFO,
        events: Arc::clone(&events),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    m.start_vrp_walk(table, Some(vec![vrp]), None);
    while m.advance_validation_walk() {}

    let logs = events.lock().unwrap();
    let aspa = logs
        .iter()
        .find(|row| row.0.contains_key("invalid_hop_routes"))
        .unwrap();
    assert_eq!(aspa.0["routes_scanned"], (page + 1).to_string());
    assert_eq!(aspa.0["routes_revalidated"], (page + 1).to_string());
    assert_eq!(aspa.0["invalid_hop_routes"], (page + 1).to_string());
    let rpki = logs
        .iter()
        .find(|row| {
            row.0
                .get("message")
                .is_some_and(|message| message.contains("RPKI cache update re-validation complete"))
        })
        .expect("terminal RPKI validation log");
    assert_eq!(
        rpki.0.get("routes_revalidated").map(String::as_str),
        Some("1"),
        "ASPA-only sweep visits were counted as VRP revalidations: {:?}",
        rpki.0
    );
}

/// Every stored verdict and every winner must match a fresh validation.
fn assert_fresh(m: &mut RibManager, seed: u32, round: u32) {
    use crate::manager::helpers::{validate_route_aspa, validate_route_rpki};

    let contexts = crate::route::AspaContextId::snapshot();
    let mut all = HashSet::new();
    for rib in m.ribs.values() {
        for r in (0..rib.unicast_slot_count()).filter_map(|s| rib.unicast_slot(s)) {
            let fresh = (
                validate_route_rpki(r, m.vrp_table.as_deref().unwrap(), m.local_as),
                validate_route_aspa(r, m.aspa_table.as_deref().unwrap(), &contexts),
            );
            assert_eq!(
                (r.validation_state, r.aspa_state),
                fresh,
                "seed={seed} round={round} {} id={}",
                r.prefix,
                r.path_id
            );
            all.insert(r.prefix);
        }
    }
    let stale = m.recompute_best(&all);
    assert!(stale.is_empty(), "seed={seed} round={round}: {stale:?}");
}

/// Sources that differ in local role, Add-Path siblings, sparse and full
/// updates of both kinds, and paths replaced or withdrawn between pages.
#[test]
fn random_multi_source_walks_match_fresh_validation() {
    use rustbgpd_wire::BgpRole;

    let n = 3 * u32::try_from(PAGE).unwrap() / 2;
    let route = |source: Ipv4Addr, i: u32, id: u32, pick: u32| {
        let provider = 65002 + pick % 3;
        let mut r = make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32),
            source,
            vec![provider, 65003 + pick % 5, 65003 + pick % 2],
        );
        r.path_id = id;
        r.aspa_context =
            crate::route::AspaContextId::intern(rustbgpd_wire::AspaValidationContext {
                neighbor_asn: Some(provider),
                local_role: (source == B).then_some(BgpRole::Customer),
                first_as_check_exempt: false,
            });
        r
    };
    let table = |pick: u32| {
        Arc::new(rustbgpd_rpki::AspaTable::new(
            [65003, 65004]
                .map(|customer_asn| rustbgpd_rpki::AspaRecord {
                    customer_asn,
                    provider_asns: vec![65002 + (pick + customer_asn) % 5],
                })
                .to_vec(),
        ))
    };
    for seed in [0x2807_u32, 1, 42, 0xdead_beef, 0x5eed] {
        let mut rng = seed;
        let mut next = || {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            rng >> 8
        };
        let mut m = delta_manager();
        m.handle_rpki_cache_update(delta_table(&[]), None);
        m.handle_aspa_cache_update(table(0), None);
        for source in [A, B] {
            let rows = (0..n)
                .flat_map(|i| [(i, 0), (i, 7)])
                .map(|(i, id)| route(source, i, id, next()))
                .collect();
            routes(&mut m, source, rows);
        }
        for round in 1..=4 {
            let vrps = [delta_vrp(
                Ipv4Addr::from(0x0a00_0000),
                22,
                32,
                65003 + next() % 2,
            )];
            let mut updates = [
                RibUpdate::RpkiCacheUpdate {
                    table: delta_table(&vrps),
                    // A changed range of the same shape covers the old entry.
                    delta: (next() % 2 == 0).then(|| vrps.to_vec()),
                    admission: None,
                },
                RibUpdate::AspaTableUpdate {
                    table: table(round),
                    changed_customer_asns: (next() % 2 == 0)
                        .then(|| [65003, 65004].into_iter().collect()),
                    admission: None,
                },
            ];
            if next() % 2 == 0 {
                updates.reverse();
            }
            for update in updates {
                m.handle_update(update);
            }
            loop {
                for _ in 0..16 {
                    let i = next() % n;
                    let source = if next() % 2 == 0 { A } else { B };
                    if next() % 4 == 0 {
                        withdraw(&mut m, source, host(i).prefix);
                    } else {
                        let id = if next() % 2 == 0 { 0 } else { 7 };
                        routes(&mut m, source, vec![route(source, i, id, next())]);
                    }
                }
                if !m.advance_validation_walk() {
                    break;
                }
            }
            assert_fresh(&mut m, seed, round);
        }
    }
}
