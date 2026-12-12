use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE as PAGE;
use rustbgpd_rpki::VrpTable;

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
    assert!(m.vrp_walk.is_some());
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
    while m.advance_vrp_walk() {}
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
            assert!(m.advance_vrp_walk());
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
        if !m.advance_vrp_walk() {
            break;
        }
    }
    assert!(m.vrp_walk.is_none());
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
    while m.advance_vrp_walk() {}
    assert_eq!(rpki_states(&m), rpki_states(&oracle));
}
