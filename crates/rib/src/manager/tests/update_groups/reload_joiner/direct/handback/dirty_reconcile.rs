//! A slow writer handed back to a paced policy command already owns its OLD keys.
use super::*;

const ROWS: usize = 32_768;

fn blocked(writers: usize, refuse: bool) -> (RibManager, Vec<Feed>) {
    let table = Table::one_row(u32::try_from(ROWS).unwrap());
    let (mut m, mut feeds) = fleet(&table, writers + 1, None);
    if refuse {
        m.pending_group_admitted.set_test_daemon_limit(0);
    }
    miss_during_build(&mut m, &mut feeds, writers, Miss::Full);
    // One more change while still full captures the actual OLD before the move.
    churn_fixture_source(
        &mut m,
        vec![make_route_with_lp(row(2), OVERLAP_SOURCE, 101)],
        vec![],
    );
    feeds.last_mut().unwrap().read();
    let deny = deny_all_chain();
    let mut pending = accept(&mut m, &feeds, &deny);
    let (back, _) = commit(&mut m, &mut pending);
    assert_eq!(
        back,
        feeds[..writers].iter().map(|f| f.peer).collect::<Vec<_>>()
    );
    for peer in back {
        assert!(m.dirty_peers.contains(&peer));
        assert_eq!(m.pending_group_admitted.get(&peer).is_none(), refuse);
        if !refuse {
            m.replacement_readiness_test_hook = Some(Arc::new(|stage| {
                assert_ne!(stage, "fallback_baseline", "copied the old group table");
            }));
        }
        let ((), work) = measured(|| retry(&mut m, peer, &deny, false));
        m.replacement_readiness_test_hook = None;
        assert_eq!(work.total("resync winner rows"), 0);
        assert_eq!(work.total("resync table rows"), 0);
    }
    let healthy = feeds.last_mut().unwrap();
    healthy.read();
    assert!(healthy.wire.is_empty());
    assert_eq!(healthy.sent[1], ROWS);
    (m, feeds)
}

fn partial() -> (RibManager, Vec<Feed>) {
    let (mut m, mut feeds) = blocked(1, false);
    let f = &mut feeds[0];
    assert!(m.is_initial_member_replay(f.peer));
    assert!(m.optional_destination_retirement_active());
    while m.optional_destination_retirement_active() {
        assert!(
            m.advance_optional_destination_retirement() <= crate::loc_rib::REGISTRATION_PAGE_SIZE
        );
    }
    f.full = false;
    f.read();
    // The deny-all table is empty. Its ordered pass can finish without
    // sending anything. Interrupt the replay at its first withdrawal page.
    assert_eq!(f.sent[1], 0);
    for _ in 0..4096 {
        m.wake_initial_member_replay();
        assert!(m.service_initial_member_replay());
        f.read();
        if f.sent[1] != 0 {
            break;
        }
    }
    assert!(m.is_initial_member_replay(f.peer));
    assert!((1..=crate::loc_rib::REGISTRATION_PAGE_SIZE).contains(&f.sent[1]));
    assert_eq!(
        m.pending_group_admitted.get(&f.peer).unwrap().len(),
        f.wire.len()
    );
    (m, feeds)
}

#[tokio::test(start_paused = true)]
async fn a_new_session_does_not_inherit_the_old_sweep() {
    let (mut m, mut feeds) = partial();
    let peer = feeds[0].peer;
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    assert!(!m.is_initial_member_replay(peer));
    assert!(!m.pending_group_admitted.contains_key(&peer));
    let (up, fresh) = session(peer, 1, &deny_all_chain(), None);
    feeds[0] = fresh;
    for msg in up {
        m.handle_update(msg);
    }
    settle(&mut m, &mut feeds);
    exact(&feeds, &Wire::new(), &[peer]);
    assert_eq!(feeds[0].sent[1], 0);
}

fn redirect(refuse_page: bool) {
    let (mut m, mut feeds) = partial();
    let peer = feeds[0].peer;
    // One route that is still on this writer is in neither group's table.
    let gone = *feeds[0].wire.keys().next().unwrap();
    // New keys outside the old proof require space on the first repair pages.
    let n = u32::try_from(ROWS).unwrap();
    let fresh = (n..n + 2048).map(|i| make_route_with_lp(row(i), OVERLAP_SOURCE, 100));
    churn_fixture_source(&mut m, fresh.collect(), vec![gone]);
    let table = Table::one_row(n + 2048);
    let target = &table.policies[1];
    let mut pending = accept(&mut m, &feeds, target);
    let (back, _) = commit(&mut m, &mut pending);
    assert_eq!(back, [peer]);
    let before = m.adj_rib_out_commit_stats.resync_builds;
    retry(&mut m, peer, target, false);
    assert!(m.is_initial_member_replay(peer));
    assert!(!m.pending_extra_withdraws.contains_key(&peer));
    if refuse_page {
        m.pending_group_admitted.fail_next_allocation_for_test();
        finish_replay(&mut m, &mut feeds, peer);
        assert!(m.group_recovery_fallback(peer).is_some());
        assert!(m.dirty_peers.contains(&peer));
        assert!(m.pending_group_admitted.contains_key(&peer));
    }
    settle(&mut m, &mut feeds);
    let mut want = table.wire(NEW, None);
    want.get_mut(&Prefix::V4(row(2))).unwrap().3 = 101;
    want.remove(&gone);
    exact(&feeds, &want, &[]);
    if !refuse_page {
        assert_eq!(m.adj_rib_out_commit_stats.resync_builds, before);
    }
}

#[tokio::test(start_paused = true)]
async fn reload_during_catchup_redirects_the_remaining_proof() {
    redirect(false);
}

#[tokio::test(start_paused = true)]
async fn refused_page_still_withdraws_keys_absent_from_both_tables() {
    redirect(true);
}

fn check_recovery(writers: usize) {
    let (mut m, mut feeds) = blocked(writers, false);
    let extras = m
        .pending_extra_withdraws
        .values()
        .map(|e| e.unicast.len())
        .sum::<usize>();
    let before = m.adj_rib_out_commit_stats.resync_builds;
    settle(&mut m, &mut feeds);
    exact(&feeds, &Wire::new(), &[]);
    for f in &feeds[..writers] {
        assert_eq!(f.sent[1], ROWS);
        assert!(!m.is_initial_member_replay(f.peer));
        assert!(!m.dirty_peers.contains(&f.peer));
    }
    assert_eq!(
        extras, 0,
        "withdrawal keys copied for {writers} blocked writers"
    );
    assert_eq!(m.adj_rib_out_commit_stats.resync_builds, before);
}

#[tokio::test(start_paused = true)]
async fn one_slow_writer_sweeps_its_proof() {
    check_recovery(1);
}

#[tokio::test(start_paused = true)]
async fn two_slow_writers_sweep_their_own_proofs() {
    check_recovery(2);
}

#[tokio::test(start_paused = true)]
async fn failed_proof_reservation_keeps_the_conservative_withdrawals() {
    let (mut m, mut feeds) = blocked(1, true);
    let peer = feeds[0].peer;
    assert_eq!(m.pending_extra_withdraws[&peer].unicast.len(), ROWS);
    settle(&mut m, &mut feeds);
    exact(&feeds, &Wire::new(), &[]);
    assert_eq!(feeds[0].sent[1], ROWS);
}
