//! The caller retries a partial joiner while its writer still holds the first page.
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

fn partial(rows: u32, deny: bool) -> (RibManager, Vec<Feed>, Table) {
    let mut case = case(2, &[], Quiet);
    case.table = Table::all_rows(rows);
    if deny {
        case.table.policies[1] = deny_all_chain();
    }
    let (mut m, mut feeds) = fleet(&case.table, 2, None);
    feeds.push(join(&mut m, &case, 0, 1));
    let mut reply = accept(&mut m, &feeds, &case.table.policies[1]);
    assert!(m.accepted_reload_build());
    assert_eq!(commit(&mut m, &mut reply), (vec![joiner(0)], [0; 2]));
    let gid = m.grouped_member_of(joiner(0)).unwrap();
    assert_eq!(m.group_ribs[&gid].members.len(), 1);
    assert!(m.is_initial_member_replay(joiner(0)));
    (m, feeds, case.table)
}

#[tokio::test(start_paused = true)]
async fn live_handback_neither_snapshots_nor_drops_the_whole_table() {
    let mut costs = Vec::new();
    for rows in [12_288, 24_576] {
        let (mut m, mut feeds, table) = partial(rows, false);
        let peer = joiner(0);
        let counts = Arc::new(std::sync::Mutex::new([0_usize; 2]));
        let log = counts.clone();
        m.replacement_readiness_test_hook = Some(Arc::new(move |stage| match stage {
            "fallback_baseline" => log.lock().unwrap()[0] += 1,
            "retirement" => log.lock().unwrap()[1] += 1,
            _ => {}
        }));
        let ((), work) = measured(|| retry(&mut m, peer, &table.policies[1], false));
        m.replacement_readiness_test_hook = None;
        assert_eq!(
            work.total("resync winner rows") + work.total("resync table rows"),
            0
        );
        assert!(m.is_member_reconcile(peer));
        assert!(m.outbound_operation_live(peer));
        assert_eq!(at(&mut feeds, peer).sent[2], 0);
        let mut peak = 0;
        while m.optional_destination_retirement_active() {
            peak = peak.max(m.advance_optional_destination_retirement());
        }
        costs.push((*counts.lock().unwrap(), peak));
        settle(&mut m, &mut feeds);
        let want = table.wire(NEW, None);
        exact(&feeds, &want, &[peer]);
        assert_eq!(at(&mut feeds, peer).at_marker, want);
    }
    assert_eq!(costs, [([0, 0], REGISTRATION_PAGE_SIZE); 2]);
}

#[tokio::test(start_paused = true)]
async fn live_handback_withdraws_only_admitted_keys_even_after_a_source_loss() {
    let (mut m, mut feeds, table) = partial(12_288, true);
    let peer = joiner(0);
    let f = at(&mut feeds, peer);
    let sent = f.wire.len();
    assert!((1..=REGISTRATION_PAGE_SIZE).contains(&sent));
    // One admitted route is absent from both group tables at handback.
    let gone = *f.wire.keys().next().unwrap();
    churn_fixture_source(&mut m, vec![], vec![gone]);
    retry(&mut m, peer, &table.policies[1], false);
    assert!(m.is_member_reconcile(peer));
    settle(&mut m, &mut feeds);
    exact(&feeds, &Wire::new(), &[peer]);
    let f = at(&mut feeds, peer);
    assert_eq!(f.sent, [sent, sent, 1]);
    assert!(f.at_marker.is_empty());
}

#[tokio::test(start_paused = true)]
async fn refused_growth_during_the_redirect_keeps_the_marker_owed() {
    let (mut m, mut feeds, table) = partial(12_288, false);
    let peer = joiner(0);
    retry(&mut m, peer, &table.policies[1], false);
    let gone = *at(&mut feeds, peer).wire.keys().next().unwrap();
    let fresh = row(table.rows);
    churn_fixture_source(
        &mut m,
        vec![make_route_with_lp(fresh, OVERLAP_SOURCE, 100)],
        vec![gone],
    );
    m.pending_group_admitted.fail_next_allocation_for_test();
    at(&mut feeds, peer).held = None;
    finish_replay(&mut m, &mut feeds, peer);
    assert!(m.group_recovery_fallback(peer).is_some());
    assert_eq!(at(&mut feeds, peer).sent[2], 0);
    settle(&mut m, &mut feeds);
    let mut want = Table::all_rows(table.rows + 1).wire(NEW, None);
    want.remove(&gone);
    exact(&feeds, &want, &[peer]);
    assert_eq!(at(&mut feeds, peer).at_marker, want);
}

#[tokio::test(start_paused = true)]
async fn replacement_session_does_not_inherit_the_partial_join() {
    let (mut m, mut feeds, table) = partial(12_288, true);
    let peer = joiner(0);
    retry(&mut m, peer, &table.policies[1], false);
    assert!(m.is_member_reconcile(peer));
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    assert_eq!(
        m.neighbor_rib_snapshot(peer).outbound_resync.dirty_secs,
        Some(5)
    );
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    assert!(!m.pending_group_admitted.contains_key(&peer));
    let (up, fresh) = session(peer, 1, &table.policies[1], None);
    *at(&mut feeds, peer) = fresh;
    for msg in up {
        m.handle_update(msg);
    }
    assert!(!m.neighbor_rib_snapshot(peer).outbound_resync.pending);
    settle(&mut m, &mut feeds);
    exact(&feeds, &Wire::new(), &[peer]);
    assert_eq!(at(&mut feeds, peer).sent, [0, 0, 1]);
}

#[tokio::test(start_paused = true)]
async fn alternating_policies_cannot_restart_the_partial_join_forever() {
    use crate::manager::initial_member_replay::MAX_REARMS;

    let (mut m, mut feeds, table) = partial(12_288, false);
    let peer = joiner(0);
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    for turn in 0..=MAX_REARMS {
        let restore = turn % 2 == 1;
        let policy = &table.policies[usize::from(!restore)];
        if turn > 0 {
            let reply = submit(&mut m, &peers, policy, restore);
            assert_eq!(finish(&mut m, reply), [peer]);
        }
        retry(&mut m, peer, policy, restore);
        if turn == MAX_REARMS {
            break;
        }
        while m.optional_destination_retirement_active() {
            m.advance_optional_destination_retirement();
        }
        at(&mut feeds, peer).held = None;
        feeds.iter_mut().for_each(Feed::read);
        let before = at(&mut feeds, peer).sent[0];
        for _ in 0..4 {
            m.wake_initial_member_replay();
            m.service_initial_member_replay();
            at(&mut feeds, peer).read();
            if at(&mut feeds, peer).sent[0] > before {
                break;
            }
        }
        assert!(at(&mut feeds, peer).sent[0] > before);
        assert!(m.eor.owes_peer(peer));
    }
    assert_eq!(metrics(&m.metrics).get("lag/grouped_resync"), Some(&1.0));
    settle(&mut m, &mut feeds);
    let want = table.wire(NEW, None);
    exact(&feeds, &want, &[peer]);
    assert_eq!(at(&mut feeds, peer).at_marker, want);
}

fn finish_sparse_redirect(m: &mut RibManager, feeds: &mut [Feed], want: &Wire) {
    let peer = joiner(0);
    at(feeds, peer).held = None;
    let shifts = || {
        crate::manager::slice_timing::group_work()
            .get("proof_keys_shifted_by_announce")
            .copied()
            .unwrap_or_default()
    };
    for _ in 0..512 {
        if !m.is_initial_member_replay(peer) {
            break;
        }
        m.wake_initial_member_replay();
        let before = shifts();
        m.service_initial_member_replay();
        assert!(shifts() - before <= REGISTRATION_PAGE_SIZE);
        at(feeds, peer).read();
    }
    assert!(!m.is_initial_member_replay(peer));
    assert_eq!(
        metrics(&m.metrics).get("group_changed/grouped_resync"),
        Some(&1.0)
    );
    assert_eq!(at(feeds, peer).sent[2], 0);
    settle(m, feeds);
    exact(feeds, want, &[peer]);
    assert_eq!(&at(feeds, peer).at_marker, want);
}

#[tokio::test(start_paused = true)]
async fn widening_a_sparse_source_does_not_shift_a_table_per_page() {
    for rows in [24_576, 49_152] {
        let mut case = case(2, &[], Quiet);
        case.table = Table::denials(rows, 0);
        let (mut m, mut feeds) = fleet(&case.table, 2, None);
        let new = community_chain(NEW);
        let mut want = case.table.wire(NEW, None);
        for start in (0..rows).step_by(1024) {
            let changes = (start..start + 1024)
                .step_by(2)
                .map(|i| {
                    want.get_mut(&Prefix::V4(row(i))).unwrap().3 = 50;
                    make_route_with_lp(row(i), OVERLAP_SOURCE, 50)
                })
                .collect();
            churn_fixture_source(&mut m, changes, vec![]);
            feeds.iter_mut().for_each(Feed::read);
        }
        let peer = joiner(0);
        feeds.push(join(&mut m, &case, 0, 1));
        let mut reply = accept(&mut m, &feeds, &new);
        assert_eq!(commit(&mut m, &mut reply).0, [peer]);
        retry(&mut m, peer, &new, false);
        finish_sparse_redirect(&mut m, &mut feeds, &want);
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_proof_can_lag_a_growing_or_same_sized_source() {
    for replace in [false, true] {
        let mut case = case(2, &[], Quiet);
        let rows = 12_288;
        case.table = Table::all_rows(rows);
        let (mut m, mut feeds) = fleet(&case.table, 2, None);
        let peer = joiner(0);
        feeds.push(join(&mut m, &case, 0, 1));
        // OLD and NEW will both contain every live prefix. Neither table
        // tells us which prefixes the joiner can admit with its bit mask.
        let mut want = Table::all_rows(rows * 2).wire(NEW, None);
        for start in (0..rows).step_by(512) {
            let additions = (start..start + 512)
                .map(|i| make_route_with_lp(row(rows + i), OVERLAP_SOURCE, 100))
                .collect();
            let mut gone = Vec::new();
            if replace {
                for i in start..start + 512 {
                    let prefix = Prefix::V4(row(i));
                    want.remove(&prefix);
                    gone.push(prefix);
                }
            }
            churn_fixture_source(&mut m, additions, gone);
            feeds.iter_mut().for_each(Feed::read);
        }
        let new = &case.table.policies[1];
        let mut reply = accept(&mut m, &feeds, new);
        assert_eq!(commit(&mut m, &mut reply).0, [peer]);
        retry(&mut m, peer, new, false);
        finish_sparse_redirect(&mut m, &mut feeds, &want);
    }
}

#[tokio::test(start_paused = true)]
async fn rollback_redirects_the_join_again_before_its_marker() {
    rollback_redirect(false).await;
    rollback_redirect(true).await;
}

async fn rollback_redirect(remark: bool) {
    let (mut m, mut feeds, table) = partial(12_288, false);
    let peer = joiner(0);
    retry(&mut m, peer, &table.policies[1], false);
    assert!(m.is_member_reconcile(peer));
    // No writer progress: rolling back must not restart the dirty episode.
    tokio::time::advance(std::time::Duration::from_secs(5)).await;
    let age = |m: &RibManager| {
        (
            m.neighbor_rib_snapshot(peer).outbound_resync.dirty_secs,
            m.outbound_convergence().oldest_pending_secs,
        )
    };
    assert_eq!(age(&m), (Some(5), 5));
    while m.optional_destination_retirement_active() {
        m.advance_optional_destination_retirement();
    }
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    let old = &table.policies[0];
    let reply = submit(&mut m, &peers, old, true);
    assert_eq!(finish(&mut m, reply), [peer]);
    if remark {
        assert!(m.mark_outbound_dirty(peer));
    }
    retry(&mut m, peer, old, true);
    assert!(m.is_member_reconcile(peer));
    let after_rollback = age(&m);
    settle(&mut m, &mut feeds);
    let want = table.wire(OLD, None);
    exact(&feeds, &want, &[peer]);
    assert_eq!(at(&mut feeds, peer).at_marker, want);
    assert_eq!(age(&m), (None, 0));
    assert_eq!(after_rollback, (Some(5), 5));
    assert!(m.mark_outbound_dirty(peer));
    assert_eq!(age(&m), (Some(0), 0));
}
