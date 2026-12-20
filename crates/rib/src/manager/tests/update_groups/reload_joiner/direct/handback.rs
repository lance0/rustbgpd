//! A failed shared delivery must leave the member on OLD until its own command.
use super::*;
use crate::manager::tests::grouped_move_work::measured;

mod destinations;
mod dirty_reconcile;
mod dual_stack;
mod live_replay;

const N: u32 = 1536;

/// Count the caller's remaining commands too: an empty commit-turn resync
/// count alone missed the last member doing a full recapture and resend.
#[tokio::test(start_paused = true)]
async fn finished_joiners_need_no_extra_table_walk() {
    let mut costs = Vec::new();
    for k in [8, 32] {
        let (mut m, mut feeds, case) = setup(1, k, 1);
        let joiners: Vec<_> = (0..k).map(joiner).collect();
        let target = &case.table.policies[1];
        let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
        let reply = submit(&mut m, &peers, target, false);
        assert!(m.accepted_reload_build());
        m.advance_first_group_build();
        for feed in &mut feeds {
            feed.held = None;
        }
        for &peer in &joiners {
            finish_replay(&mut m, &mut feeds, peer);
        }
        exact(&feeds, &case.table.wire(OLD, None), &joiners);

        // A source update after replay but before publication must reach
        // every writer and be present in the repaired destination.
        churn_fixture_source(
            &mut m,
            vec![make_route_with_lp(row(5), OVERLAP_SOURCE, 150)],
            vec![Prefix::V4(row(6))],
        );
        feeds.iter_mut().for_each(Feed::read);
        exact(&feeds, &expected(&case, OLD, &[(5, 150)], &[6]), &joiners);
        let before = m.adj_rib_out_commit_stats.group_capture_projections;
        let back = finish(&mut m, reply);
        let mut rows = 0;
        for &peer in &back {
            let ((), work) = measured(|| retry(&mut m, peer, target, false));
            rows += work.total("resync table rows");
            feeds.iter_mut().for_each(Feed::read);
        }
        let captures = m.adj_rib_out_commit_stats.group_capture_projections - before;
        let mut largest = 0;
        while m.optional_destination_retirement_active() {
            largest = largest.max(m.advance_optional_destination_retirement());
        }
        costs.push((back.len(), captures, rows, largest));
        settle(&mut m, &mut feeds);
        exact(&feeds, &expected(&case, NEW, &[(5, 150)], &[6]), &joiners);
        assert!(feeds.iter().all(|f| f.sent[1] == 1));

        // The next forward reload must see a single, fully moved group.
        let next = submit(&mut m, &peers, &case.table.policies[0], false);
        assert!(m.accepted_reload_build());
        assert_eq!(finish(&mut m, next), Vec::<PeerId>::new());
        settle(&mut m, &mut feeds);
        exact(&feeds, &expected(&case, OLD, &[(5, 150)], &[6]), &joiners);
    }
    assert_eq!(
        costs,
        [(0, 0, 0, crate::loc_rib::REGISTRATION_PAGE_SIZE); 2]
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Miss {
    Behind,
    Reject,
    Full,
    RejectPcb,
}

fn receivers(
    table: &Table,
    affected: usize,
    healthy: usize,
    miss: Miss,
) -> (RibManager, Vec<Feed>) {
    grouped_receivers(table, affected, healthy, miss, |_| 0)
}

fn grouped_receivers(
    table: &Table,
    affected: usize,
    healthy: usize,
    miss: Miss,
    shape: impl Fn(usize) -> usize,
) -> (RibManager, Vec<Feed>) {
    let (mut m, mut feeds) = fleet(&Table::one_row(0), 0, None);
    m.first_group_build_min_routes = N as usize;
    m.initial_member_replays.min_routes = Some(N as usize);
    let encoder = MockExactExportEncoder::accepting(1);
    // Cohorts run by source group ID, assigned in registration order.
    let mut order: Vec<_> = (0..affected + healthy).collect();
    order.sort_by_key(|&i| shape(i));
    for i in order {
        let (messages, feed) = session(joiner(i), 0, &table.policies[0], None);
        for mut msg in messages {
            if let RibUpdate::PeerUp {
                per_client_best,
                is_ebgp,
                route_reflector_client,
                interpret_rfc1997,
                sendable_families,
                ..
            } = &mut msg
            {
                let group = shape(i);
                *per_client_best = miss == Miss::RejectPcb;
                *is_ebgp = *per_client_best || group & 1 != 0;
                *route_reflector_client = !*is_ebgp;
                *interpret_rfc1997 = group & 2 == 0;
                if group & 4 != 0 {
                    *sendable_families = dual_stack_sendable();
                }
            }
            if matches!(miss, Miss::Reject | Miss::RejectPcb)
                && i < affected
                && let RibUpdate::SetPeerExportEncoder {
                    encoder: installed, ..
                } = &mut msg
            {
                *installed = encoder.clone();
            }
            m.handle_update(msg);
        }
        feeds.push(feed);
    }
    feeds.sort_by_key(|f| f.peer);
    m.advance_pending_initial_registration();
    for page in (0..table.rows).step_by(512) {
        let rows = (page..table.rows.min(page + 512))
            .map(|i| {
                make_route_with_lp(
                    row(i),
                    OVERLAP_SOURCE,
                    if table.is_denied(i) { 25 } else { 100 },
                )
            })
            .collect();
        churn_fixture_source(&mut m, rows, vec![]);
        feeds.iter_mut().for_each(Feed::read);
    }
    if matches!(miss, Miss::Reject | Miss::RejectPcb) {
        encoder.set_profile(2, [ExactExportKey::Unicast(Prefix::V4(row(0)), 0)]);
    }
    for f in &mut feeds {
        f.sent = [0; 3];
    }
    exact(&feeds, &table.wire(OLD, None), &[]);
    (m, feeds)
}

fn miss_during_build(m: &mut RibManager, feeds: &mut [Feed], d: usize, miss: Miss) {
    if miss != Miss::Reject {
        for f in &mut feeds[..d] {
            f.full = true;
        }
        for n in 0..8 {
            let route = make_route_with_lp(row(2), OVERLAP_SOURCE, 101 - n % 2);
            churn_fixture_source(m, vec![route], vec![]);
            feeds.iter_mut().for_each(Feed::read);
        }
        assert!(feeds[..d].iter().all(|f| f.rx.capacity() == 0));
        if miss == Miss::Behind {
            churn_fixture_source(m, vec![], vec![Prefix::V4(row(4))]);
            for f in &mut *feeds {
                f.full = false;
                f.read();
            }
        }
    }
    assert_eq!(
        m.dirty_peers.len(),
        if miss == Miss::Behind { d } else { 0 }
    );
    for f in feeds {
        f.sent = [0; 3];
    }
}

fn finish(m: &mut RibManager, mut reply: Reply) -> Vec<PeerId> {
    for _ in 0..64 {
        let before = m.adj_rib_out_commit_stats.group_capture_projections;
        let ((), work) = measured(|| m.advance_first_group_build());
        if let Some(back) = reply.poll() {
            assert_eq!(
                (
                    work.total("resync winner rows"),
                    work.total("resync table rows"),
                    m.adj_rib_out_commit_stats.group_capture_projections - before
                ),
                (0, 0, 0),
                "table work in shared commit"
            );
            return back;
        }
    }
    panic!("no batch reply");
}

fn retry(m: &mut RibManager, peer: PeerId, policy: &PolicyChain, restore: bool) {
    let (reply, mut result) = oneshot::channel();
    let replacements = batch_replacements(&[peer], policy);
    m.handle_update(if restore {
        RibUpdate::RestorePacedExportPolicies {
            replacements,
            cost: None,
            reply,
        }
    } else {
        RibUpdate::ApplyPacedExportPolicies {
            replacements,
            cost: None,
            reply,
        }
    });
    let receipt = result.try_recv().unwrap().unwrap();
    assert_eq!(receipt.applied, 1);
    assert_eq!(receipt.pending, Vec::<PeerId>::new());
}

fn submit(m: &mut RibManager, peers: &[PeerId], policy: &PolicyChain, restore: bool) -> Reply {
    for &peer in peers {
        m.handle_update(RibUpdate::SetPeerSessionExportPolicy {
            peer,
            session_id: 0,
            export_policy: Some(policy.clone()),
        });
    }
    let replacements = batch_replacements(peers, policy);
    if restore {
        let (reply, rx) = oneshot::channel();
        m.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
        Reply::Restore(rx)
    } else {
        let (reply, rx) = oneshot::channel();
        m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
        Reply::Batch(rx)
    }
}

fn exercise(d: usize, miss: Miss, healthy: usize, restore: bool) {
    let table = Table::one_row(N + 1);
    let target = &table.policies[1];
    let (mut m, mut feeds) = receivers(&table, d, healthy, miss);
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    let old = m.grouped_member_of(peers[0]).unwrap();
    let before: BTreeSet<_> = m.group_ribs.keys().copied().collect();
    let reply = submit(&mut m, &peers, target, restore);
    assert!(m.accepted_reload_build());
    m.advance_first_group_build();
    miss_during_build(&mut m, &mut feeds, d, miss);
    let back = finish(&mut m, reply);
    assert_eq!(back, peers[..d]);
    assert!(back.iter().all(|&p| m.grouped_member_of(p) == Some(old)));
    assert_eq!(
        m.authoritative_transition_receipts
            .last()
            .unwrap()
            .shared_members,
        healthy
    );
    for f in &mut feeds[d..] {
        f.read();
        assert_eq!(f.sent, [1, 0, 0]);
    }
    if healthy == 0 {
        assert!(m.optional_destination_retirement_active());
        let mut pages = 0;
        while m.optional_destination_retirement_active() {
            pages += 1;
            assert!(
                m.advance_optional_destination_retirement()
                    <= crate::loc_rib::REGISTRATION_PAGE_SIZE
            );
        }
        assert!(pages > 1);
        assert_eq!(
            m.group_ribs.keys().copied().collect::<BTreeSet<_>>(),
            before
        );
    }
    for peer in back {
        retry(&mut m, peer, target, restore);
    }
    let cause = match miss {
        Miss::Behind => "already_dirty",
        Miss::Reject | Miss::RejectPcb => "exact_export",
        Miss::Full => "writer_unavailable",
    };
    let counts: BTreeMap<_, _> = metrics(&m.metrics)
        .into_iter()
        .filter(|(k, _)| k.ends_with("/authoritative_cohort"))
        .collect();
    assert_eq!(
        counts,
        BTreeMap::from([(
            format!("{cause}/authoritative_cohort"),
            f64::from(u32::try_from(d).unwrap())
        )])
    );
    assert_eq!(m.dirty_peers.len(), if miss == Miss::Full { d } else { 0 });
    settle(&mut m, &mut feeds);
    let mut expected = table.wire(NEW, None);
    if miss == Miss::Behind {
        expected.remove(&Prefix::V4(row(4)));
    }
    exact(&feeds[d..], &expected, &[]);
    if miss == Miss::Reject {
        let key = Prefix::V4(row(0));
        expected.remove(&key);
        for peer in &peers[..d] {
            assert!(m.peer_unexportable[peer].contains(&ExactExportKey::Unicast(key, 0)));
        }
    }
    exact(&feeds[..d], &expected, &[]);
    assert!(m.dirty_peers.is_empty());
}

#[tokio::test(start_paused = true)]
async fn behind_before_reservation() {
    for d in [8, 32] {
        for restore in [false, true] {
            exercise(d, Miss::Behind, 2, restore);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn exact_refusal_during_reservation() {
    for d in [8, 32] {
        for restore in [false, true] {
            exercise(d, Miss::Reject, 2, restore);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn full_writer_gets_one_attempt_then_normal_recovery() {
    for d in [8, 32] {
        for restore in [false, true] {
            exercise(d, Miss::Full, 2, restore);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn intervening_changes_reach_the_lagging_writer_once_under_the_new_policy() {
    let table = Table::one_row(N + 2);
    let target = &table.policies[1];
    let (mut m, mut feeds) = receivers(&table, 1, 1, Miss::Behind);
    let pending = accept(&mut m, &feeds, target);
    m.advance_first_group_build();
    miss_during_build(&mut m, &mut feeds, 1, Miss::Behind);
    let peer = feeds[0].peer;
    assert_eq!(finish(&mut m, Reply::Batch(pending.0)), [peer]);
    let changed = Prefix::V4(row(0));
    let gone = Prefix::V4(row(3));
    churn_fixture_source(
        &mut m,
        vec![make_route_with_lp(row(0), OVERLAP_SOURCE, 150)],
        vec![gone],
    );
    assert!(
        feeds[0].rx.is_empty(),
        "a dirty member cannot take a partial delta"
    );
    retry(&mut m, peer, target, false);
    assert!(
        m.is_initial_member_replay(peer),
        "writer drained before retry"
    );
    let (mut announcements, mut withdrawals) = (0, 0);
    for _ in 0..64 {
        m.wake_initial_member_replay();
        m.service_initial_member_replay();
        while let Ok(update) = feeds[0].rx.try_recv().map(delivered) {
            for r in update.announce.iter().filter(|r| r.prefix == changed) {
                announcements += 1;
                assert_eq!(r.communities(), &[NEW]);
                assert_eq!(r.local_pref(), 150);
            }
            withdrawals += update
                .unicast_withdrawals()
                .filter(|&&(prefix, _)| prefix == gone)
                .count();
            feeds[0].fold(&update);
        }
        if !m.is_initial_member_replay(peer) {
            break;
        }
    }
    assert!(!m.is_initial_member_replay(peer));
    assert_eq!((announcements, withdrawals), (1, 1));
    feeds[1].read();
    let mut expected = table.wire(NEW, None);
    expected.remove(&gone);
    expected.remove(&Prefix::V4(row(4)));
    expected.get_mut(&changed).unwrap().3 = 150;
    exact(&feeds, &expected, &[]);
    assert!(m.dirty_peers.is_empty());
}

#[tokio::test(start_paused = true)]
async fn all_refused_per_client_best_retires_winners_and_denials_in_pages() {
    let table = Table::denials(N * 2, N);
    let (mut m, mut feeds) = receivers(&table, 2, 0, Miss::RejectPcb);
    let target = &table.policies[1];
    let peers: Vec<_> = feeds.iter().map(|feed| feed.peer).collect();
    let (mut rx, _) = accept(&mut m, &feeds, target);
    assert_eq!(rx.try_recv().unwrap().unwrap(), peers);
    assert!(m.optional_destination_retirement_active());
    let mut pages = 0;
    while m.optional_destination_retirement_active() {
        assert!(
            m.advance_optional_destination_retirement() <= crate::loc_rib::REGISTRATION_PAGE_SIZE
        );
        pages += 1;
    }
    assert!(pages >= 3);
    for peer in peers {
        retry(&mut m, peer, target, false);
    }
    settle(&mut m, &mut feeds);
    let mut expected = table.wire(NEW, None);
    expected.remove(&Prefix::V4(row(0)));
    exact(&feeds, &expected, &[]);
}

#[tokio::test(start_paused = true)]
async fn nobody_moved_retires_the_unused_destination_in_pages() {
    for miss in [Miss::Behind, Miss::Reject] {
        exercise(2, miss, 0, false);
    }
}
