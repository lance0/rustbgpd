//! Distinct source groups share one policy command and one retirement budget.
mod publication;

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE as PAGE;
use crate::manager::first_group_order::Intake;

fn shared(m: &RibManager) -> usize {
    m.authoritative_transition_receipts
        .last()
        .unwrap()
        .shared_members
}

fn refused_groups(
    failed: usize,
    healthy: usize,
    healthy_first: bool,
    restore: bool,
) -> (RibManager, Vec<Feed>, Table) {
    let table = Table::one_row(N + 1);
    let (mut m, feeds) = grouped_receivers(&table, failed, healthy, Miss::Reject, |i| {
        if healthy_first && i >= failed {
            0
        } else {
            i.min(failed) + usize::from(healthy_first)
        }
    });
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    let groups: Vec<_> = peers
        .iter()
        .map(|&p| m.grouped_member_of(p).unwrap())
        .collect();
    assert_eq!(
        groups.iter().collect::<BTreeSet<_>>().len(),
        failed + usize::from(healthy != 0)
    );
    if healthy != 0 {
        assert_eq!(groups[failed] < groups[0], healthy_first);
    }
    let mut reply = submit(&mut m, &peers, &table.policies[1], restore);
    let back = reply.poll().unwrap_or_else(|| finish(&mut m, reply));
    assert_eq!(back, peers[..failed]);
    assert_eq!(shared(&m), healthy);
    for (i, peer) in peers.into_iter().enumerate() {
        assert_eq!(m.grouped_member_of(peer) == Some(groups[i]), i < failed);
    }
    assert_eq!(
        m.optional_destination_retirement
            .as_ref()
            .unwrap()
            .detached
            .len(),
        failed
    );
    (m, feeds, table)
}

#[tokio::test(start_paused = true)]
async fn failed_groups_do_not_cost_a_healthy_group_its_shared_move() {
    for healthy in [8, 32] {
        for failed in [1, 2] {
            for first in [false, true] {
                for restore in [false, true] {
                    let (mut m, mut feeds, table) = refused_groups(failed, healthy, first, restore);
                    feeds.iter_mut().for_each(Feed::read);
                    assert!(feeds[failed..].iter().all(|f| f.sent == [1, 0, 0]));
                    exact(&feeds[failed..], &table.wire(NEW, None), &[]);
                    exact(&feeds[..failed], &table.wire(OLD, None), &[]);
                    assert!(!metrics(&m.metrics).contains_key("slot_busy/authoritative_cohort"));
                    while m.optional_destination_retirement_active() {
                        m.advance_optional_destination_retirement();
                    }
                    for f in &feeds[..failed] {
                        retry(&mut m, f.peer, &table.policies[1], restore);
                    }
                    settle(&mut m, &mut feeds);
                    let mut expected = table.wire(NEW, None);
                    expected.remove(&Prefix::V4(row(0)));
                    exact(&feeds[..failed], &expected, &[]);
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unused_tables_share_one_physical_page_per_turn() {
    for failed in [1, 2, 8] {
        let (mut m, _feeds, _) = refused_groups(failed, 0, false, false);
        let mut peak = 0;
        let mut slots = 0;
        slice_timing::take_first_group_retirement_work();
        while m.optional_destination_retirement_active() {
            let charged = m.advance_optional_destination_retirement();
            let [visited, denied, displaced] = slice_timing::take_first_group_retirement_work();
            assert!(visited + denied + displaced <= charged && charged <= PAGE);
            peak = peak.max(visited);
            slots += visited;
        }
        assert_eq!(peak, PAGE);
        assert!(slots >= failed * (N as usize + 1));
    }
}

#[tokio::test(start_paused = true)]
async fn pending_registration_and_next_command_wait_for_the_whole_retirement() {
    let (mut m, mut feeds, table) = refused_groups(2, 0, false, false);
    let peer = joiner(8);
    let (messages, mut joining) = session(peer, 0, &table.policies[1], None);
    for message in messages {
        m.handle_update(message);
    }
    assert!(m.pending_initial_registrations.contains(&peer));
    let gone = feeds.pop().unwrap().peer;
    let down = RibUpdate::PeerDown {
        peer: gone,
        session_id: 0,
    };
    assert!(matches!(m.first_group_primary_intake(&down), Intake::Apply));
    m.handle_update(down);
    let (reply, rx) = oneshot::channel();
    let reload = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&[feeds[0].peer], &table.policies[1]),
        reply,
    };
    assert!(matches!(
        m.first_group_primary_intake(&reload),
        Intake::Retain
    ));
    m.retain_first_group_intent(reload);
    while m.optional_destination_retirement_active() {
        assert!(m.take_first_group_deferred_intent().is_none());
        assert!(matches!(
            m.first_group_primary_intake(&RibUpdate::test_begin_close()),
            Intake::Hold
        ));
        m.advance_pending_initial_registration();
        assert!(m.first_group_build.is_none());
        assert!(joining.rx.is_empty());
        m.advance_optional_destination_retirement();
    }
    let next = m.take_first_group_deferred_intent().unwrap();
    m.handle_update(next);
    let mut reply = Reply::Batch(rx);
    let back = reply.poll().unwrap_or_else(|| finish(&mut m, reply));
    assert_eq!(back, [feeds[0].peer]);
    assert!(m.grouped_member_of(gone).is_none());
    for _ in 0..128 {
        if m.optional_destination_retirement_active() {
            m.advance_optional_destination_retirement();
        } else if m.registration_runnable() || m.first_group_build.is_some() {
            m.advance_pending_initial_registration();
        } else {
            break;
        }
    }
    settle(&mut m, std::slice::from_mut(&mut joining));
    exact(&[joining], &table.wire(NEW, None), &[peer]);
    assert!(m.first_group_slot_available());
    assert!(matches!(
        m.first_group_primary_intake(&RibUpdate::test_begin_close()),
        Intake::Apply
    ));
}

/// The batch hands every mover back. One published destination has a
/// waiting registration; any other destination starts retiring immediately.
fn waiting_destination(failed: usize) -> (RibManager, Vec<Feed>, Table, Feed, usize) {
    let table = Table::one_row(N + 1);
    let (mut m, feeds) = grouped_receivers(&table, failed, 0, Miss::Reject, |i| i);
    let target = &table.policies[1];
    let (messages, waiting) = session(joiner(9), 0, target, None);
    // Keep the registration queued without starting a private build.
    m.paced_policy_destination = Some(usize::MAX);
    for message in messages {
        m.handle_update(message);
    }
    m.paced_policy_destination = None;
    assert!(m.pending_initial_registrations.contains(&waiting.peer));
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    let mut reply = submit(&mut m, &peers, target, false);
    assert_eq!(reply.poll().unwrap_or_else(|| finish(&mut m, reply)), peers);
    let mut empty = m
        .group_ribs
        .iter()
        .filter(|(_, group)| group.members.is_empty());
    let (&gid, _) = empty.next().expect("kept for the waiting client");
    assert!(empty.next().is_none());
    assert_eq!(m.optional_destination_retirement_active(), failed > 1);
    (m, feeds, table, waiting, gid)
}

fn drain_destinations(m: &mut RibManager, feeds: &mut [Feed]) {
    for turn in 0..512 {
        feeds.iter_mut().for_each(Feed::read);
        if m.optional_destination_retirement_active()
            && (turn % 2 == 1 || !m.registration_runnable())
        {
            assert!(m.advance_optional_destination_retirement() <= PAGE);
        } else if m.registration_runnable()
            || m.first_group_build.is_some()
            || m.initial_member_replays.runnable()
        {
            m.advance_pending_initial_registration();
        } else {
            return;
        }
    }
    panic!("registration and retirement did not settle");
}

#[tokio::test(start_paused = true)]
async fn waiting_destination_retires_after_disconnect_during_another_retirement() {
    let (mut m, mut feeds, _, waiting, gid) = waiting_destination(2);
    m.handle_update(RibUpdate::PeerDown {
        peer: waiting.peer,
        session_id: 0,
    });
    // The actor alternates registration and retirement. Process the stale
    // queue entry before the other destination releases the slot.
    assert!(m.registration_runnable());
    m.advance_pending_initial_registration();
    assert!(m.optional_destination_retirement_active());
    assert!(m.pending_initial_registrations.is_empty());
    drain_destinations(&mut m, &mut feeds);
    assert!(!m.group_ribs.contains_key(&gid));
}

#[tokio::test(start_paused = true)]
async fn waiting_destination_retires_after_policy_change() {
    let (mut m, mut feeds, table, waiting, gid) = waiting_destination(1);
    let peer = waiting.peer;
    m.handle_update(RibUpdate::SetPeerSessionExportPolicy {
        peer,
        session_id: 0,
        export_policy: Some(table.policies[0].clone()),
    });
    feeds.push(waiting);
    drain_destinations(&mut m, &mut feeds);
    assert!(!m.group_ribs.contains_key(&gid));
    exact(&[feeds.pop().unwrap()], &table.wire(OLD, None), &[peer]);
}

/// An optional preparation owns its table and the one retirement slot. An
/// unclaimed table waits for it, and is not retired while it is that table.
#[tokio::test(start_paused = true)]
async fn an_unclaimed_destination_waits_for_an_optional_preparation() {
    for same in [true, false] {
        let (mut m, mut feeds, table, waiting, gid) = waiting_destination(1);
        m.handle_update(RibUpdate::SetPeerSessionExportPolicy {
            peer: waiting.peer,
            session_id: 0,
            export_policy: Some(table.policies[0].clone()),
        });
        let mover = feeds[0].peer;
        feeds.push(waiting);
        let target = if same {
            table.policies[1].clone()
        } else {
            community_chain(77)
        };
        let (reply, mut prepared) = oneshot::channel();
        m.begin_destination_prestage(mover, Some(&target), reply);
        assert_eq!(m.prestaging_destination(gid), same);
        // The actor alternates registration with the preparation's pages.
        for turn in 0..512 {
            feeds.iter_mut().for_each(Feed::read);
            if turn % 2 == 0 && m.registration_runnable() {
                m.advance_pending_initial_registration();
            } else if m.pending_destination_prestage.is_some() {
                m.advance_destination_prestage();
            }
            assert!(!m.optional_destination_retirement_active());
        }
        prepared.try_recv().unwrap().expect("prepared");
        let destination = m.prepared_destination.expect("owns its table");
        assert_eq!(destination == gid, same);
        assert!(m.group_ribs.contains_key(&destination));
        assert!(m.group_ribs.contains_key(&gid));
        assert!(!m.registration_runnable(), "polls a busy slot");
        m.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: mover,
            export_policy: Some(target),
            prepared_batch: None,
        });
        drain_destinations(&mut m, &mut feeds);
        assert!(m.group_ribs.values().all(|group| !group.members.is_empty()));
        assert!(!m.registration_runnable());
    }
}

#[tokio::test(start_paused = true)]
async fn a_waiting_founders_published_table_survives_an_unrelated_refusal() {
    use crate::manager::peer_lifecycle::MAX_JOIN_COHORT;
    let table = Table::one_row(N + 1);
    let (mut m, feeds) = receivers(&table, 1, 0, Miss::Reject);
    let mut parked = vec![];
    for n in 1..=MAX_JOIN_COHORT {
        let (messages, _) = session(joiner(n), 0, &table.policies[0], None);
        for mut message in messages {
            if let RibUpdate::PeerUp { outbound_tx, .. } = &mut message {
                let (tx, rx) = mpsc::channel(1);
                *outbound_tx = tx;
                parked.push(rx);
            }
            m.handle_update(message);
        }
    }
    let founder = joiner(MAX_JOIN_COHORT + 1);
    let (messages, mut waiting) = session(founder, 0, &table.policies[1], None);
    for message in messages {
        m.handle_update(message);
    }
    for _ in 0..512 {
        m.advance_pending_initial_registration();
    }
    assert!(m.registration_waits_for_replay_slot(founder));
    let (_, gid) = m.pending_replay_rows(founder);
    let gid = gid.expect("published before the founder could join");
    assert!(m.group_ribs[&gid].members.is_empty());
    let before = work()[1];
    let mut reply = accept(&mut m, &feeds, &table.policies[1]);
    assert_eq!(commit(&mut m, &mut reply).0, [feeds[0].peer]);
    assert!(!m.optional_destination_retirement_active());
    drop(parked);
    for _ in 0..512 {
        m.wake_initial_member_replay();
        m.service_initial_member_replay();
        if m.registration_runnable() {
            m.advance_pending_initial_registration();
        }
        waiting.read();
        if waiting.sent[2] > 0 {
            break;
        }
    }
    assert_eq!(work()[1], before, "the founder had to rebuild its table");
    assert_eq!(m.grouped_member_of(founder), Some(gid));
    exact(&[waiting], &table.wire(NEW, None), &[founder]);
}

#[tokio::test(start_paused = true)]
async fn partial_per_client_best_and_closed_writers_keep_healthy_members_shared() {
    let table = Table::one_row(N + 1);
    let target = &table.policies[1];
    for restore in [false, true] {
        for closed in [false, true] {
            let miss = if closed { Miss::Full } else { Miss::RejectPcb };
            let (mut m, mut feeds) = receivers(&table, 2, 3, miss);
            let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
            let gid = m.grouped_member_of(peers[0]).unwrap();
            assert_eq!(m.group_ribs[&gid].per_client_best, !closed);
            if closed {
                feeds.drain(..2);
            }
            let mut reply = submit(&mut m, &peers, target, restore);
            let back = if closed {
                // A surviving writer can start the paged build even when
                // the first two writers closed. Per-client best cannot.
                assert!(reply.poll().is_none());
                finish(&mut m, reply)
            } else {
                reply.poll().unwrap()
            };
            assert_eq!(back, peers[..2]);
            assert_eq!(shared(&m), 3);
            if closed {
                assert_eq!(
                    metrics(&m.metrics).get("writer_unavailable/authoritative_cohort"),
                    Some(&2.0)
                );
            }
            for peer in back {
                assert_eq!(m.grouped_member_of(peer), Some(gid));
                retry(&mut m, peer, target, restore);
                if closed {
                    m.handle_update(RibUpdate::PeerDown {
                        peer,
                        session_id: 0,
                    });
                }
            }
            settle(&mut m, &mut feeds);
            let mut expected = table.wire(NEW, None);
            exact(&feeds[feeds.len() - 3..], &expected, &[]);
            expected.remove(&Prefix::V4(row(0)));
            exact(&feeds[..feeds.len() - 3], &expected, &[]);
            assert!(m.dirty_peers.is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn only_closed_writers_from_the_accepted_registration_count() {
    let table = Table::one_row(N + 1);
    for replaced in [false, true] {
        let (mut m, feeds) = receivers(&table, 2, 0, Miss::Full);
        let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
        let reply = submit(&mut m, &peers, &table.policies[1], false);
        assert!(m.accepted_reload_build());
        m.advance_first_group_build();
        drop(feeds);
        if replaced {
            // Same peer and session ID, but not the channel the build accepted.
            let (replacement, rx) = mpsc::channel(1);
            drop(rx);
            m.outbound_peers.insert(peers[0], replacement);
        }
        assert_eq!(finish(&mut m, reply), peers);
        let closed = if replaced { 1.0 } else { 2.0 };
        crate::manager::tests::assert_paced_fallbacks(
            &m.metrics,
            &[
                ("reload_build", "source_changed", 1.0),
                ("authoritative_cohort", "writer_unavailable", closed),
            ],
        );
    }
}

/// A table created for one source can gain members from another source
/// before the batch retires unused destinations.
#[tokio::test(start_paused = true)]
async fn a_second_group_claims_a_destination_the_first_group_refused() {
    for failed in [1, 2] {
        let table = Table::one_row(N + 1);
        let target = &table.policies[1];
        let (mut m, mut feeds) = receivers(&table, failed, 4 - failed, Miss::Reject);
        let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
        for &peer in &peers[1..] {
            m.replace_peer_export_policy_synchronously(peer, Some(community_chain(77)))
                .unwrap();
        }
        settle(&mut m, &mut feeds);
        assert_ne!(m.grouped_member_of(peers[0]), m.grouped_member_of(peers[1]));
        let mut reply = submit(&mut m, &peers, target, false);
        let back = reply.poll().unwrap_or_else(|| finish(&mut m, reply));
        assert_eq!(back, peers[..failed]);
        assert_eq!(shared(&m), 4 - failed);
        let gid = m.grouped_member_of(peers[failed]).unwrap();
        assert!(
            m.group_ribs.contains_key(&gid),
            "detached a live destination"
        );
        for peer in back {
            retry(&mut m, peer, target, false);
        }
        settle(&mut m, &mut feeds);
        let mut want = table.wire(NEW, None);
        exact(&feeds[failed..], &want, &[]);
        want.remove(&Prefix::V4(row(0)));
        exact(&feeds[..failed], &want, &[]);
        assert!(peers.iter().all(|&p| m.grouped_member_of(p) == Some(gid)));
        assert!(m.first_group_slot_available());
    }
}

#[tokio::test(start_paused = true)]
async fn a_queued_registration_joins_the_refused_destination_without_rebuilding() {
    for failed in [1, 2] {
        let (mut m, mut feeds, table, waiting, gid) = waiting_destination(failed);
        let peer = waiting.peer;
        let before = work()[1];
        feeds.push(waiting);
        drain_destinations(&mut m, &mut feeds);
        settle(&mut m, &mut feeds);
        assert_eq!(m.grouped_member_of(peer), Some(gid));
        assert_eq!(work()[1], before, "rebuilt the waiting destination");
        exact(&[feeds.pop().unwrap()], &table.wire(NEW, None), &[peer]);
        assert!(m.group_ribs.values().all(|group| !group.members.is_empty()));
        assert!(m.first_group_slot_available());
    }
}

#[tokio::test(start_paused = true)]
async fn retiring_a_per_client_best_destination_releases_winner_source_attributes() {
    let table = Table::one_row(N + 1);
    let (mut m, mut feeds) = receivers(&table, 2, 0, Miss::RejectPcb);
    // Community rewrites require retaining the original winner attributes.
    for page in (0..table.rows).step_by(512) {
        let rows = (page..table.rows.min(page + 512))
            .map(|i| {
                let mut route = make_route_with_lp(row(i), OVERLAP_SOURCE, 100);
                let mut attrs: Vec<_> = route.attributes.iter().cloned().collect();
                attrs.push(PathAttribute::Communities(vec![0xFC00_0001]));
                route.attributes = AttrSet::new(attrs);
                route
            })
            .collect();
        churn_fixture_source(&mut m, rows, vec![]);
        feeds.iter_mut().for_each(Feed::read);
    }
    let peers: Vec<_> = feeds.iter().map(|f| f.peer).collect();
    let mut reply = submit(&mut m, &peers, &table.policies[1], false);
    assert_eq!(reply.poll().unwrap(), peers);
    assert!(m.optional_destination_retirement_active());
    settle(&mut m, &mut feeds);
    assert!(!m.optional_destination_retirement_active());
    assert!(m.first_group_slot_available());
}

#[tokio::test(start_paused = true)]
async fn an_occupied_destination_keeps_serving_its_member_after_all_movers_fail() {
    let table = Table::one_row(N + 1);
    let target = &table.policies[1];
    let (mut m, mut feeds) = receivers(&table, 2, 1, Miss::Reject);
    let incumbent = feeds[2].peer;
    m.replace_peer_export_policy_synchronously(incumbent, Some(target.clone()))
        .unwrap();
    settle(&mut m, &mut feeds);
    let gid = m.grouped_member_of(incumbent).unwrap();
    let movers = [feeds[0].peer, feeds[1].peer];
    assert_eq!(
        submit(&mut m, &movers, target, false).poll().unwrap(),
        movers
    );
    assert!(!m.optional_destination_retirement_active());
    churn_fixture_source(&mut m, vec![], vec![Prefix::V4(row(9))]);
    for peer in movers {
        retry(&mut m, peer, target, false);
        assert_eq!(m.grouped_member_of(peer), Some(gid));
    }
    settle(&mut m, &mut feeds);
    let mut want = table.wire(NEW, None);
    want.remove(&Prefix::V4(row(9)));
    exact(&feeds[2..], &want, &[]);
    want.remove(&Prefix::V4(row(0)));
    exact(&feeds[..2], &want, &[]);
}
