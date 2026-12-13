//! A reload reserves the founder's table. Other destinations become eligible
//! only when their movers finish replaying, before the founder publishes.
use super::*;

fn reserve(table: &Table, others: usize, restore: bool) -> (RibManager, Vec<Feed>, Reply) {
    let (mut m, mut feeds) = fleet(table, 1, None);
    let mut incumbents = Vec::new();
    for (i, tag) in (0..others).zip(42..) {
        let (up, mut incumbent) = session(joiner(2 * i), 0, &community_chain(tag), None);
        for u in up {
            m.handle_update(u);
        }
        incumbent.read();
        assert_eq!(incumbent.wire.len(), table.rows as usize);
        incumbents.push(incumbent);
    }
    m.first_group_build_min_routes = 1;
    m.initial_member_replays.min_routes = Some(1);
    let mut replacements = vec![crate::update::PeerExportPolicyReplacement {
        peer: feeds[0].peer,
        original_registration: None,
        export_policy: None,
    }];
    for (i, offset) in (0..others).zip(0..) {
        let (up, late) = session(joiner(2 * i + 1), 0, &community_chain(42 + offset), None);
        for u in up {
            m.handle_update(u);
        }
        replacements.extend(batch_replacements(
            &[late.peer],
            &community_chain(NEW + offset),
        ));
        feeds.push(hold_page(&mut m, late, table.rows as usize - 1024));
    }
    feeds.push(Feed::new(
        peer_v4(Ipv4Addr::new(10, 43, 0, 1)),
        join_overlap_founder(&mut m, 1),
    ));
    feeds.extend(incumbents);
    let (command, response) = if restore {
        let (reply, rx) = oneshot::channel();
        (
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            },
            Reply::Restore(rx),
        )
    } else {
        let (reply, rx) = oneshot::channel();
        (
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            },
            Reply::Batch(rx),
        )
    };
    let gid = m.first_group_build.as_ref().unwrap().gid;
    assert!(!m.policy_needs_other_build_slot(&command, gid));
    assert!(m.first_group_writer_claim(&command));
    m.handle_update(command);
    (m, feeds, response)
}

#[tokio::test]
async fn late_cohort_builds_only_its_own_table() {
    for n in [4097, 8193] {
        let table = Table::all_rows(n);
        let (mut m, mut feeds, mut reply) = reserve(&table, 1, false);
        drop(delivered(feeds[1].held.take().unwrap()));
        let before = work();
        let stages = slice_timing::group_work();
        slice_timing::take_first_group_retirement_work();
        let (tx, rx) = mpsc::channel(64);
        m.rx = rx;
        let mut run = Run {
            tx,
            actor: Box::pin(m.run_actor()),
            feeds,
            targets: Vec::new(),
            limits: Vec::new(),
        };
        let pending = run.until("reload", |_| reply.poll()).await;
        assert_eq!(pending, []);
        run.until("founder", |f| (f[2].sent[2] == 1).then_some(()))
            .await;
        drop(run.tx);
        let m = run.actor.await;
        let feeds = run.feeds;
        let mut plain = table.wire(OLD, None);
        for row in plain.values_mut() {
            row.4.clear();
        }
        exact(&feeds[..1], &plain, &[]);
        exact(&feeds[1..2], &table.wire(NEW, None), &[feeds[1].peer]);
        exact(&feeds[2..3], &plain, &[feeds[2].peer]);
        let r = m.authoritative_transition_receipts.last().unwrap();
        assert_eq!(
            (
                r.destination_adoptions,
                r.destination_builds,
                work()[1] - before[1]
            ),
            (1, 1, n as usize)
        );
        assert_eq!(slice_timing::take_first_group_retirement_work(), [0; 3]);
        let after = slice_timing::group_work();
        for (key, expected) in [("group_staged_key", 2 * n), ("group_table_retired_rows", n)] {
            assert_eq!(
                after[key] - stages.get(key).copied().unwrap_or(0),
                expected as usize,
                "{key}"
            );
        }
        crate::manager::tests::assert_paced_fallbacks(
            &m.metrics,
            &[("reload_build", "ineligible_shape", 1.0)],
        );
    }
}

#[tokio::test]
async fn staggered_cohorts_return_one_writer_ahead_of_a_source_end() {
    let table = Table::all_rows(4097);
    for (restore, abandoned) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut m, mut feeds, reply) = reserve(&table, 2, restore);
        let mut reply = Some(reply);
        let before = work();
        for i in 1..=2 {
            let peer = feeds[i].peer;
            drop(delivered(feeds[i].held.take().unwrap()));
            finish_replay(&mut m, &mut feeds, peer);
            m.advance_first_group_build();
            assert!(m.first_group_pending_writer().is_some());
        }
        // The mover's session end cannot overtake the reserved writer.
        let down = RibUpdate::PeerDown {
            peer: feeds[0].peer,
            session_id: 0,
        };
        assert!(matches!(
            m.first_group_primary_intake(&down),
            Intake::Retain
        ));
        m.retain_first_group_intent(down);
        for _ in 0..64 {
            if m.first_group_build.is_none() {
                break;
            }
            m.advance_first_group_build();
        }
        assert!(m.first_group_replay_due());
        assert_eq!(m.first_group_deferred_intents.len(), 2);
        assert!(reply.as_mut().unwrap().poll().is_none());
        if abandoned {
            drop(reply.take());
        }
        // The route source disconnects while the writer is back at the front.
        let (tx, rx) = mpsc::channel(1);
        m.rx = rx;
        tx.try_send(RibUpdate::PeerDown {
            peer: peer_v4(OVERLAP_SOURCE),
            session_id: 0,
        })
        .unwrap();
        let writer = m.take_first_group_deferred_intent().unwrap();
        m.handle_update(writer);
        if let Some(mut response) = reply {
            assert_eq!(response.poll(), Some(vec![]));
        }
        assert_eq!(m.first_group_deferred_intents.len(), 1);
        let applied = restore || !abandoned;
        assert_eq!(
            work()[1] - before[1],
            if applied { 2 * table.rows as usize } else { 0 }
        );
        let first_tag = if applied { NEW } else { 42 };
        for (f, tag) in feeds[1..3].iter_mut().zip(first_tag..) {
            f.read();
            assert_eq!(f.wire, table.wire(tag, None));
        }
        let end = m.take_first_group_deferred_intent().unwrap();
        assert!(matches!(end, RibUpdate::PeerDown { .. }));
        m.handle_update(end);
        assert!(!m.outbound_peers.contains_key(&feeds[0].peer));
        let mut run = Run {
            tx,
            actor: Box::pin(m.run_actor()),
            feeds,
            targets: Vec::new(),
            limits: Vec::new(),
        };
        run.until("source withdrawals", |f| {
            f[1..3].iter().all(|f| f.wire.is_empty()).then_some(())
        })
        .await;
        for f in &run.feeds[1..3] {
            assert_eq!(f.sent[1], table.rows as usize);
        }
        drop(run.tx);
        assert!(run.actor.await.loc_rib.is_empty());
    }
}
