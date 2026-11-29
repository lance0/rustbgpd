//! A following policy command waits on the existing retirement owner.
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

fn prepare(
    peer: PeerId,
    policy: &PolicyChain,
) -> (RibUpdate, oneshot::Receiver<Result<(), String>>) {
    let (reply, response) = oneshot::channel();
    (
        RibUpdate::PrepareExportPolicyDestination {
            peer,
            export_policy: Some(policy.clone()),
            reply,
        },
        response,
    )
}

#[tokio::test]
async fn a_following_prepare_never_retires_more_than_one_page_per_actor_poll() {
    use std::future::Future;
    use std::task::{Context, Waker};
    for members in [8, 32] {
        for rows in [2048_u32, 4096] {
            let (mut manager, peers, mut receivers) = rs_fixture(members, 4);
            for first in (0..rows).step_by(64) {
                churn_fixture_source(
                    &mut manager,
                    (first..first + 64)
                        .map(|i| {
                            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a01_0000 + i), 32);
                            crate::test_support::make_route_with_lp(prefix, SOURCE, 100)
                        })
                        .collect(),
                    vec![],
                );
                for receiver in &mut receivers {
                    while receiver.try_recv().map(delivered).is_ok() {}
                }
            }
            let old = one_prefix_chain(0xFDE8_2101);
            let new = one_prefix_chain(0xFDE8_2102);
            let (source, _) = complete_prestage(&mut manager, peers[0], &new);
            commit_fenced(&mut manager, &peers, &new);
            assert_eq!(manager.transition_source_retiring(), Some(source));
            let (tx, rx) = mpsc::channel(32);
            manager.rx = rx;
            manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
            let (update, mut prepared) = prepare(peers[0], &old);
            tx.try_send(update).unwrap();

            let mut actor = Box::pin(manager.run_actor());
            let mut spent = 0;
            let mut peak = 0;
            let mut pages = 0;
            let mut acknowledged = false;
            let total_slots = usize::try_from(rows).unwrap() + 4;
            // Keep a primary UPDATE ready on every retirement turn. Waiting only
            // for idle input would never release the source to this preparation.
            for poll in 0..512 {
                if spent < total_slots {
                    assert!(
                        poll < 8 + 4 * total_slots.div_ceil(REGISTRATION_PAGE_SIZE),
                        "source retirement stopped making progress under primary input"
                    );
                    if tx.capacity() > 0 {
                        tx.try_send(crate::manager::tests::lifecycle::test_routes_received(
                            peer_v4(SOURCE),
                            vec![source_route(3, 100, false)],
                        ))
                        .unwrap();
                    }
                }
                let before = group_work();
                assert!(
                    actor
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                let advanced = work_since(&before, "optional_retirement_pages");
                assert!(
                    advanced <= 1,
                    "K={members} rows={rows}: {advanced} retirement pages in a poll"
                );
                pages += advanced;
                let slots = work_since(&before, "first_group_retired_slots");
                peak = peak.max(slots);
                assert!(
                    slots <= REGISTRATION_PAGE_SIZE,
                    "K={members} rows={rows}: {slots} retired"
                );
                spent += slots;
                if let Ok(result) = prepared.try_recv() {
                    result.unwrap();
                    acknowledged = true;
                    break;
                }
            }
            assert!(acknowledged);
            assert_eq!(spent, total_slots);
            assert_eq!(peak, REGISTRATION_PAGE_SIZE);
            eprintln!("K={members} slots={spent} pages={pages} peak_slots_per_poll={peak}");
            drop(tx);
            actor.await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ninth_prepare_stays_at_its_lane_head_and_does_not_move_a_timer_cutoff() {
    for on_general in [false, true] {
        let (mut manager, peers, _receivers) = rs_fixture(2, 8);
        let (old, new) = (one_prefix_chain(0xFDE8_2101), one_prefix_chain(0xFDE8_2102));
        complete_prestage(&mut manager, peers[0], &new);
        commit_fenced(&mut manager, &peers, &new);
        let (tx, rx) = mpsc::channel(32);
        manager.rx = rx;
        let mut responses = vec![];
        for _ in 0..8 {
            let (update, response) = prepare(peers[0], &old);
            // Alternate both lanes in known admission order.
            if responses.len().is_multiple_of(2) {
                manager.serve_general_query(update);
            } else {
                assert!(manager.admit_primary(update).is_none());
            }
            responses.push(response);
        }
        assert_eq!(manager.first_group_deferred_intents.len(), 8);
        let (ninth, response) = prepare(peers[0], &new);
        if on_general {
            manager.serve_general_query(ninth);
            let (read, _rx) = oneshot::channel();
            tx.try_send(RibUpdate::QueryLocRibCount { reply: read })
                .unwrap();
        } else {
            tx.try_send(ninth).unwrap();
        }
        let timer = crate::manager::ExpiryTimer::RefreshWindow;
        let now = tokio::time::Instant::now();
        manager
            .expiry_cutoffs
            .observe(timer, Some(now), now, manager.primary_backlog());
        assert!(manager.drain_before_expiry(timer).await);
        assert_eq!(manager.expiry_cutoffs.remaining(timer), 1);
        assert_eq!(manager.first_group_deferred_intents.len(), 8);
        assert!(manager.first_group_commit_frontier_reached());
        assert_eq!(
            manager.first_group_held_head.general().is_some(),
            on_general
        );
        assert_eq!(manager.primary_backlog(), 1);
        // Cancellation of a speculative Prepare does not release later commands
        // early. The actor consumes them in order and can exit at EOF.
        drop(responses);
        drop(response);
        drop(tx);
        let manager = Box::pin(manager.run_actor()).await;
        assert!(manager.first_group_deferred_intents.is_empty());
        assert!(manager.first_group_held_head.general().is_none());
        assert!(!manager.optional_destination_retirement_active());
    }
}

#[tokio::test]
async fn an_observed_ninth_command_runs_before_later_work_from_the_other_lane() {
    for ninth_general in [false, true] {
        let (mut manager, peers, _receivers) = rs_fixture(2, 8);
        let (old, new) = (one_prefix_chain(0xFDE8_2101), one_prefix_chain(0xFDE8_2102));
        complete_prestage(&mut manager, peers[0], &new);
        commit_fenced(&mut manager, &peers, &new);
        let (primary, rx) = mpsc::channel(32);
        manager.rx = rx;
        let (general, rx) = mpsc::channel(32);
        manager.query_rx = rx;
        for _ in 0..8 {
            let (update, cancelled) = prepare(peers[0], &old);
            general.try_send(update).unwrap();
            manager.drain_queries(1);
            drop(cancelled);
        }
        let policy = |tag| {
            let (reply, applied) = oneshot::channel();
            (
                RibUpdate::ReplacePeerExportPolicy {
                    peer: peers[0],
                    export_policy: Some(one_prefix_chain(tag)),
                    reply,
                },
                applied,
            )
        };
        let (ninth, applied_ninth) = policy(0xFDE8_2103);
        let (tenth, applied_tenth) = policy(0xFDE8_2104);
        if ninth_general {
            general.try_send(ninth).unwrap();
            manager.drain_queries(1);
            primary.try_send(tenth).unwrap();
            assert!(!manager.drain_ready_updates().await);
        } else {
            primary.try_send(ninth).unwrap();
            assert!(!manager.drain_ready_updates().await);
            general.try_send(tenth).unwrap();
            manager.drain_queries(1);
        }
        assert_eq!(manager.first_group_deferred_intents.len(), 8);
        let actor = tokio::spawn(manager.run_actor());
        let (ninth, tenth) = tokio::join!(applied_ninth, applied_tenth);
        ninth.unwrap().unwrap();
        tenth.unwrap().unwrap();
        let manager = finish_actor(primary, actor).await;
        assert_eq!(
            manager.export_policy_for(peers[0]),
            Some(&one_prefix_chain(0xFDE8_2104)),
            "ninth general = {ninth_general}: later policy must win"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn policy_admitted_during_maintenance_precedes_a_due_expiry() {
    use crate::manager::tests::outbound_prefix_limits::limit_config;

    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let policy = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &policy);
    commit_fenced(&mut manager, &peers, &policy);
    let source = peer_v4(SOURCE);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 0,
        restart_time: 10,
        stale_routes_time: 30,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let prefix = Prefix::V4(fixture_prefix(0));
    assert!(manager.loc_rib.get(&prefix).unwrap().is_stale);
    let deadline = manager.gr_stale_deadlines[&source];
    let (primary, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (general, rx) = mpsc::channel(8);
    manager.query_rx = rx;

    // Serving a previously fenced lookup takes the maintenance branch, which
    // admits this general-lane limit command before observing expiry cutoffs.
    let (reply, served) = oneshot::channel();
    manager
        .release_primary_reads
        .push_back(RibUpdate::LookupBestPath { prefix, reply });
    let (reply, result) = oneshot::channel();
    general
        .try_send(RibUpdate::PrepareOutboundPrefixLimits {
            txn: 1,
            config: limit_config(&[(peers[0], Some(1), None)], &[]),
            reply,
        })
        .unwrap();
    tokio::time::advance(deadline - tokio::time::Instant::now()).await;
    let actor = tokio::spawn(manager.run_actor());
    assert!(served.await.unwrap().is_some());
    let refused = result
        .await
        .unwrap()
        .expect_err("the command sees the pre-expiry advertisements");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].peer, peers[0]);
    assert_eq!(refused[0].usage, 8);
    let manager = finish_actor(primary, actor).await;
    assert!(manager.loc_rib.get(&prefix).is_none());
}
