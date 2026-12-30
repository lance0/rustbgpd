//! A following policy command waits on the existing retirement owner.
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

fn prepare(
    peer: PeerId,
    policy: &PolicyChain,
) -> (
    RibUpdate,
    oneshot::Receiver<Result<crate::update::DestinationPreparation, String>>,
) {
    let (reply, response) = oneshot::channel();
    (
        RibUpdate::PrepareExportPolicyDestination {
            preparation: None,
            peer,
            export_policy: Some(policy.clone()),
            reply,
        },
        response,
    )
}

#[derive(Clone, Copy, Debug)]
enum FollowingPolicy {
    Prepare,
    Apply,
    Restore,
}

#[tokio::test]
async fn a_following_prepare_never_retires_more_than_one_page_per_actor_poll() {
    for members in [8, 32] {
        for rows in [2048, 4096] {
            for following in [
                FollowingPolicy::Prepare,
                FollowingPolicy::Apply,
                FollowingPolicy::Restore,
            ] {
                check_retirement_polls(following, members, rows).await;
            }
        }
    }
}

fn fill_source(
    manager: &mut RibManager,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    rows: u32,
) {
    for first in (0..rows).step_by(64) {
        churn_fixture_source(
            manager,
            (first..first + 64)
                .map(|i| {
                    let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a01_0000 + i), 32);
                    crate::test_support::make_route_with_lp(prefix, SOURCE, 100)
                })
                .collect(),
            vec![],
        );
        for receiver in receivers.iter_mut() {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
    }
}

async fn check_retirement_polls(following: FollowingPolicy, members: usize, rows: u32) {
    use std::future::Future;
    use std::task::{Context, Waker};
    let (mut manager, peers, mut receivers) = rs_fixture(members, 4);
    fill_source(&mut manager, &mut receivers, rows);
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    let (source, _) = complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    assert_eq!(manager.transition_source_retiring(), Some(source));
    let (tx, rx) = mpsc::channel(32);
    manager.rx = rx;
    manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
    let (request, mut prepared) = prepare(peers[0], &old);
    let (reply, mut applied) = oneshot::channel();
    let replacements = vec![crate::update::PeerExportPolicyReplacement {
        original_registration: None,
        peer: peers[0],
        export_policy: Some(old.clone()),
    }];
    let update = match following {
        FollowingPolicy::Prepare => request,
        FollowingPolicy::Apply => RibUpdate::ApplyPacedExportPolicies {
            replacements,
            cost: None,
            reply,
        },
        FollowingPolicy::Restore => RibUpdate::RestorePacedExportPolicies {
            replacements,
            cost: None,
            reply,
        },
    };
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
            "{following:?} K={members} rows={rows}: {advanced} retirement pages in a poll"
        );
        pages += advanced;
        let slots = work_since(&before, "first_group_retired_slots");
        peak = peak.max(slots);
        assert!(
            slots <= REGISTRATION_PAGE_SIZE,
            "{following:?} K={members} rows={rows}: {slots} retired"
        );
        spent += slots;
        let completed = match following {
            FollowingPolicy::Prepare => prepared.try_recv().map(|r| {
                r.unwrap();
            }),
            FollowingPolicy::Apply | FollowingPolicy::Restore => applied
                .try_recv()
                .map(|r| assert_eq!(r.unwrap().applied, 1)),
        };
        if completed.is_ok() {
            acknowledged = true;
            break;
        }
    }
    assert!(acknowledged);
    assert_eq!(spent, total_slots);
    assert_eq!(peak, REGISTRATION_PAGE_SIZE);
    eprintln!("{following:?} K={members} slots={spent} pages={pages} peak_slots_per_poll={peak}");
    drop(tx);
    let manager = actor.await;
    if !matches!(following, FollowingPolicy::Prepare) {
        assert_eq!(manager.export_policy_for(peers[0]), Some(&old));
    }
}

/// A Prepare may wait beside the FIFO for the old table. It does not install
/// a policy, so disjoint unicast can still pass another peer's refresh answer.
#[tokio::test(start_paused = true)]
async fn small_refresh_replies_do_not_delay_unrelated_unicast_behind_retained_prepare() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let (mut manager, peers, mut receivers) = rs_fixture(2, 4);
    let vpn = Ipv4Addr::new(192, 0, 2, 99);
    register_test_peer(&mut manager, peer_v4(vpn), 0);
    fill_source(&mut manager, &mut receivers, 4096);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    for rx in &mut receivers {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    let (tx, rx) = mpsc::channel(64);
    manager.rx = rx;
    let (request, mut prepared) = prepare(peers[0], &one_prefix_chain(0xFDE8_2101));
    tx.try_send(request).unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(manager.source_retirement_holds_policy());
    let budget = crate::ingest_budget::IngestBudget::new();
    for i in 0..32 {
        let update = RibUpdate::VpnRoutesReceived {
            peer: peer_v4(vpn),
            session_id: 0,
            announced: vec![make_vpn_rib_route(vpn, i, 100, 100)],
            withdrawn: vec![],
        };
        tx.try_send(update.metered(&budget)).unwrap();
    }
    let marker = source_route(42, 100, false);
    tx.try_send(test_routes_received(marker.peer, vec![marker]))
        .unwrap();
    drop(tx);
    let mut actor = Box::pin(manager.run_actor());
    let before = group_work();
    let update = tokio::select! {
        biased;
        received = receivers[0].recv() => delivered(received.unwrap()),
        _ = &mut actor => panic!("no unicast marker during the refresh"),
    };
    assert_eq!(update.announce[0].prefix, Prefix::V4(fixture_prefix(42)));
    let retired = work_since(&before, "first_group_retired_slots");
    let pending = budget.unfinished();
    assert!(
        retired < 4096 && pending > 0,
        "marker after {retired} retired slots, {pending} VPN rows outstanding"
    );
    assert!(matches!(
        prepared.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let end = actor.await;
    prepared.try_recv().unwrap().unwrap();
    assert_eq!(end.loc_rib.vpn_len(), 32);
    assert_eq!(budget.unfinished(), 0);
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
                    expected_registration: None,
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

#[tokio::test]
async fn session_events_follow_every_retained_prepare_and_shutdown_keeps_the_fifo() {
    use crate::manager::first_group_order::Intake;
    let (mut manager, peers, _receivers) = rs_fixture(3, 8);
    let (old, new) = (one_prefix_chain(0xFDE8_2101), one_prefix_chain(0xFDE8_2102));
    complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    let (tx, rx) = mpsc::channel(4);
    manager.rx = rx;
    let (first, _first) = prepare(peers[0], &old);
    let (second, _second) = prepare(peers[1], &old);
    assert!(manager.admit_primary(first).is_none());
    assert!(manager.admit_primary(second).is_none());
    for (idx, &peer) in peers.iter().enumerate() {
        let (reply, _refreshed) = oneshot::channel();
        let refresh = RibUpdate::RefreshPeerOutbound {
            peer,
            reply,
            done: None,
        };
        assert_eq!(
            matches!(manager.first_group_primary_intake(&refresh), Intake::Apply),
            idx == 2
        );
        for event in [
            RibUpdate::EndOfRib {
                peer,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            RibUpdate::PeerDown {
                peer,
                session_id: 0,
            },
        ] {
            let intake = manager.first_group_primary_intake(&event);
            if idx < 2 {
                assert!(matches!(intake, Intake::Hold));
            } else {
                assert!(matches!(intake, Intake::Apply));
            }
        }
        let event = RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        };
        let intake = manager.first_group_primary_intake(&event);
        if idx < 2 {
            assert!(matches!(intake, Intake::Hold));
        } else {
            assert!(matches!(intake, Intake::Apply));
            let event = manager.admit_primary(event).unwrap();
            manager.handle_update(event);
            assert!(manager.slow_isolated_peers.contains(&peer));
        }
    }
    let rebind = RibUpdate::RebindPeer {
        peer: peers[2],
        endpoint: peers[0].endpoint().unwrap(),
    };
    assert!(matches!(
        manager.first_group_primary_intake(&rebind),
        Intake::Hold
    ));
    tx.try_send(RibUpdate::test_begin_close()).unwrap();
    let (reply, mut count) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    assert!(!manager.drain_ready_updates().await);
    assert!(!manager.outbound_closing);
    assert!(manager.transition_source_retiring().is_some());
    assert!(matches!(
        count.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    drop(tx);
    let manager = Box::pin(manager.run_actor()).await;
    assert!(manager.outbound_closing);
    assert_eq!(count.await.unwrap(), manager.loc_rib.len());
}

#[tokio::test]
async fn an_unrelated_eor_starts_selection_release_beside_optional_retirement() {
    use crate::manager::selection_deferral::UnicastReleases;
    use crate::manager::tests::ShutdownSignal;
    use crate::manager::tests::selection_deferral_dirty_rtbh::connect;
    use std::future::Future;
    use std::task::{Context, Waker};
    for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
        let waiter = Ipv4Addr::new(192, 0, 2, 83);
        let family = (Afi::Ipv4, Safi::Unicast);
        // Few enough clients that enrollment leaves room for a walk step.
        let (mut manager, peers, _receivers) = rs_fixture(30, 8);
        let old = one_prefix_chain(0xFDE8_2101);
        let new = one_prefix_chain(0xFDE8_2102);
        complete_prestage(&mut manager, peers[0], &new);
        commit_fenced(&mut manager, &peers, &new);
        manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: std::time::Duration::from_secs(60),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer_v4(waiter).into(),
                families: vec![family],
            }],
        });
        let _waiter_wire = connect(&mut manager, waiter, 64, true, false);
        assert!(manager.selection_deferred(family));
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        let (command, mut pending) = prepare(peers[0], &old);
        assert!(manager.admit_primary(command).is_none());
        tx.try_send(RibUpdate::EndOfRib {
            peer: peer_v4(waiter),
            session_id: 83,
            afi: family.0,
            safi: family.1,
        })
        .unwrap();
        assert!(manager.drain_ready_updates().await);
        assert!(manager.unicast_release_runnable());
        assert!(manager.transition_source_retiring().is_some());
        let before = group_work();
        UnicastReleases::start_step_capture();
        let mut actor = Box::pin(manager.run_actor());
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        // The first turn takes a release step and retires one source page.
        assert_eq!(UnicastReleases::take_step_capture().len(), 1);
        assert_eq!(work_since(&before, "optional_retirement_pages"), 1);
        assert!(matches!(
            pending.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        if matches!(signal, ShutdownSignal::BeginClose) {
            tx.try_send(RibUpdate::test_begin_close()).unwrap();
        }
        drop(tx);
        let manager = actor.await;
        assert!(!manager.unicast_release_runnable());
        assert!(manager.transition_source_retiring().is_none());
        assert_eq!(
            manager.outbound_closing,
            matches!(signal, ShutdownSignal::BeginClose)
        );
        pending.await.unwrap().unwrap();
    }
}
