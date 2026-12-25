//! Match fleet work to actual command and capture boundaries.
use super::*;
use crate::manager::grouped_move_work::{PollWork, measured};
use crate::update::RibSummaryQuery;
use crate::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};
use std::future::Future;
use std::task::{Context, Waker};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Hold {
    Absent,
    Configured,
    Armed,
    Released,
}

fn install_hold(
    manager: RibManager,
    members: &[PeerId],
    waiters: usize,
    state: Hold,
) -> RibManager {
    if state == Hold::Absent {
        return manager;
    }
    let family = (Afi::Ipv6, Safi::Unicast);
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: members[..waiters]
            .iter()
            .map(|peer| SelectionDeferralWaiterConfig {
                peer: (*peer).into(),
                families: vec![family],
            })
            .collect(),
    });
    if state != Hold::Configured {
        let hold = manager.selection_deferral.as_mut().unwrap();
        hold.unclassified_session(members[0], 1, &manager.metrics);
        assert_eq!(
            hold.classify_session(
                members[1],
                2,
                false,
                &HashSet::from([family]),
                &manager.metrics
            ),
            []
        );
        assert!(
            manager
                .selection_deferral_end_of_rib(members[1], 2, family)
                .is_none()
        );
        if state == Hold::Released {
            manager.expire_selection_deferral();
            for _ in 0..1024 {
                if !manager.unicast_release_runnable() {
                    break;
                }
                manager.advance_unicast_release();
            }
            assert!(!manager.unicast_release_partial());
        }
    }
    manager
}

async fn drive<T>(
    mut actor: std::pin::Pin<&mut impl Future>,
    mut reply: oneshot::Receiver<T>,
) -> (T, Vec<PollWork>) {
    let mut polls = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4096 {
        let (state, counts) = measured(|| actor.as_mut().poll(&mut cx));
        assert!(state.is_pending());
        polls.push(counts);
        tokio::task::yield_now().await;
        if let Ok(done) = reply.try_recv() {
            return (done, polls);
        }
    }
    panic!("command did not complete");
}

fn check_rows(polls: &[PollWork], n: usize, w: usize, state: Hold) {
    let units = |label| {
        polls
            .iter()
            .map(|row| row.at("summary capture", label))
            .sum::<usize>()
    };
    assert_eq!(units("calls"), 1);
    assert_eq!(units("summary neighbor rows"), n);
    let configured = matches!(state, Hold::Armed | Hold::Configured);
    // One scan per capture, whatever the number of captured peers.
    assert_eq!(units("waiter scans"), usize::from(configured));
    assert_eq!(
        units("waiter entries visited"),
        if configured { w } else { 0 }
    );
    assert_eq!(
        units("active peer-key lookups"),
        n * usize::from(configured)
    );
    assert_eq!(
        units("released peer-key lookups"),
        n * usize::from(state == Hold::Released)
    );
}

#[tokio::test(start_paused = true)]
async fn forward_restore_match_material_summary_rows_and_waiters() {
    for (k, n, w) in [
        (2, 2, 2),
        (8, 8, 2),
        (8, 8, 3),
        (8, 32, 3),
        (32, 32, 3),
        (32, 32, 8),
    ] {
        for state in [Hold::Absent, Hold::Configured, Hold::Armed, Hold::Released] {
            let old = community_chain(0xfde8_0001);
            let next = community_chain(0xfde8_0002);
            let mut fleet = batched_pcb_fleet_n(Some(&old), u16::try_from(n).unwrap());
            let (summary_tx, summary_rx) = mpsc::channel(2);
            fleet.manager = install_hold(fleet.manager, &fleet.members, w, state)
                .with_summary_queries(summary_rx);
            let (input, rx) = mpsc::channel(8);
            let (_queries, query_rx) = mpsc::channel(8);
            fleet.manager.rx = rx;
            fleet.manager.query_rx = query_rx;
            let pending = Arc::new(Mutex::new(None));
            let pending_from_hook = Arc::clone(&pending);
            fleet.manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
                if stage == "summary_capture"
                    && let Some(query) = pending_from_hook.lock().unwrap().take()
                {
                    summary_tx.try_send(query).unwrap();
                }
            }));
            let mut actor = std::pin::pin!(fleet.manager.run());
            for restore in [false, true] {
                let (reply, mut response) = oneshot::channel();
                *pending.lock().unwrap() = Some(RibSummaryQuery::NeighborRibSnapshots {
                    peers: fleet.members.clone(),
                    comparison: None,
                    reply,
                    include_retained: crate::RetainedRows::None,
                });
                let replacements =
                    batch_replacements(&fleet.members[..k], if restore { &old } else { &next });
                let polls = if restore {
                    let (reply, done) = oneshot::channel();
                    input
                        .try_send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                            replacements,
                            reply,
                        })
                        .unwrap();
                    let (result, polls) = drive(actor.as_mut(), done).await;
                    assert_eq!(result.unwrap().len(), k);
                    polls
                } else {
                    let (reply, done) = oneshot::channel();
                    input
                        .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                            replacements,
                            reply,
                        })
                        .unwrap();
                    let (result, polls) = drive(actor.as_mut(), done).await;
                    assert_eq!(result.unwrap(), []);
                    polls
                };
                check_rows(&polls, n, w, state);
                let snapshots = response.try_recv().unwrap().snapshots;
                assert_eq!(
                    snapshots.iter().map(|r| r.peer).collect::<Vec<_>>(),
                    fleet.members
                );
                for row in snapshots {
                    let families = row.outbound.selection_deferral;
                    if state == Hold::Absent {
                        assert_eq!(*families, []);
                        continue;
                    }
                    assert_eq!(families.len(), 1);
                    let family = &families[0];
                    assert_eq!(family.active, state == Hold::Armed);
                    assert_eq!(family.blocking_waiters, u64::from(state == Hold::Armed));
                    assert_eq!(
                        family.remaining_millis,
                        if state == Hold::Armed { 30_000 } else { 0 }
                    );
                }
                eprintln!("K={k} N={n} W={w} {state:?} restore={restore} polls={polls:?}");
                for rx in &mut fleet.receivers {
                    while rx.try_recv().map(delivered).is_ok() {}
                }
            }
        }
    }
}

fn check_paced_fleet(polls: &[PollWork], offered: &[PeerId], applied: usize, n: usize) {
    let presented: Vec<_> = polls
        .iter()
        .flat_map(|poll| poll.offered.iter().copied())
        .collect();
    assert_eq!(presented, offered, "actual input to classification");
    let sum = |label| polls.iter().map(|poll| poll.total(label)).sum::<usize>();
    let calls = |phase| {
        polls
            .iter()
            .map(|poll| poll.at(phase, "calls"))
            .sum::<usize>()
    };
    assert_eq!(calls("membership gauge"), applied);
    assert_eq!(sum("membership gauge visits"), n * applied);
    assert_eq!(sum("reclaim membership visits"), n * sum("full reclaims"));
    assert_eq!(sum("roster material versions"), 1);
    let oracle_rows = polls
        .iter()
        .map(|poll| poll.at("test-only roster oracle", "roster input rows"))
        .sum::<usize>();
    assert_eq!(sum("roster input rows") - oracle_rows, n);
    let prohibited = [
        "membership gauge",
        "lane gauge",
        "residue gauge",
        "roster publication",
        "summary capture",
    ];
    for poll in polls {
        poll.verify_roster();
        for phase in prohibited {
            for unit in ["best route iter visits", "best route lookups"] {
                assert_eq!(poll.at(phase, unit), 0, "unexpected {phase}: {unit}");
            }
        }
    }
}

fn install_fleet_limits(
    manager: &mut RibManager,
    movers: &[PeerId],
    limits: &[bool],
) -> HashSet<PeerId> {
    let limited: HashSet<_> = movers
        .iter()
        .copied()
        .zip(limits.iter().cycle())
        .filter_map(|(peer, &enabled)| enabled.then_some(peer))
        .collect();
    for &peer in &limited {
        manager
            .outbound_prefix_limits
            .entry(peer)
            .or_default()
            .family_mut(Afi::Ipv4)
            .unwrap()
            .limit = std::num::NonZeroU32::new(4096);
    }
    limited
}

async fn paced_fleet_case(
    k: usize,
    n: usize,
    window: usize,
    input: usize,
    historical: usize,
    limits: &[bool],
) {
    let old = community_chain(0xfde8_0001);
    let next = community_chain(0xfde8_0002);
    let mut fleet = batched_pcb_fleet_n(Some(&old), u16::try_from(n).unwrap());
    for i in 0..historical {
        let temporary = community_chain(0xfb00_1100 + u32::try_from(i).unwrap());
        let mover = [fleet.members[0]];
        for chain in [&temporary, &old] {
            fleet
                .manager
                .apply_export_policy_replacements_synchronously(batch_replacements(&mover, chain))
                .unwrap();
            for rx in &mut fleet.receivers {
                while rx.try_recv().map(delivered).is_ok() {}
            }
        }
    }
    let (summary, rx) = mpsc::channel(4);
    fleet.manager =
        install_hold(fleet.manager, &fleet.members, 3, Hold::Armed).with_summary_queries(rx);
    let limited = install_fleet_limits(&mut fleet.manager, &fleet.members[..k], limits);
    fleet.manager.publish_export_roster();
    let (tx, rx) = mpsc::channel(4);
    let (_queries, query_rx) = mpsc::channel(4);
    fleet.manager.rx = rx;
    fleet.manager.query_rx = query_rx;
    let mut actor = std::pin::pin!(fleet.manager.run());
    let cost = Some(crate::update::PacedMemberCost {
        recompute: if window == 1 {
            Duration::from_millis(200)
        } else {
            Duration::ZERO
        },
        pass_share: Duration::from_millis(100),
    });
    for restore in [false, true] {
        let mut pending = fleet.members[..k].to_vec();
        if restore {
            pending.reverse();
        }
        let mut applied_total = 0;
        while !pending.is_empty() {
            let count = input.min(pending.len());
            let offered = &pending[..count];
            let replacements = batch_replacements(offered, if restore { &old } else { &next });
            let (reply, response) = oneshot::channel();
            let command = if restore {
                RibUpdate::RestorePacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            } else {
                RibUpdate::ApplyPacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            };
            tx.try_send(command).unwrap();
            let (outcome, polls) = drive(actor.as_mut(), response).await;
            let outcome = outcome.unwrap();
            let second_limited = offered
                .iter()
                .enumerate()
                .filter(|(_, peer)| limited.contains(*peer))
                .nth(1)
                .map_or(count, |(index, _)| index);
            let expected = window.min(second_limited);
            assert_eq!(outcome.applied, expected);
            assert_eq!(outcome.pending, offered[expected..]);
            assert_eq!(outcome.skipped, []);
            check_rows(&polls, n, 3, Hold::Armed);
            check_paced_fleet(&polls, offered, outcome.applied, n);
            for rx in &mut fleet.receivers {
                while rx.try_recv().map(delivered).is_ok() {}
            }
            eprintln!(
                "paced K={k} N={n} historical={historical} window={window} max_offer={input} O={count} A={} restore={restore} prior={applied_total} polls={polls:?}",
                outcome.applied
            );
            applied_total += outcome.applied;
            pending.drain(..expected);
        }
        assert_eq!(applied_total, k);
    }
    drop(summary);
}

#[tokio::test(start_paused = true)]
async fn ordinary_paced_fleet_work_tracks_offered_and_applied_windows() {
    for (k, n, historical) in [(8, 8, 0), (8, 32, 0), (32, 32, 0), (8, 32, 5)] {
        for (window, input) in [(1, 1), (1, 3), (2, 3)] {
            Box::pin(paced_fleet_case(k, n, window, input, historical, &[true])).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_paced_moves_keep_unlimited_clients_in_the_budgeted_prefix() {
    Box::pin(paced_fleet_case(8, 8, 2, 3, 0, &[true, true, false, false])).await;
}

#[tokio::test(start_paused = true)]
async fn actual_partial_release_preserves_summary_capture_bypass_both_directions() {
    for restore in [false, true] {
        let base = community_chain(0xfde8_0001);
        let next = community_chain(0xfde8_0002);
        let mut fleet = batched_pcb_fleet_n(Some(&base), 32);
        let (_summaries, rx) = mpsc::channel(2);
        fleet.manager =
            install_hold(fleet.manager, &fleet.members, 3, Hold::Armed).with_summary_queries(rx);
        fleet.manager.expire_selection_deferral();
        assert!(fleet.manager.unicast_release_partial());
        let (tx, rx) = mpsc::channel(2);
        fleet.manager.rx = rx;
        let (_queries, query_rx) = mpsc::channel(2);
        fleet.manager.query_rx = query_rx;
        let mut actor = std::pin::pin!(fleet.manager.run());
        let replacements = batch_replacements(&fleet.members[..8], &next);
        let polls = if restore {
            let (reply, response) = oneshot::channel();
            tx.try_send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .unwrap();
            let (outcome, polls) = drive(actor.as_mut(), response).await;
            assert_eq!(outcome.unwrap().len(), 8);
            polls
        } else {
            let (reply, response) = oneshot::channel();
            tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            })
            .unwrap();
            let (outcome, polls) = drive(actor.as_mut(), response).await;
            assert_eq!(outcome.unwrap(), []);
            polls
        };
        let units = |unit| {
            polls
                .iter()
                .map(|poll| poll.at("summary capture", unit))
                .sum::<usize>()
        };
        assert_eq!(
            polls
                .iter()
                .map(|poll| poll.total("partial release capture bypass"))
                .sum::<usize>(),
            1
        );
        assert_eq!(units("summary neighbor rows"), 0);
        assert_eq!(units("waiter entries visited"), 0);
        eprintln!("K=8 N=32 W=3 partial restore={restore} polls={polls:?}");
    }
}

#[tokio::test]
async fn paced_restore_publishes_installed_counters_before_reply() {
    // Sample the stats reader inside the oneshot wake, before send returns.
    struct ReadOnReply {
        reader: crate::export_roster::ExportRosterReader,
        peer: PeerId,
        observed: std::sync::OnceLock<u64>,
    }
    impl std::task::Wake for ReadOnReply {
        fn wake(self: Arc<Self>) {
            let id = self.reader.load().for_peer(self.peer).unwrap().id();
            self.observed.set(id).unwrap();
        }
    }

    let old = community_chain(0xfde8_0001);
    let new = community_chain(0xfde8_0002);
    let mut fleet = batched_pcb_fleet_n(Some(&old), 4);
    let peer = fleet.members[0];
    let probe = Arc::new(ReadOnReply {
        reader: fleet.manager.export_roster(),
        peer,
        observed: std::sync::OnceLock::new(),
    });
    for closed in [false, true] {
        let (reply, mut response) = oneshot::channel();
        fleet
            .manager
            .handle_update(RibUpdate::ApplyPacedExportPolicies {
                replacements: batch_replacements(&[peer], &new),
                cost: None,
                reply,
            });
        assert_eq!(response.try_recv().unwrap().unwrap().applied, 1);
        let forward = probe.reader.load().for_peer(peer).unwrap().id();

        let (reply, mut response) = oneshot::channel();
        if closed {
            response.close();
        } else {
            let waker = Waker::from(Arc::clone(&probe));
            assert!(
                std::pin::Pin::new(&mut response)
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        fleet
            .manager
            .handle_update(RibUpdate::RestorePacedExportPolicies {
                replacements: batch_replacements(&[peer], &old),
                cost: None,
                reply,
            });
        let installed = fleet.manager.export_policy_for(peer).unwrap();
        assert_eq!(installed, &old);
        let restored = installed.hit_counters().id();
        assert_ne!(forward, restored);
        if !closed {
            assert_eq!(response.try_recv().unwrap().unwrap().applied, 1);
            assert_eq!(probe.observed.get(), Some(&restored));
        }
        assert_eq!(probe.reader.load().for_peer(peer).unwrap().id(), restored);
    }
}
