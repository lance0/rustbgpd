use super::*;
use crate::session::replay::{PendingReplay, ReplayProgress, Scheduling, poll_completion};
use rustbgpd_bmp::BmpReplay;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayAdmissionWait {
    Bmp,
    Enrollment,
    Rib,
}

#[tokio::test(start_paused = true)]
async fn replay_live_bmp_admission_serves_bounded_reads() {
    exercise_live_replay_admission(ReplayAdmissionWait::Bmp).await;
}

#[tokio::test(start_paused = true)]
async fn replay_live_enrollment_serves_bounded_reads() {
    exercise_live_replay_admission(ReplayAdmissionWait::Enrollment).await;
}

#[tokio::test(start_paused = true)]
async fn replay_live_rib_admission_serves_bounded_reads() {
    exercise_live_replay_admission(ReplayAdmissionWait::Rib).await;
}

/// Replay admission does not advance what the session already holds for the RIB. Behind any held
/// message, the session's own export-policy report included, it is refused at
/// once, before the collector hears of it. It runs once the report is in.
#[tokio::test(start_paused = true)]
async fn a_replay_behind_a_held_export_report_is_refused_without_effect() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while bmp_rx.try_recv().is_ok() {}
    let rib_tx = session.rib_tx.clone();
    let slots = rib_tx.reserve_many(rib_tx.capacity()).await.unwrap();
    let (reply, mut answer) = oneshot::channel();
    let export = PeerCommand::UpdateExportPolicy {
        policy: Some(Box::new(rustbgpd_policy::PolicyChain::new(vec![]))),
        ticket: crate::CommandTicket::default(),
        reply,
    };
    assert!(session.handle_command(export).await.is_continue());
    assert_eq!(answer.try_recv(), Ok(Ok(())));
    assert_eq!(session.rib_backlog.len(), 1, "only the report is held");

    let (reply, mut answer) = oneshot::channel();
    let command = PeerCommand::ReplayOutbound { reply };
    assert!(session.handle_command(command).await.is_continue());
    let refused = answer.try_recv();
    assert!(
        matches!(&refused, Ok(Err(PeerCommandError::ReplayUnavailable(reason)))
            if reason.contains("pending RIB admission")),
        "{refused:?}"
    );
    assert!(bmp_rx.try_recv().is_err(), "the collector heard nothing");
    assert!(!session.replay_eor_suppressed);

    drop(slots);
    session.flush_rib_backlog().await;
    let (reply, _answer) = oneshot::channel();
    {
        let admission = session.handle_command(PeerCommand::ReplayOutbound { reply });
        tokio::pin!(admission);
        let waits = poll_fn(|cx| Poll::Ready(admission.as_mut().poll(cx))).await;
        assert!(waits.is_pending(), "it waits for the collector");
    }
    assert!(matches!(
        bmp_rx.try_recv(),
        Ok(BmpEvent::OutboundReplayBegin { .. })
    ));
    let writer = session.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
}

/// A replay would wait behind the place that a waiting BMP switch reserved,
/// and nothing would read from the neighbor meanwhile.
#[tokio::test(start_paused = true)]
async fn a_replay_behind_a_waiting_bmp_switch_is_refused_at_once() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let rib_tx = session.rib_tx.clone();
    let _slots = rib_tx.reserve_many(rib_tx.capacity()).await.unwrap();
    let (reply, mut switched) = oneshot::channel();
    let switch = PeerCommand::SetBmpViews {
        tx: session.bmp_tx.clone(),
        filter: rustbgpd_bmp::BmpMonitorFilter {
            rib_in_pre: false,
            rib_in_post: true,
            rib_out_post: true,
            loc_rib: false,
        },
        reply,
    };
    assert!(session.handle_command(switch).await.is_continue());
    assert!(switched.try_recv().is_err(), "the switch waits");
    assert!(session.rib_backlog.is_empty());
    while bmp_rx.try_recv().is_ok() {}

    let started = tokio::time::Instant::now();
    let (reply, mut answer) = oneshot::channel();
    let command = PeerCommand::ReplayOutbound { reply };
    assert!(session.handle_command(command).await.is_continue());
    assert_eq!(started.elapsed(), Duration::ZERO, "the session stopped");
    let refused = answer.try_recv();
    assert!(
        matches!(&refused, Ok(Err(PeerCommandError::ReplayUnavailable(reason)))
            if reason.contains("pending RIB admission")),
        "{refused:?}"
    );
    assert!(bmp_rx.try_recv().is_err(), "the collector heard nothing");
    let writer = session.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
}

/// A replay that earlier owned work queued ahead of a snapshot hands that
/// snapshot over at once when its own admission wait begins, rather than
/// after admission or the replay window.
#[tokio::test(start_paused = true)]
async fn deferred_replay_answers_a_snapshot_queued_behind_it() {
    let (mut session, mut rib_rx, mut old_bmp_rx) =
        make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while rib_rx.try_recv().is_ok() {}
    while old_bmp_rx.try_recv().is_ok() {}
    let (_commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let (bmp_tx, _bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx.clone());
    bmp_tx
        .try_send(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(b"held admission"),
        })
        .unwrap();
    // As a shared encode leaves them: the replay, then a live snapshot.
    let (reply, mut replay_response) = oneshot::channel();
    session.handle_read_during_wait(PeerCommand::ReplayOutbound { reply });
    let (reply, state) = oneshot::channel();
    session.handle_read_during_wait(PeerCommand::QueryState { reply });
    assert_eq!(session.deferred_commands.len(), 2, "the snapshot is queued");
    let started = tokio::time::Instant::now();
    let state = {
        let actor = session.run();
        tokio::pin!(actor);
        let state = tokio::select! {
            state = state => state.unwrap(),
            stopped = &mut actor => panic!("actor stopped before the snapshot: {stopped:?}"),
        };
        assert_eq!(
            tokio::time::Instant::now() - started,
            Duration::ZERO,
            "the snapshot did not wait for the replay window"
        );
        assert!(
            matches!(
                replay_response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "the replay still waits for admission"
        );
        state
    };
    assert_eq!(state.fsm_state, SessionState::Established);
    session.writer_join.take().unwrap().abort();
}

#[tokio::test(start_paused = true)]
async fn deferred_replay_keeps_a_nested_mutation_before_its_snapshot() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut session, mut rib_rx, mut old_bmp_rx) =
        make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while rib_rx.try_recv().is_ok() {}
    while old_bmp_rx.try_recv().is_ok() {}
    session.install_import_policy(Some(rustbgpd_policy::PolicyChain::new(vec![])));
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let (bmp_tx, mut bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx.clone());
    bmp_tx
        .try_send(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(b"held admission"),
        })
        .unwrap();
    let (reply, mut replay_response) = oneshot::channel();
    session.handle_read_during_wait(PeerCommand::ReplayOutbound { reply });
    assert!(matches!(
        session.deferred_commands.front(),
        Some(PeerCommand::ReplayOutbound { .. })
    ));
    let (reply, mut mutation) = oneshot::channel();
    commands
        .try_send(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: None,
            // An ordering probe, not a policy change: exempt from the
            // Route Refresh refusal.
            install: crate::handle::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .unwrap();
    let snapshot;
    {
        let actor = session.run();
        tokio::pin!(actor);
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        // The owned replay wait consumed the mutation but has not run it.
        assert_eq!(commands.capacity(), commands.max_capacity());
        assert!(matches!(
            mutation.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            replay_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(bmp_tx.capacity(), 0);

        let (reply, mut response) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryImportPolicyTermHits { reply })
            .unwrap();
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        // Queued behind the mutation, not answered ahead of it.
        assert_eq!(commands.capacity(), commands.max_capacity());
        assert!(matches!(
            response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(replay_response);
        snapshot = tokio::select! {
            result = &mut response => result.unwrap(),
            stopped = &mut actor => panic!("actor stopped before nested FIFO snapshot: {stopped:?}"),
        };
    }
    let writer = session.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
    assert!(snapshot.is_none(), "snapshot must follow policy removal");
    mutation
        .try_recv()
        .expect("retained mutation acknowledged before its snapshot")
        .unwrap();
    assert!(session.pending_replay.is_none());
    assert!(session.deferred_commands.is_empty());
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::RouteMonitoring { .. }
    ));
    assert!(bmp_rx.try_recv().is_err());
    assert!(rib_rx.try_recv().is_err());
}

#[expect(
    clippy::too_many_lines,
    reason = "one paused-time proof spans all three waits, BMP FIFO order and the shared deadline"
)]
#[tokio::test(start_paused = true)]
async fn replay_admission_reads_keep_queue_position_and_original_deadline() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut session, mut old_rib_rx, mut old_bmp_rx) =
        make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while old_rib_rx.try_recv().is_ok() {}
    while old_bmp_rx.try_recv().is_ok() {}
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let (bmp_tx, mut bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx.clone());
    let peer_info = session.build_bmp_peer_info();
    bmp_tx
        .try_send(BmpEvent::RouteMonitoring {
            peer_info: peer_info.clone(),
            update_pdu: Bytes::from_static(b"held"),
        })
        .unwrap();
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    session.rib_tx = rib_tx.clone();
    let (held, _held_reply) = oneshot::channel();
    rib_tx
        .try_send(RibUpdate::QueryLocRibCount { reply: held })
        .unwrap();
    let (reply, mut response) = oneshot::channel();
    let started = tokio::time::Instant::now();
    let mut admission = Box::pin(session.handle_command(PeerCommand::ReplayOutbound { reply }));
    assert!(
        poll_fn(|cx| Poll::Ready(admission.as_mut().poll(cx)))
            .await
            .is_pending()
    );

    // Step 1: RIB full. Read is answered; nothing reaches BMP.
    let (state_reply, mut state) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryState { reply: state_reply })
        .unwrap();
    let step1 = tokio::select! {
        s = &mut state => s.unwrap(),
        done = &mut admission => panic!("admission ended in step 1: {done:?}"),
    };
    assert_eq!(step1.fsm_state, SessionState::Established);
    assert_eq!(
        bmp_rx.len(),
        1,
        "only the held BMP event exists before RIB reservation"
    );

    // Release RIB after 2 s; the BMP queue is still full.
    tokio::time::advance(Duration::from_secs(2)).await;
    let _ = rib_rx.recv().await;
    assert!(
        poll_fn(|cx| Poll::Ready(admission.as_mut().poll(cx)))
            .await
            .is_pending(),
        "replay waits on the full BMP queue after reserving RIB"
    );
    let later = bmp_tx.send(BmpEvent::RouteMonitoring {
        peer_info,
        update_pdu: Bytes::from_static(b"later"),
    });
    tokio::pin!(later);
    assert!(
        poll_fn(|cx| Poll::Ready(later.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    let (state_reply, mut state) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryState { reply: state_reply })
        .unwrap();
    let step2 = tokio::select! {
        s = &mut state => s.unwrap(),
        done = &mut admission => panic!("admission ended in step 2: {done:?}"),
    };
    assert_eq!(step2.fsm_state, SessionState::Established);

    // Drain the held event, then Begin; `later` stays behind Begin.
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::RouteMonitoring { .. }
    ));
    assert!(
        poll_fn(|cx| Poll::Ready(admission.as_mut().poll(cx)))
            .await
            .is_pending(),
        "replay waits for BMP enrollment after Begin"
    );
    let begin = bmp_rx.try_recv().expect("Begin is next in the BMP FIFO");
    assert!(matches!(&begin, BmpEvent::OutboundReplayBegin { .. }));
    later.await.unwrap();
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::RouteMonitoring { .. }
    ));

    // Step 3: enrollment waits without an answer for the remaining 2 s.
    tokio::time::advance(Duration::from_secs(2)).await;
    let (state_reply, mut state) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryState { reply: state_reply })
        .unwrap();
    let step3 = tokio::select! {
        s = &mut state => s.unwrap(),
        done = &mut admission => panic!("admission ended in step 3: {done:?}"),
    };
    assert_eq!(step3.fsm_state, SessionState::Established);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(1), &mut admission)
            .await
            .is_ok(),
        "the three stages share one five-second deadline"
    );
    let err = response.try_recv().expect("replay answers at five seconds");
    assert!(
        matches!(
            err,
            Err(PeerCommandError::TimedOut {
                operation: "replay_outbound",
                ..
            })
        ),
        "{err:?}"
    );
    assert_eq!(
        tokio::time::Instant::now() - started,
        Duration::from_secs(5)
    );
    drop(admission);
    assert!(
        session.pending_replay.is_none(),
        "a timed-out replay cancels its token"
    );
    assert!(
        !session.replay_eor_suppressed,
        "enrollment alone does not suppress ordinary End-of-RIB"
    );
    assert_eq!(
        rib_tx.capacity(),
        1,
        "failed replay releases its RIB reservation"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "no ReplayPeerOutbound after a failed replay"
    );
    let writer = session.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
}

// The caller uses the same state budget as the peer-manager collector and the
// unchanged absolute import-stat deadline; both commands share the real FIFO.
async fn replay_read_pair(
    commands: &mpsc::Sender<PeerCommand>,
) -> (
    crate::StateQueryOutcome,
    crate::SessionQueryOutcome<Option<crate::ImportPolicyTermHits>>,
) {
    tokio::join!(
        crate::PeerHandle::query_state_outcome_with(commands.clone(), Duration::from_millis(100)),
        crate::PeerHandle::query_import_policy_term_hits_with_deadline(
            commands.clone(),
            tokio::time::Instant::now() + Duration::from_secs(2),
        ),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "real actor fixture retains all three held stages, read service, the close behind a mutation and cleanup"
)]
async fn exercise_live_replay_admission(wait: ReplayAdmissionWait) {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut session, mut old_rib_rx, mut old_bmp_rx) =
        make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while old_rib_rx.try_recv().is_ok() {}
    while old_bmp_rx.try_recv().is_ok() {}
    session.install_import_policy(Some(rustbgpd_policy::PolicyChain::new(vec![])));
    let generation = session.import_policy_generation;
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let (bmp_tx, mut bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx.clone());
    if wait == ReplayAdmissionWait::Bmp {
        bmp_tx
            .try_send(BmpEvent::RouteMonitoring {
                peer_info: session.build_bmp_peer_info(),
                update_pdu: Bytes::from_static(b"held admission"),
            })
            .unwrap();
    }
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    session.rib_tx = rib_tx.clone();
    let held = if wait == ReplayAdmissionWait::Rib {
        let (held, _held_reply) = oneshot::channel();
        rib_tx
            .try_send(RibUpdate::QueryLocRibCount { reply: held })
            .unwrap();
        true
    } else {
        false
    };
    let (reply, mut replay_response) = oneshot::channel();
    commands
        .try_send(PeerCommand::ReplayOutbound { reply })
        .unwrap();
    let close = match wait {
        ReplayAdmissionWait::Enrollment => PeerCommand::BfdDown,
        ReplayAdmissionWait::Bmp => PeerCommand::disable(None),
        ReplayAdmissionWait::Rib => PeerCommand::StopForReconnect { reason: None },
    };
    let started = tokio::time::Instant::now();
    let reads;
    let after_close;
    let mut mutation = None;
    {
        let actor = session.run();
        tokio::pin!(actor);
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(commands.capacity(), commands.max_capacity());
        if wait == ReplayAdmissionWait::Enrollment {
            let begin = bmp_rx.try_recv().expect("Begin admitted before enrollment");
            assert!(matches!(&begin, BmpEvent::OutboundReplayBegin { .. }));
        }

        // Small snapshots are answered while the replay keeps waiting.
        reads = tokio::select! {
            result = replay_read_pair(&commands) => result,
            stopped = &mut actor => panic!("actor stopped during held admission: {stopped:?}"),
        };
        assert!(
            matches!(
                replay_response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "live replay stays pending while reads complete"
        );
        assert_eq!(rib_tx.capacity(), 0, "RIB reservation consumes the slot");

        // A queued diagnostic holds later snapshots in the FIFO; once its
        // caller leaves, before or after it is queued, they are answered
        // while the replay still waits.
        for cancel_after_deferral in [false, true] {
            let (reply, diagnostic) = oneshot::channel();
            let mut diagnostic = Some(diagnostic);
            if !cancel_after_deferral {
                drop(diagnostic.take());
            }
            commands
                .try_send(PeerCommand::QueryWarmCheckpointState { reply })
                .unwrap();
            let later = replay_read_pair(&commands);
            tokio::pin!(later);
            assert!(
                poll_fn(|cx| Poll::Ready(later.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            if cancel_after_deferral {
                assert!(
                    poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                        .await
                        .is_pending()
                );
                assert!(
                    poll_fn(|cx| Poll::Ready(later.as_mut().poll(cx)))
                        .await
                        .is_pending(),
                    "live diagnostic holds both later snapshots in the FIFO"
                );
                drop(diagnostic.take());
            }
            let result = tokio::select! {
                result = &mut later => result,
                stopped = &mut actor => panic!("actor stopped during held admission: {stopped:?}"),
            };
            assert!(
                matches!(
                    &result,
                    (
                        crate::StateQueryOutcome::State(_),
                        crate::SessionQueryOutcome::Reply(Some(_))
                    )
                ),
                "{wait:?}, cancel after deferral {cancel_after_deferral}: \
                 snapshots behind a canceled diagnostic are answered: {result:?}"
            );
            assert!(matches!(
                replay_response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }

        // A mutation queues and the replay keeps waiting; the close queued
        // behind it ends the wait at once rather than after the five-second
        // replay window, and both run in order.
        let (reply, ack) = oneshot::channel();
        if wait != ReplayAdmissionWait::Bmp {
            mutation = Some(ack); // Bmp: a lost acknowledgement never cancels a mutation.
        }
        commands
            .try_send(PeerCommand::UpdateImportPolicy {
                limits: None,
                policy: Some(Box::new(rustbgpd_policy::PolicyChain::new(vec![]))),
                // An ordering probe, not a policy change: exempt from the
                // Route Refresh refusal.
                install: crate::handle::ImportPolicyInstall::Restore,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .unwrap();
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(commands.capacity(), commands.max_capacity());
        assert!(
            matches!(
                replay_response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "{wait:?}: a queued mutation does not end the replay"
        );
        commands.try_send(close).unwrap();
        // The Bmp fixture still holds the channel full: the close's Peer Down
        // must not wait for room.
        after_close = tokio::select! {
            result = replay_read_pair(&commands) => result,
            stopped = &mut actor => panic!("actor stopped before FIFO control: {stopped:?}"),
        };
    }
    let elapsed = tokio::time::Instant::now() - started;
    let replay_ended = session.pending_replay.is_none();
    if let Some(writer) = session.writer_join.take() {
        writer.abort();
        let _ = writer.await;
    }
    if held {
        assert!(matches!(
            rib_rx.try_recv().unwrap(),
            RibUpdate::QueryLocRibCount { .. }
        ));
    }
    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, RibUpdate::ReplayPeerOutbound { .. }),
            "ended replay is not admitted later"
        );
    }
    if let Some(mut mutation) = mutation {
        mutation
            .try_recv()
            .expect("mutation acknowledged before the close")
            .unwrap();
    }
    let (crate::StateQueryOutcome::State(state), crate::SessionQueryOutcome::Reply(Some(counters))) =
        reads
    else {
        panic!("{wait:?}: live admission exhausted a snapshot budget: {reads:?}");
    };
    assert_eq!(state.fsm_state, SessionState::Established);
    assert_eq!(counters.generation, generation);
    assert_eq!(counters.evals, 0);
    let (crate::StateQueryOutcome::State(state), crate::SessionQueryOutcome::Reply(Some(counters))) =
        after_close
    else {
        panic!("{wait:?}: the close behind the mutation was hidden: {after_close:?}");
    };
    assert_eq!(
        state.fsm_state,
        SessionState::Idle,
        "{wait:?}: close observed"
    );
    assert_eq!(counters.generation, generation + 1, "mutation ran first");
    assert_eq!(
        elapsed,
        Duration::ZERO,
        "{wait:?}: no replay deadline or read budget elapsed"
    );
    assert!(
        matches!(
            replay_response.try_recv(),
            Ok(Err(PeerCommandError::ReplayUnavailable(_)))
        ),
        "{wait:?}: the close ends the replay with a retryable refusal"
    );
    assert!(replay_ended);
}

/// An Established session with a replay queued, whose admission waits on a full
/// BMP queue for as long as the caller keeps the last element.
async fn session_with_blocked_replay(
    graceful_restart: bool,
) -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    oneshot::Receiver<Result<(), PeerCommandError>>,
    (
        mpsc::Receiver<RibUpdate>,
        mpsc::Receiver<BmpEvent>,
        TcpStream,
    ),
) {
    let (mut session, rib_rx, mut old_bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while old_bmp_rx.try_recv().is_ok() {}
    if graceful_restart {
        run_loop::negotiate_graceful_restart(&mut session, false);
    }
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    // Begin waits behind a held event on a one-slot BMP channel.
    let (bmp_tx, bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx.clone());
    bmp_tx
        .try_send(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(b"held admission"),
        })
        .unwrap();
    let (reply, replay_response) = oneshot::channel();
    commands
        .try_send(PeerCommand::ReplayOutbound { reply })
        .unwrap();
    (session, commands, replay_response, (rib_rx, bmp_rx, server))
}

/// A graceful-restart close read during a replay admission wait ends the wait
/// and is answered inside the peer manager's 500 ms bound, not withdrawn while
/// the five-second replay window runs. Without graceful restart it would keep
/// the session, so it does not end the replay.
#[tokio::test(start_paused = true)]
async fn replay_admission_yields_to_a_graceful_restart_close_that_applies() {
    const CALLER_BOUND: Duration = Duration::from_millis(500);

    for applies in [true, false] {
        let (mut session, commands, mut replay_response, _held) =
            session_with_blocked_replay(applies).await;
        let started = tokio::time::Instant::now();
        // Read the replay's answer before dropping the actor drops its sender.
        let (closed, replayed) = {
            let actor = session.run();
            tokio::pin!(actor);
            let close =
                crate::PeerHandle::close_for_graceful_restart_with(commands.clone(), CALLER_BOUND);
            tokio::pin!(close);
            let closed = tokio::select! {
                biased;
                closed = &mut close => closed,
                _ = &mut actor => close.await,
            };
            (closed, replay_response.try_recv())
        };
        let elapsed = tokio::time::Instant::now() - started;
        if applies {
            assert_eq!(closed, Ok(true), "the close is decided, not withdrawn");
            assert_eq!(elapsed, Duration::ZERO);
            assert!(matches!(
                replayed,
                Ok(Err(PeerCommandError::ReplayUnavailable(_)))
            ));
        } else {
            assert!(
                matches!(closed, Err(PeerCommandError::TimedOut { .. })),
                "{closed:?}"
            );
            assert_eq!(elapsed, CALLER_BOUND);
            assert_eq!(
                replayed,
                Err(oneshot::error::TryRecvError::Empty),
                "a close that would keep the session does not end the replay"
            );
            assert_eq!(session.fsm.state(), SessionState::Established);
        }
    }
}

/// A graceful-restart close whose caller stopped waiting before the session
/// read it does nothing when it runs, so it must not cost the replay either.
#[tokio::test(start_paused = true)]
async fn replay_admission_outlasts_a_withdrawn_graceful_restart_close() {
    let (mut session, commands, mut replay_response, _held) =
        session_with_blocked_replay(true).await;
    // The session is not running yet: the caller's bound ends first.
    let closed = crate::PeerHandle::close_for_graceful_restart_with(
        commands.clone(),
        Duration::from_millis(500),
    )
    .await;
    assert!(
        matches!(closed, Err(PeerCommandError::TimedOut { .. })),
        "{closed:?}"
    );
    {
        let actor = session.run();
        tokio::pin!(actor);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut actor)
                .await
                .is_err()
        );
        assert_eq!(
            commands.capacity(),
            commands.max_capacity(),
            "the replay wait read the withdrawn close"
        );
        assert_eq!(
            replay_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty),
            "a withdrawn close ended the replay"
        );
    }
    assert!(matches!(
        session.deferred_commands.front(),
        Some(PeerCommand::CloseForGracefulRestart { .. })
    ));
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// A link check read during a replay admission wait is judged on arrival.
/// With its interface up it takes no slot, so a snapshot behind it is
/// answered while the replay keeps waiting. With its interface down it ends
/// the wait at once and closes the session, not after the replay window.
#[tokio::test(start_paused = true)]
async fn replay_admission_judges_link_checks_on_arrival() {
    use super::interface_down::{feed, healthy, iface, set};
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    for link_down in [false, true] {
        let (mut session, mut old_rib_rx, mut old_bmp_rx) =
            make_test_session_with_rib_and_bmp(65001, 65002);
        session.config.bmp_rib_out = true;
        let (links, link_state) = feed(healthy());
        session.config.link_state = link_state;
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        read_single_bgp_message(&mut server).await;
        read_single_bgp_message(&mut server).await;
        while old_rib_rx.try_recv().is_ok() {}
        while old_bmp_rx.try_recv().is_ok() {}
        let (commands, receiver) = mpsc::channel(8);
        session.commands = receiver;
        // Begin waits behind a held event on a one-slot BMP channel.
        let (bmp_tx, _bmp_rx) = mpsc::channel(1);
        session.bmp_tx = Some(bmp_tx.clone());
        bmp_tx
            .try_send(BmpEvent::RouteMonitoring {
                peer_info: session.build_bmp_peer_info(),
                update_pdu: Bytes::from_static(b"held admission"),
            })
            .unwrap();
        let (reply, mut replay_response) = oneshot::channel();
        commands
            .try_send(PeerCommand::ReplayOutbound { reply })
            .unwrap();
        let started = tokio::time::Instant::now();
        let (state, outcome) = {
            let actor = session.run();
            tokio::pin!(actor);
            assert!(
                poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            assert_eq!(commands.capacity(), commands.max_capacity());
            if link_down {
                set(&links, iface(1, true, false, &["127.0.0.1"]));
            }
            commands.try_send(PeerCommand::CheckLinks).unwrap();
            let (reply, state) = oneshot::channel();
            commands
                .try_send(PeerCommand::QueryState { reply })
                .unwrap();
            let state = tokio::select! {
                state = state => state.unwrap(),
                stopped = &mut actor => panic!("actor stopped: {stopped:?}"),
            };
            (state, replay_response.try_recv())
        };
        assert_eq!(
            tokio::time::Instant::now() - started,
            Duration::ZERO,
            "link down {link_down}: no replay window elapsed"
        );
        if link_down {
            assert_eq!(state.fsm_state, SessionState::Idle, "the check closed");
            assert!(
                matches!(outcome, Ok(Err(PeerCommandError::ReplayUnavailable(_)))),
                "{outcome:?}"
            );
        } else {
            assert_eq!(state.fsm_state, SessionState::Established);
            assert!(
                matches!(outcome, Err(oneshot::error::TryRecvError::Empty)),
                "the replay still waits: {outcome:?}"
            );
            assert!(session.deferred_commands.is_empty(), "no slot taken");
        }
        if let Some(writer) = session.writer_join.take() {
            writer.abort();
            let _ = writer.await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn replay_caller_cancellation_releases_bmp_admission() {
    exercise_canceled_replay_admission(ReplayAdmissionWait::Bmp).await;
}

#[tokio::test(start_paused = true)]
async fn replay_caller_cancellation_releases_enrollment_wait() {
    exercise_canceled_replay_admission(ReplayAdmissionWait::Enrollment).await;
}

#[tokio::test(start_paused = true)]
async fn replay_caller_cancellation_releases_rib_admission() {
    exercise_canceled_replay_admission(ReplayAdmissionWait::Rib).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "three real admission waits retain cancellation, query recovery, exact token and wire/BMP EoR evidence"
)]
async fn exercise_canceled_replay_admission(wait: ReplayAdmissionWait) {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (mut session, mut old_rib_rx, mut old_bmp_rx) =
        make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while old_rib_rx.try_recv().is_ok() {}
    while old_bmp_rx.try_recv().is_ok() {}
    session.install_import_policy(Some(rustbgpd_policy::PolicyChain::new(vec![])));
    let generation = session.import_policy_generation;
    let (bmp_tx, mut bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx.clone());
    if wait == ReplayAdmissionWait::Bmp {
        bmp_tx
            .try_send(BmpEvent::RouteMonitoring {
                peer_info: session.build_bmp_peer_info(),
                update_pdu: Bytes::from_static(b"held admission"),
            })
            .unwrap();
    }
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    session.rib_tx = rib_tx.clone();
    let held = if wait == ReplayAdmissionWait::Rib {
        let (held, _held_reply) = oneshot::channel();
        rib_tx
            .try_send(RibUpdate::QueryLocRibCount { reply: held })
            .unwrap();
        true
    } else {
        false
    };

    let (reply, response) = oneshot::channel();
    let mut scheduling = Box::pin(session.handle_command(PeerCommand::ReplayOutbound { reply }));
    assert!(
        poll_fn(|cx| Poll::Ready(scheduling.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    let token = if wait == ReplayAdmissionWait::Enrollment {
        let begin = bmp_rx
            .try_recv()
            .expect("Begin admitted before enrollment wait");
        let BmpEvent::OutboundReplayBegin { replay, .. } = &begin else {
            panic!("expected the operation's exact Begin token");
        };
        Some(Arc::clone(replay))
    } else {
        None
    };
    drop(response);
    let released = tokio::time::timeout(Duration::from_secs(2), scheduling.as_mut())
        .await
        .is_ok();
    drop(scheduling);
    let canceled =
        session.pending_replay.is_none() && token.as_ref().is_none_or(|token| !token.is_valid());
    let suppressed = session.replay_eor_suppressed;

    // These real handlers must run before either bounded downstream queue is
    // released. They read the installed session, not a cached/fabricated reply.
    let (state_reply, state) = oneshot::channel();
    assert!(
        session
            .handle_command(PeerCommand::QueryState { reply: state_reply })
            .await
            .is_continue()
    );
    let state = state.await.unwrap();
    let (counter_reply, counter_result) = oneshot::channel();
    assert!(
        session
            .handle_command(PeerCommand::QueryImportPolicyTermHits {
                reply: counter_reply
            })
            .await
            .is_continue()
    );
    let counters = counter_result.await.unwrap().unwrap();
    assert_eq!(
        rib_tx.capacity(),
        usize::from(!held),
        "cancellation releases an acquired RIB reservation"
    );
    session.cancel_outbound_replay(); // Reap the pending operation on the red control too.
    if wait == ReplayAdmissionWait::Bmp {
        assert!(matches!(
            bmp_rx.try_recv().unwrap(),
            BmpEvent::RouteMonitoring { .. }
        ));
    }
    if held {
        assert!(matches!(
            rib_rx.try_recv().unwrap(),
            RibUpdate::QueryLocRibCount { .. }
        ));
    }
    tokio::task::yield_now().await;
    let no_late_admission = bmp_rx.try_recv().is_err() && rib_rx.try_recv().is_err();

    let eor = session
        .export_encoder
        .snapshot()
        .build_end_of_rib(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    session.enqueue_bulk(&Message::Update(eor)).unwrap();
    // A paused-time timeout may leave the writer's independent KEEPALIVE in
    // front of the bulk EoR. It does not certify or replace the replay marker.
    let eor = loop {
        let message = read_single_raw_bgp_message(&mut server).await;
        if message[18] != 4 {
            break message;
        }
    };
    assert_eq!(eor[18], 2, "ordinary BGP UPDATE still reaches the peer");
    assert_eq!(&eor[19..], &[0, 0, 0, 0], "empty IPv4 unicast EoR");
    let mirrored = bmp_rx.try_recv().is_ok();
    let writer = session.writer_join.take().unwrap();
    writer.abort();
    let _ = writer.await;
    assert!(
        released,
        "{wait:?}: canceled replay retained the session past the read budget"
    );
    assert!(canceled, "{wait:?}: exact replay token remains live");
    assert_eq!(state.fsm_state, SessionState::Established);
    assert_eq!(counters.generation, generation);
    assert!(
        no_late_admission,
        "{wait:?}: canceled work admitted after capacity returned"
    );
    assert!(mirrored, "{wait:?}: enrollment never cleared the view");
    assert!(!suppressed);
}

pub(super) fn pending(session: &PeerSession, token: Arc<BmpReplay>) -> Box<PendingReplay> {
    Box::new(PendingReplay {
        replay: token,
        target: None,
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        peer_info: session.build_bmp_peer_info(),
        end_of_rib: vec![],
        handed_off: false,
        scheduling: None,
        mirrors: Vec::new(),
        reply: None,
    })
}

#[tokio::test]
async fn replay_scheduling_drains_one_slot_queue_and_ack_precedes_completion() {
    exercise_replay_actor(ReplayWait::Neither).await;
}

#[tokio::test]
async fn replay_held_completion_keeps_commands_responsive_and_later_rows_queued() {
    exercise_replay_actor(ReplayWait::Writer).await;
}

#[tokio::test]
async fn replay_held_reset_delays_only_the_mirror_of_the_next_update() {
    exercise_replay_actor(ReplayWait::Reset).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayWait {
    Neither,
    Writer,
    Reset,
}

#[expect(
    clippy::too_many_lines,
    reason = "real actor fixture verifies the complete scheduling, writer, and BMP ordering boundary"
)]
async fn exercise_replay_actor(wait: ReplayWait) {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    recv_peer_up_after_export_context(&mut rib_rx).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while bmp_rx.try_recv().is_ok() {}
    let (outbound_tx, outbound_rx) = mpsc::channel(1);
    session.outbound_rx = outbound_rx;
    session.outbound_tx = outbound_tx.clone();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    session.commands = cmd_rx;
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let (admit_tx, admit_rx) = oneshot::channel();
    let (reply, response) = oneshot::channel();
    let mut operation = pending(&session, Arc::clone(&token));
    operation.scheduling = Some(Scheduling::Rib(admit_rx));
    operation.reply = Some(reply);
    session.pending_replay = Some(operation);
    session.replay_eor_suppressed = true;
    let exact: Arc<dyn rustbgpd_rib::ExactExportSnapshot> = session.publish_export_profile();
    let actual_completed = session.writer_completed.as_ref().unwrap().clone();
    let (release, held) = tokio::sync::watch::channel(0);
    if wait == ReplayWait::Writer {
        session.writer_completed = Some(held);
    }
    let actor = tokio::spawn(async move { session.run().await });
    for _ in 0..4 {
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(Arc::clone(&exact));
        update.announce = vec![make_route(100)].into();
        update.next_hop_override = vec![None].into();
        tokio::time::timeout(Duration::from_secs(1), outbound_tx.send(update))
            .await
            .unwrap()
            .unwrap();
    }
    let mut terminal = empty_outbound_update();
    terminal.replay = Some(Arc::clone(&token));
    terminal.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    outbound_tx.send(terminal).await.unwrap();
    admit_tx.send(Ok(())).unwrap();
    let BmpEvent::OutboundReplayReset { reply, .. } = bmp_rx.recv().await.unwrap() else {
        panic!("expected reset");
    };
    if wait != ReplayWait::Reset {
        reply.try_send(true).unwrap();
    }
    for _ in 0..4 {
        assert!(matches!(
            bmp_rx.recv().await.unwrap(),
            BmpEvent::RouteMonitoring { .. }
        ));
    }
    let mut response = response;
    if wait != ReplayWait::Reset {
        tokio::time::timeout(Duration::from_secs(1), &mut response)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    let mut later = empty_outbound_update();
    later.exact_export_snapshot = Some(exact);
    later.announce = vec![make_route(200)].into();
    later.next_hop_override = vec![None].into();
    outbound_tx.send(later).await.unwrap();
    let mut rows = 4;
    if wait == ReplayWait::Reset {
        tokio::time::timeout(Duration::from_secs(1), async {
            for _ in 0..7 {
                assert!(matches!(
                    read_single_bgp_message(&mut server).await,
                    Message::Update(_)
                ));
            }
        })
        .await
        .expect("the live UPDATE after both terminal EoRs must reach BGP before reset answers");
        assert!(bmp_rx.try_recv().is_err(), "no copy ahead of the terminal");
        reply.try_send(true).unwrap();
        response.await.unwrap().unwrap();
    }
    if wait == ReplayWait::Writer {
        for _ in 0..6 {
            assert!(matches!(
                read_single_bgp_message(&mut server).await,
                Message::Update(_)
            ));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(10), bmp_rx.recv())
                .await
                .is_err()
        );
        let (reply, response) = oneshot::channel();
        cmd_tx
            .send(PeerCommand::QueryState { reply })
            .await
            .unwrap();
        let state = tokio::time::timeout(Duration::from_secs(1), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.fsm_state, SessionState::Established);
        assert_eq!(
            outbound_tx.capacity(),
            0,
            "later UPDATE must remain in the existing bounded queue"
        );
        release.send(*actual_completed.borrow()).unwrap();
    }
    let mut complete = false;
    while rows < 5 {
        match tokio::time::timeout(Duration::from_secs(1), bmp_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            BmpEvent::RouteMonitoring { .. } => {
                rows += 1;
                assert_eq!(
                    complete,
                    rows == 5,
                    "later row must follow replay completion"
                );
            }
            BmpEvent::OutboundReplayComplete { end_of_rib, .. } => {
                assert_eq!(rows, 4);
                assert_eq!(end_of_rib.len(), 2);
                assert_eq!(&end_of_rib[0][19..], &[0, 0, 0, 0]);
                assert_eq!(&end_of_rib[1][19..], &[0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1]);
                complete = true;
            }
            other => panic!("unexpected event {other:?}"),
        }
    }
    let unread = match wait {
        ReplayWait::Writer => 1,
        ReplayWait::Neither => 7,
        ReplayWait::Reset => 0,
    };
    for _ in 0..unread {
        assert!(matches!(
            read_single_bgp_message(&mut server).await,
            Message::Update(_)
        ));
    }
    drop(cmd_tx);
    tokio::time::timeout(Duration::from_secs(1), actor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn replay_fence_waits_for_bulk_watermark_and_cancellation_is_permanent() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let mut operation = pending(&session, Arc::clone(&token));
    operation.target = Some(10);
    operation.end_of_rib = vec![Bytes::from_static(b"terminal")];
    session.pending_replay = Some(operation);
    let (written, receiver) = tokio::sync::watch::channel(9);
    session.writer_completed = Some(receiver);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(10),
            poll_completion(&mut session.pending_replay, &mut session.writer_completed)
        )
        .await
        .is_err()
    );
    token.cancel();
    written.send(10).unwrap();
    let progress =
        poll_completion(&mut session.pending_replay, &mut session.writer_completed).await;
    assert!(matches!(progress, ReplayProgress::Completed(false)));
    session.finish_outbound_replay(progress);
    assert!(bmp_rx.try_recv().is_err());
    assert!(!token.is_valid());
}

#[tokio::test]
async fn replay_caller_drop_during_scheduling_cancels_without_completion() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let (_admit_tx, admit_rx) = oneshot::channel();
    let (reply, response) = oneshot::channel();
    let mut operation = pending(&session, Arc::clone(&token));
    operation.scheduling = Some(Scheduling::Rib(admit_rx));
    operation.reply = Some(reply);
    session.pending_replay = Some(operation);
    drop(response);
    let progress =
        poll_completion(&mut session.pending_replay, &mut session.writer_completed).await;
    session.finish_outbound_replay(progress);
    assert!(!token.is_valid());
    assert!(session.pending_replay.is_none());
    assert!(bmp_rx.try_recv().is_err());
}

#[tokio::test]
async fn replay_suppresses_ordinary_eor_after_cancel_and_writer_replacement_invalidates() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    session.pending_replay = Some(pending(&session, Arc::clone(&token)));
    session.replay_eor_suppressed = true;
    session.cancel_outbound_replay();
    let eor = session
        .export_encoder
        .snapshot()
        .build_end_of_rib(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    session.enqueue_bulk(&Message::Update(eor)).unwrap();
    assert!(bmp_rx.try_recv().is_err());
    assert!(!token.is_valid());
    let (next, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    session.pending_replay = Some(pending(&session, Arc::clone(&next)));
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    assert!(!next.is_valid());
    assert!(session.pending_replay.is_none());
}

#[tokio::test]
async fn replay_expiry_and_full_bmp_source_never_certify_completion() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let mut operation = pending(&session, Arc::clone(&token));
    operation.deadline = tokio::time::Instant::now();
    operation.target = Some(1);
    session.pending_replay = Some(operation);
    let (_written, receiver) = tokio::sync::watch::channel(0);
    session.writer_completed = Some(receiver);
    let progress =
        poll_completion(&mut session.pending_replay, &mut session.writer_completed).await;
    session.finish_outbound_replay(progress);
    assert!(!token.is_valid());
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let mut operation = pending(&session, Arc::clone(&token));
    operation.end_of_rib = vec![Bytes::from_static(b"terminal")];
    session.pending_replay = Some(operation);
    let sender = session.bmp_tx.as_ref().unwrap();
    for _ in 0..sender.max_capacity() {
        sender
            .try_send(BmpEvent::RouteMonitoring {
                peer_info: session.build_bmp_peer_info(),
                update_pdu: Bytes::from_static(b"old"),
            })
            .unwrap();
    }
    session.finish_outbound_replay(ReplayProgress::Completed(true));
    assert!(!token.is_valid());
    while let Ok(event) = bmp_rx.try_recv() {
        assert!(!matches!(event, BmpEvent::OutboundReplayComplete { .. }));
    }
}

#[tokio::test]
async fn replay_queued_completion_expiry_cannot_be_replaced_by_an_ordinary_eor() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let mut operation = pending(&session, Arc::clone(&token));
    operation.end_of_rib = vec![Bytes::from_static(b"terminal")];
    session.pending_replay = Some(operation);
    session.replay_eor_suppressed = true;
    session.finish_outbound_replay(ReplayProgress::Completed(true));
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::OutboundReplayComplete { .. }
    ));
    token.cancel(); // Models rejection/expiry while Complete waits in the BMP queue.
    let eor = session
        .export_encoder
        .snapshot()
        .build_end_of_rib(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    session.enqueue_bulk(&Message::Update(eor)).unwrap();
    assert!(session.replay_eor_suppressed);
    assert!(bmp_rx.try_recv().is_err());
}

#[tokio::test]
async fn replay_outbound_rejects_empty_or_mixed_families_before_enrollment_or_traffic() {
    for families in [
        vec![],
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::FlowSpec)],
    ] {
        let (mut session, mut rib_rx, mut bmp_rx) =
            make_test_session_with_rib_and_bmp(65001, 65002);
        session.config.bmp_rib_out = true;
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        read_single_bgp_message(&mut server).await;
        read_single_bgp_message(&mut server).await;
        while rib_rx.try_recv().is_ok() {}
        while bmp_rx.try_recv().is_ok() {}
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = families;
        install_test_negotiated_session(&mut session, negotiated);
        let admitted = session.writer_bulk_admitted;
        let (reply, response) = oneshot::channel();
        session.start_outbound_replay(reply).await;
        assert!(
            matches!(response.await.unwrap(), Err(PeerCommandError::ReplayUnsupported(message)) if message.contains("unicast-only"))
        );
        assert!(session.pending_replay.is_none());
        assert!(!session.replay_eor_suppressed);
        assert_eq!(session.writer_bulk_admitted, admitted);
        assert!(bmp_rx.try_recv().is_err());
        assert!(rib_rx.try_recv().is_err());
        let mut byte = [0];
        assert!(
            tokio::time::timeout(Duration::from_millis(10), server.read(&mut byte))
                .await
                .is_err()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn replay_terminal_pacing_fences_all_markers_and_cancels_tail() {
    for byte_pressure in [false, true] {
        for cancel in [false, true] {
            let (mut session, _rib_rx, mut bmp_rx) =
                make_test_session_with_rib_and_bmp(65001, 65002);
            session.config.bmp_rib_out = true;
            session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
            let (bulk, mut receiver) = mpsc::channel(if byte_pressure { 16 } else { 1 });
            let (completed, completion) = tokio::sync::watch::channel(0);
            let baseline = if byte_pressure {
                session.writer_completed = Some(completion);
                super::super::writer::WRITER_BYTE_BUDGET - u64::from(rustbgpd_wire::MAX_MESSAGE_LEN)
            } else {
                0
            };
            session.writer_bulk_admitted = baseline;
            session.writer_bulk_tx = Some(bulk);
            let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
            session.pending_replay = Some(pending(&session, Arc::clone(&token)));
            let mut terminal = empty_outbound_update();
            terminal.replay = Some(token);
            terminal.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
            session.handle_outbound_route_update(terminal).await;
            assert_eq!(receiver.len(), 1);
            assert!(session.pending_outbound.is_some());
            assert!(session.pending_replay.as_ref().unwrap().target.is_none());
            assert!(bmp_rx.try_recv().is_err());
            if cancel {
                session.finish_outbound_replay(super::replay::ReplayProgress::Completed(false));
                assert!(session.pending_outbound.is_none());
                assert!(session.outbound_admission_timer.is_none());
                receiver.try_recv().unwrap();
                session.advance_pending_outbound();
                assert!(
                    receiver.is_empty(),
                    "canceled terminal tail must not be sent"
                );
                assert!(bmp_rx.try_recv().is_err());
            } else {
                let first = receiver.try_recv().unwrap();
                if byte_pressure {
                    session.advance_pending_outbound();
                    assert!(
                        receiver.is_empty(),
                        "free channel slots do not bypass the byte guard"
                    );
                    assert!(session.pending_replay.as_ref().unwrap().target.is_none());
                    completed.send_replace(session.writer_bulk_admitted);
                }
                session.advance_pending_outbound();
                assert!(session.pending_outbound.is_none());
                let second = receiver.try_recv().unwrap();
                let target = session.pending_replay.as_ref().unwrap().target.unwrap();
                assert_eq!(
                    target,
                    baseline + u64::try_from(first.len() + second.len()).unwrap()
                );
                assert!(
                    bmp_rx.try_recv().is_err(),
                    "queue admission is not the write fence"
                );
                session.finish_outbound_replay(super::replay::ReplayProgress::Completed(true));
                assert!(
                    matches!(bmp_rx.try_recv().unwrap(), BmpEvent::OutboundReplayComplete { end_of_rib, .. } if end_of_rib.len() == 2)
                );
            }
        }
    }
}

/// A real BMP manager with the session's Peer Up already delivered to its one
/// eligible collector, whose channel holds `capacity` messages.
struct ReplayCollector {
    events: mpsc::Sender<rustbgpd_bmp::BmpEvent>,
    messages: mpsc::Receiver<bytes::Bytes>,
    _control: mpsc::Sender<rustbgpd_bmp::BmpControlEvent>,
}

impl ReplayCollector {
    async fn attach(session: &mut PeerSession, capacity: usize) -> Self {
        use rustbgpd_bmp::{BmpControlEvent, BmpManager, BmpMonitorFilter, BmpVersion};

        let (events, event_rx) = mpsc::channel(8);
        let (control, control_rx) = mpsc::channel(8);
        let (sender, mut messages) = mpsc::channel(capacity);
        let address = "127.0.0.1:11019".parse().unwrap();
        let manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(
                address,
                BmpMonitorFilter {
                    rib_in_pre: false,
                    rib_out_post: true,
                    ..BmpMonitorFilter::default()
                },
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        tokio::spawn(manager.run());
        let (bootstrap, initial) = oneshot::channel();
        control
            .send(BmpControlEvent::CollectorConnected {
                collector_id: 0,
                collector_addr: address,
                sender,
                bootstrap,
            })
            .await
            .unwrap();
        let initial = initial.await.unwrap();
        control
            .send(BmpControlEvent::CollectorBootstrapComplete {
                collector_id: 0,
                generation: initial.generation,
            })
            .await
            .unwrap();
        while control.capacity() != control.max_capacity() {
            tokio::task::yield_now().await;
        }
        session.bmp_tx = Some(events.clone());
        events
            .send(session.build_bmp_peer_up_event())
            .await
            .unwrap();
        assert_eq!(messages.recv().await.unwrap()[5], 3);
        Self {
            events,
            messages,
            _control: control,
        }
    }

    /// BMP message types delivered since the last read.
    async fn message_types(&mut self) -> Vec<u8> {
        let mut types = Vec::new();
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(100), self.messages.recv()).await
        {
            types.push(message[5]);
        }
        types
    }
}

async fn established_rib_out_session() -> (PeerSession, TcpStream) {
    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    (session, server)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParkExit {
    Refusal,
    Timeout,
    Full,
}

#[tokio::test(start_paused = true)]
async fn replay_parking_preserves_live_wire_order_without_blocking_bgp() {
    for exit in [ParkExit::Refusal, ParkExit::Timeout, ParkExit::Full] {
        let (mut session, mut wire) = established_rib_out_session().await;
        let mut collector = ReplayCollector::attach(&mut session, 16).await;
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        session.rib_tx = rib_tx;
        let (commands, receiver) = mpsc::channel(8);
        session.commands = receiver;
        let outbound = session.outbound_tx.clone();
        let exact: Arc<dyn rustbgpd_rib::ExactExportSnapshot> = session.publish_export_profile();
        let (reply, response) = oneshot::channel();
        commands
            .try_send(PeerCommand::ReplayOutbound { reply })
            .unwrap();
        let run = tokio::spawn(async move { session.run().await });
        let Some(RibUpdate::ReplayPeerOutbound {
            replay: token,
            reply,
            ..
        }) = rib_rx.recv().await
        else {
            panic!("expected pending replay");
        };
        let mut sent = Vec::new();
        let capacity = collector.events.max_capacity();
        let limit = capacity / 2;
        let count = if exit == ParkExit::Full { limit } else { 3 };
        for i in 0..count {
            if exit == ParkExit::Refusal && i == count - 1 {
                sent.push(ordinary_eor(&outbound, &mut wire, Arc::clone(&exact)).await);
                assert!(collector.messages.try_recv().is_err());
                break;
            }
            let mut row = make_route(100);
            row.prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(192, 0, 2, u8::try_from(i).unwrap()),
                32,
            ));
            let mut update = empty_outbound_update();
            update.exact_export_snapshot = Some(Arc::clone(&exact));
            update.announce = vec![row].into();
            update.next_hop_override = vec![None].into();
            outbound.send(update).await.unwrap();
            let frame = tokio::time::timeout(
                Duration::from_secs(1),
                read_single_raw_bgp_message(&mut wire),
            )
            .await
            .expect("wire must advance with the RIB answer held");
            assert_eq!(frame[18], 2);
            sent.push(frame);
            if i + 1 < limit {
                assert_eq!(collector.events.capacity(), capacity - i - 1);
                assert!(collector.messages.try_recv().is_err());
            }
        }
        match exit {
            ParkExit::Refusal => {
                token.cancel();
                reply
                    .send(Err(rustbgpd_rib::RibCommandError::internal("family gated")))
                    .unwrap();
                assert!(matches!(
                    response.await.unwrap(),
                    Err(PeerCommandError::ReplayUnavailable(_))
                ));
            }
            ParkExit::Timeout => {
                tokio::time::advance(Duration::from_secs(6)).await;
                assert!(matches!(
                    response.await.unwrap(),
                    Err(PeerCommandError::TimedOut { .. })
                ));
                assert!(reply.send(Ok(())).is_err());
            }
            ParkExit::Full => {
                assert!(matches!(
                    response.await.unwrap(),
                    Err(PeerCommandError::ReplayUnavailable(_))
                ));
                assert!(reply.send(Ok(())).is_err());
            }
        }
        assert!(!token.is_valid());
        for frame in sent {
            let mirror = tokio::time::timeout(Duration::from_secs(1), collector.messages.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mirror[5], 0);
            assert_eq!(
                &mirror[48..],
                frame,
                "{exit:?}: BMP reordered or lost a live UPDATE"
            );
        }
        assert_eq!(collector.message_types().await, [0_u8; 0]);
        run.abort();
        let _ = run.await;
    }
}

type RibAnswer = Result<(), rustbgpd_rib::RibCommandError>;

/// Put `session` in the wait for the RIB's answer, which the returned ends
/// keep open.
fn await_rib_answer(
    session: &mut PeerSession,
) -> (
    oneshot::Sender<RibAnswer>,
    oneshot::Receiver<Result<(), PeerCommandError>>,
) {
    let (token, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let (admit, admitted) = oneshot::channel();
    let (reply, response) = oneshot::channel();
    let mut operation = pending(session, token);
    operation.scheduling = Some(Scheduling::Rib(admitted));
    operation.reply = Some(reply);
    session.pending_replay = Some(operation);
    (admit, response)
}

fn mirror_outbound(session: &mut PeerSession) {
    let mut peer_info = session.build_bmp_peer_info();
    peer_info.is_rib_out = true;
    session.emit_bmp_event(BmpEvent::RouteMonitoring {
        peer_info,
        update_pdu: bytes::Bytes::from_static(&[0xff; 23]),
    });
}

/// However the session ends, its Peer Down follows the copies of what it sent.
#[tokio::test(start_paused = true)]
async fn replay_parked_copies_precede_the_peer_down() {
    for dropped in [false, true] {
        let (mut session, _wire) = established_rib_out_session().await;
        let mut collector = ReplayCollector::attach(&mut session, 64).await;
        let _waiting = await_rib_answer(&mut session);
        mirror_outbound(&mut session);
        mirror_outbound(&mut session);
        if dropped {
            drop(session);
        } else {
            session.end_bmp_stream(rustbgpd_bmp::PeerDownReason::LocalNoNotification(0));
        }
        assert_eq!(collector.message_types().await, [0, 0, 2], "{dropped}");
    }
}

/// Every neighbor shares one BMP queue, so copies waiting for the RIB must not
/// make another neighbor's burst overflow it and force a reset of its view.
#[tokio::test(start_paused = true)]
async fn replay_parking_leaves_queue_room_for_other_neighbors() {
    let (mut session, _wire) = established_rib_out_session().await;
    let mut collector = ReplayCollector::attach(&mut session, 64).await;
    let capacity = collector.events.max_capacity();
    let _waiting = await_rib_answer(&mut session);
    for _ in 1..capacity {
        mirror_outbound(&mut session);
    }
    // The manager handles everything that is not waiting for the RIB.
    collector.message_types().await;

    let (mut other, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65003);
    other.bmp_tx = Some(collector.events.clone());
    for _ in 0..capacity / 2 {
        other.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: other.build_bmp_peer_info(),
            update_pdu: bytes::Bytes::from_static(&[0xff; 23]),
        });
    }
    assert!(
        !other.bmp_stream_diverged,
        "one neighbor's waiting copies overflowed another's monitoring"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionCase {
    StaleSession,
    InitialReplay,
    Withheld,
    Orf,
    MissingEncoder,
    Full,
    Partial,
    Busy,
    Expired,
    LateReply,
    Success,
}

fn replay_rib(
    session: &PeerSession,
    registration: &mut mpsc::Receiver<RibUpdate>,
    case: AdmissionCase,
) -> (
    rustbgpd_rib::RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    use AdmissionCase as C;
    let (_tx, rx) = mpsc::channel(1);
    let (_tx, queries) = mpsc::channel(1);
    let mut rib = rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new());
    let family = (Afi::Ipv4, Safi::Unicast);
    if case == C::Withheld {
        rib = rib.with_selection_deferral(rustbgpd_rib::SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: vec![rustbgpd_rib::SelectionDeferralWaiterConfig {
                peer: session.rib_peer().into(),
                families: vec![family],
            }],
        });
    }
    if matches!(case, C::InitialReplay | C::Busy | C::Success | C::LateReply) {
        let mut route = make_route(100);
        route.peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let count = if case == C::InitialReplay { 10_240 } else { 1 };
        rib.bench_seed_loc_rib(
            (0..count)
                .map(|i| {
                    route.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(i), 32));
                    route.clone()
                })
                .collect(),
        );
    }
    let (tx, mut out) = mpsc::channel(if matches!(case, C::Full | C::Partial) {
        1
    } else {
        8
    });
    while let Ok(mut update) = registration.try_recv() {
        match &mut update {
            RibUpdate::SetPeerExportEncoder { .. } if case == C::MissingEncoder => continue,
            RibUpdate::SetPeerGracefulRestartContext { peer_gr_helper, .. } => {
                *peer_gr_helper = case == C::Withheld;
            }
            RibUpdate::PeerUp {
                outbound_tx,
                negotiated_orf_recv,
                ..
            } => {
                *outbound_tx = tx.clone();
                if case == C::Orf {
                    negotiated_orf_recv.push(family);
                }
            }
            _ => {}
        }
        rib.bench_timed_update(update);
    }
    rib.bench_complete_deferred_registrations();
    if !matches!(case, C::Full | C::Busy) {
        while out.try_recv().is_ok() {}
    }
    (rib, out)
}

async fn ordinary_eor(
    outbound: &mpsc::Sender<OutboundRouteUpdate>,
    wire: &mut TcpStream,
    exact: Arc<dyn rustbgpd_rib::ExactExportSnapshot>,
) -> Vec<u8> {
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(exact);
    update.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
    outbound.send(update).await.unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(1), read_single_raw_bgp_message(wire))
        .await
        .expect("ordinary EoR reaches BGP independently of replay admission");
    assert_eq!(&frame[19..], &[0, 0, 0, 0]);
    frame
}

async fn replay_admission(case: AdmissionCase, during: bool) -> Vec<u8> {
    use AdmissionCase as C;
    let (mut session, mut registration, _bmp) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut wire).await;
    read_single_bgp_message(&mut wire).await;
    let (mut rib, mut out) = replay_rib(&session, &mut registration, case);
    let exact: Arc<dyn rustbgpd_rib::ExactExportSnapshot> = session.publish_export_profile();
    let mut collector = ReplayCollector::attach(&mut session, 8).await;
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let outbound = session.outbound_tx.clone();
    let (reply, response) = oneshot::channel();
    commands
        .try_send(PeerCommand::ReplayOutbound { reply })
        .unwrap();
    let run = tokio::spawn(async move { session.run().await });
    let mut request = registration.recv().await.unwrap();
    let RibUpdate::ReplayPeerOutbound {
        session_id,
        replay,
        reply,
        ..
    } = &mut request
    else {
        panic!("expected ReplayPeerOutbound");
    };
    if during {
        ordinary_eor(&outbound, &mut wire, Arc::clone(&exact)).await;
        assert!(
            collector.message_types().await.is_empty(),
            "early completion"
        );
    }
    if case == C::StaleSession {
        *session_id += 1;
    }
    if case == C::Expired {
        replay.cancel();
    }
    let token = Arc::clone(replay);
    let (answer, mut scheduled) = oneshot::channel();
    let caller = std::mem::replace(reply, answer);
    rib.bench_timed_update(request);
    let result = scheduled.try_recv().unwrap();
    if matches!(case, C::Success | C::LateReply) {
        result.unwrap();
        // Deliver all the RIB's output before its answer, including the terminal.
        let mut saw_route = false;
        while let Ok(update) = out.try_recv() {
            saw_route |= !update.announce.is_empty();
            outbound.send(update).await.unwrap();
        }
        assert!(saw_route);
        let update = tokio::time::timeout(
            Duration::from_secs(1),
            read_single_raw_bgp_message(&mut wire),
        )
        .await
        .expect("the RIB answer must not block the BGP writer");
        assert_eq!(update[18], 2);
        assert!(update.len() > 23, "expected route before the replay EoR");
        assert!(
            collector.message_types().await.is_empty(),
            "output overtook admission"
        );
        if case == C::LateReply {
            tokio::time::advance(Duration::from_secs(6)).await;
            assert!(response.await.unwrap().is_err());
            assert!(!token.is_valid());
            assert!(caller.send(Ok(())).is_err());
        } else {
            caller.send(Ok(())).unwrap();
            response.await.unwrap().unwrap();
        }
    } else {
        let reason = result.as_ref().unwrap_err().to_string();
        let expected = match case {
            C::StaleSession => "session changed",
            C::Withheld | C::Orf | C::InitialReplay | C::Expired => "gated",
            _ => "complete family",
        };
        assert!(reason.contains(expected), "{case:?}: {reason}");
        caller.send(result).unwrap();
        let error = response.await.unwrap().unwrap_err();
        assert!(error.to_string().contains(expected), "{case:?}: {error}");
        if !during {
            ordinary_eor(&outbound, &mut wire, exact).await;
        }
    }
    let types = collector.message_types().await;
    run.abort();
    let _ = run.await;
    types
}

#[tokio::test(start_paused = true)]
async fn replay_admission_refusals_preserve_collector() {
    use AdmissionCase as C;
    let mut unexpected = Vec::new();
    for case in [
        C::StaleSession,
        C::Withheld,
        C::Orf,
        C::MissingEncoder,
        C::Full,
        C::Partial,
        C::Busy,
        C::Expired,
        C::InitialReplay,
    ] {
        for during in [false, true] {
            let types = Box::pin(replay_admission(case, during)).await;
            if types != [0] {
                unexpected.push((case, during, types));
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "expected just the ordinary EoR (case, during wait, BMP types): {unexpected:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn replay_admission_late_answer_never_resets_or_certifies() {
    let types = Box::pin(replay_admission(AdmissionCase::LateReply, true)).await;
    // The RIB already committed the wire UPDATE. It remains ordinary live
    // monitoring after cancellation, without a reset or a terminal marker.
    assert_eq!(types, [0]);
}

#[tokio::test(start_paused = true)]
async fn replay_admission_reset_precedes_route_and_completion() {
    assert_eq!(
        Box::pin(replay_admission(AdmissionCase::Success, true)).await,
        [2, 3, 0, 0]
    );
}

async fn advance_replay(session: &mut PeerSession) {
    let progress =
        poll_completion(&mut session.pending_replay, &mut session.writer_completed).await;
    session.finish_outbound_replay(progress);
}

#[tokio::test(start_paused = true)]
async fn ipv6_eor_after_a_refusal_respects_the_previous_replay() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Answer {
        Accepted,
        Lost,
        Refused,
    }
    for first in [Answer::Accepted, Answer::Lost, Answer::Refused] {
        let (mut session, mut wire) = established_rib_out_session().await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated
            .negotiated_families
            .push((Afi::Ipv6, Safi::Unicast));
        install_test_negotiated_session(&mut session, negotiated);
        let exact: Arc<dyn rustbgpd_rib::ExactExportSnapshot> = session.publish_export_profile();
        let mut collector = ReplayCollector::attach(&mut session, 8).await;
        let (tx, mut requests) = mpsc::channel(1);
        session.rib_tx = tx;

        for answer in [first, Answer::Refused] {
            let (call, response) = oneshot::channel();
            session.start_outbound_replay(call).await;
            let RibUpdate::ReplayPeerOutbound {
                reply,
                replay,
                families,
                ..
            } = requests.try_recv().unwrap()
            else {
                panic!("expected replay request");
            };
            let mut live = empty_outbound_update();
            live.exact_export_snapshot = Some(Arc::clone(&exact));
            live.announce = vec![make_route(100)].into();
            live.next_hop_override = vec![None].into();
            live.end_of_rib = vec![(Afi::Ipv6, Safi::Unicast)];
            session.handle_outbound_route_update(live).await;
            session.advance_pending_outbound(); // EoR follows the live payload slice.
            assert!(session.pending_outbound.is_none());
            let route = read_single_raw_bgp_message(&mut wire).await;
            assert!(route.len() > 23 && route[18] == 2);
            let eor = read_single_raw_bgp_message(&mut wire).await;
            assert_eq!(&eor[19..], &[0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1]);
            assert_eq!(collector.message_types().await, [0_u8; 0]);

            match answer {
                Answer::Accepted => reply.send(Ok(())).unwrap(),
                Answer::Lost => drop(reply),
                Answer::Refused => {
                    replay.cancel();
                    reply
                        .send(Err(rustbgpd_rib::RibCommandError::internal("gated")))
                        .unwrap();
                }
            }
            advance_replay(&mut session).await;
            if answer == Answer::Accepted {
                advance_replay(&mut session).await; // collector reset
                response.await.unwrap().unwrap();
                assert_eq!(collector.message_types().await, [2, 3, 0]);
                let mut terminal = empty_outbound_update();
                terminal.replay = Some(replay);
                terminal.end_of_rib = families;
                session.handle_outbound_route_update(terminal).await;
                advance_replay(&mut session).await; // writer fence
                read_single_bgp_message(&mut wire).await;
                read_single_bgp_message(&mut wire).await;
                assert_eq!(collector.message_types().await, [0, 0]);
            } else {
                assert!(response.await.unwrap().is_err());
                let mut copies = Vec::new();
                while let Ok(Some(pdu)) =
                    tokio::time::timeout(Duration::from_millis(100), collector.messages.recv())
                        .await
                {
                    assert_eq!(pdu[5], 0);
                    copies.push(pdu.slice(48..));
                }
                let mut expected = vec![route];
                if first == Answer::Refused {
                    expected.push(eor);
                }
                assert_eq!(copies, expected, "{first:?} then {answer:?}");
            }
        }
    }
}

/// A failed replay must not reset the BMP collector before the RIB can admit
/// the request: an empty collector view with no terminal `EoR` is worse than a
/// refused replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_does_not_reset_bmp_before_rib_admission() {
    let (mut session, _server) = established_rib_out_session().await;
    let mut collector = ReplayCollector::attach(&mut session, 8).await;

    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    session.rib_tx = rib_tx.clone();
    let (held, _held_reply) = oneshot::channel();
    rib_tx
        .try_send(RibUpdate::QueryLocRibCount { reply: held })
        .unwrap();
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let (reply, response) = oneshot::channel();
    commands
        .try_send(PeerCommand::ReplayOutbound { reply })
        .unwrap();
    let run = tokio::spawn(async move { session.run().await });

    let reset = collector.message_types().await;
    assert!(
        reset.is_empty(),
        "collector was reset before the RIB admitted the replay: {reset:?}"
    );

    let _ = rib_rx.recv().await;
    let update = tokio::time::timeout(Duration::from_secs(2), rib_rx.recv())
        .await
        .expect("RIB gets the replay after enrollment")
        .expect("RIB channel stays open");
    let RibUpdate::ReplayPeerOutbound { reply, .. } = update else {
        panic!("expected ReplayPeerOutbound after enrollment");
    };
    assert_eq!(collector.message_types().await, [0_u8; 0]);
    reply.send(Ok(())).unwrap();
    response.await.unwrap().unwrap();
    assert_eq!(
        collector.message_types().await,
        [2, 3],
        "the reset is one Peer Down followed by Peer Up"
    );
    run.abort();
    let _ = run.await;
}

#[derive(Clone, Copy, Debug)]
enum ReplayFailure {
    /// Another replay holds the collector, so Begin resets nothing.
    EnrollmentRefused,
    /// The collector's channel takes Peer Down but not Peer Up.
    EnrollmentLost,
    /// The RIB goes away between the reservation and the send.
    RibClosed,
    RibRefuses,
    /// The token is canceled before the RIB's acceptance is read.
    ReplayCanceled,
    RibSilent,
    SessionEnds,
}

/// Run one failing replay through the real session loop and BMP manager.
/// Returns the operator's error and the BMP messages the collector got.
async fn fail_replay(failure: ReplayFailure) -> (PeerCommandError, Vec<u8>) {
    let (mut session, _server) = established_rib_out_session().await;
    let capacity = match failure {
        ReplayFailure::EnrollmentLost => 1,
        _ => 8,
    };
    let mut collector = ReplayCollector::attach(&mut session, capacity).await;
    let mut peer_info = session.build_bmp_peer_info();
    peer_info.is_rib_out = true;
    peer_info.is_post_policy = true;
    let (other, other_enrolled) = BmpReplay::new(Duration::from_mins(1));
    if matches!(failure, ReplayFailure::EnrollmentRefused) {
        collector
            .events
            .send(BmpEvent::OutboundReplayBegin {
                peer_info,
                replay: Arc::clone(&other),
            })
            .await
            .unwrap();
        assert!(other_enrolled.await.unwrap());
        assert_eq!(collector.message_types().await, [0_u8; 0]);
    }

    // Hold Begin so the RIB can close between the reservation and the send.
    let (bmp_tx, mut bmp_rx) = mpsc::channel(1);
    session.bmp_tx = Some(bmp_tx);
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    session.rib_tx = rib_tx.clone();
    let (commands, receiver) = mpsc::channel(8);
    session.commands = receiver;
    let (reply, response) = oneshot::channel();
    commands
        .try_send(PeerCommand::ReplayOutbound { reply })
        .unwrap();
    let run = tokio::spawn(async move { session.run().await });
    let begin = bmp_rx.recv().await.unwrap();
    assert!(matches!(begin, BmpEvent::OutboundReplayBegin { .. }));
    // A competitor waits for the one slot: the replay must keep its own.
    tokio::spawn(async move {
        let (reply, _answer) = oneshot::channel();
        let _ = rib_tx.send(RibUpdate::QueryLocRibCount { reply }).await;
    });
    tokio::task::yield_now().await;
    if matches!(failure, ReplayFailure::RibClosed) {
        rib_rx.close();
    }
    collector.events.send(begin).await.unwrap();

    let mut unanswered = None;
    if matches!(
        failure,
        ReplayFailure::RibRefuses
            | ReplayFailure::EnrollmentLost
            | ReplayFailure::ReplayCanceled
            | ReplayFailure::RibSilent
            | ReplayFailure::SessionEnds
    ) {
        let Some(RibUpdate::ReplayPeerOutbound { reply, replay, .. }) = rib_rx.recv().await else {
            panic!("expected ReplayPeerOutbound");
        };
        match failure {
            ReplayFailure::EnrollmentLost => {
                reply.send(Ok(())).unwrap();
                collector
                    .events
                    .send(bmp_rx.recv().await.unwrap())
                    .await
                    .unwrap();
            }
            ReplayFailure::RibRefuses => {
                // The RIB manager cancels the token before it refuses.
                replay.cancel();
                let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                    "End-of-RIB is withheld",
                )));
            }
            ReplayFailure::ReplayCanceled => {
                replay.cancel();
                let _ = reply.send(Ok(()));
            }
            ReplayFailure::SessionEnds => {
                run.abort();
                unanswered = Some(reply);
            }
            _ => unanswered = Some(reply),
        }
    }
    let error = response
        .await
        .expect("replay answers")
        .expect_err("replay fails");
    drop(unanswered);
    let types = collector.message_types().await;
    run.abort();
    let _ = run.await;
    (error, types)
}

const EMPTY_VIEW: &str = "; the collector's view of this neighbor may be empty until a replay \
                          succeeds or a new session starts; repeat the replay";

#[tokio::test(start_paused = true)]
async fn replay_failure_after_the_reset_names_the_empty_collector_view() {
    let (error, types) = fail_replay(ReplayFailure::EnrollmentLost).await;
    assert_eq!(types, [2]);
    let PeerCommandError::ReplayUnavailable(message) = error else {
        panic!("reset failure keeps the replay status: {error:?}");
    };
    assert!(
        message.contains("no eligible") && message.ends_with(EMPTY_VIEW),
        "{message}"
    );
}

#[tokio::test(start_paused = true)]
async fn replay_failure_before_reset_preserves_the_view() {
    for (failure, cause) in [
        (ReplayFailure::RibClosed, "RIB manager is unavailable"),
        (ReplayFailure::RibRefuses, "End-of-RIB is withheld"),
        (
            ReplayFailure::ReplayCanceled,
            "replay was canceled before acknowledgement",
        ),
        (ReplayFailure::SessionEnds, "replay scheduling canceled"),
    ] {
        let (error, types) = fail_replay(failure).await;
        assert!(
            types.is_empty(),
            "{failure:?}: unexpected traffic: {types:?}"
        );
        let PeerCommandError::ReplayUnavailable(message) = error else {
            panic!("{failure:?}: refusal keeps the replay status: {error:?}");
        };
        assert!(message.contains(cause), "{failure:?}: {message}");
        assert!(
            !message.contains("collector's view"),
            "{failure:?}: {message}"
        );
    }

    // A late answer is not a refusal: the peer manager adds that the view
    // may be empty.
    let (error, types) = fail_replay(ReplayFailure::RibSilent).await;
    assert_eq!(types, [0_u8; 0]);
    assert!(matches!(
        error,
        PeerCommandError::TimedOut {
            operation: "replay_outbound",
            ..
        }
    ));
}

/// However a replay ends once its budget is spent, the operator gets the
/// timeout, not a refusal or a session failure.
#[tokio::test]
async fn replay_ending_after_its_budget_reports_a_timeout() {
    let refusal = PeerCommandError::ReplayUnavailable("the operation expired".into());
    for ending in [Some(Ok(())), Some(Err(refusal)), None] {
        let case = format!("{ending:?}");
        let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
        let (token, _enrolled) = BmpReplay::new(Duration::ZERO);
        assert!(!token.begin_view_reset(), "the token has expired");
        let (reply, response) = oneshot::channel();
        let mut operation = pending(&session, token);
        operation.reply = Some(reply);
        session.pending_replay = Some(operation);
        match ending {
            Some(result) => session.finish_outbound_replay(ReplayProgress::Scheduled(result)),
            None => session.cancel_outbound_replay(),
        }
        assert!(session.pending_replay.is_none(), "{case}");
        let error = response.await.unwrap().unwrap_err();
        assert!(
            matches!(error, PeerCommandError::TimedOut { .. }),
            "{case}: {error:?}"
        );
        assert_eq!(error.to_string(), "replay_outbound timed out after 5s");
    }
}

/// The advice to repeat a late replay holds: its own late answers change
/// nothing, and the next replay resets the view and is scheduled.
#[tokio::test(start_paused = true)]
async fn a_replay_can_be_repeated_after_a_timeout() {
    for late_reset in [false, true] {
        let (mut session, _server) = established_rib_out_session().await;
        let mut collector = ReplayCollector::attach(&mut session, 8).await;
        let (bmp_tx, mut bmp_rx) = mpsc::channel(8);
        session.bmp_tx = Some(bmp_tx);
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        session.rib_tx = rib_tx;
        let (commands, receiver) = mpsc::channel(8);
        session.commands = receiver;
        let run = tokio::spawn(async move { session.run().await });

        let mut answers = Vec::new();
        for _ in 0..2 {
            let (reply, answer) = oneshot::channel();
            commands
                .try_send(PeerCommand::ReplayOutbound { reply })
                .unwrap();
            let begin = bmp_rx.recv().await.unwrap();
            assert!(matches!(begin, BmpEvent::OutboundReplayBegin { .. }));
            collector.events.send(begin).await.unwrap();
            let Some(RibUpdate::ReplayPeerOutbound { reply, .. }) = rib_rx.recv().await else {
                panic!("expected ReplayPeerOutbound");
            };
            if answers.is_empty() {
                // The first replay runs out of time.
                let mut reply = Some(reply);
                let mut reset = None;
                if late_reset {
                    reply.take().unwrap().send(Ok(())).unwrap();
                    reset = bmp_rx.recv().await;
                }
                let error = answer.await.unwrap().unwrap_err();
                assert!(matches!(error, PeerCommandError::TimedOut { .. }));
                if let Some(reply) = reply {
                    assert!(reply.send(Ok(())).is_err(), "nobody waits for it");
                }
                if let Some(reset) = reset {
                    collector.events.send(reset).await.unwrap();
                }
                assert_eq!(collector.message_types().await, [0_u8; 0]);
                answers.push(Err(()));
            } else {
                reply.send(Ok(())).unwrap();
                let reset = bmp_rx.recv().await.unwrap();
                assert!(matches!(reset, BmpEvent::OutboundReplayReset { .. }));
                collector.events.send(reset).await.unwrap();
                answers.push(answer.await.unwrap().map_err(|_| ()));
            }
        }
        assert_eq!(answers, [Err(()), Ok(())], "late_reset={late_reset}");
        assert_eq!(collector.message_types().await, [2, 3]);
        run.abort();
        let _ = run.await;
    }
}

#[tokio::test(start_paused = true)]
async fn refused_enrollment_without_a_reset_does_not_claim_an_empty_view() {
    let (error, types) = fail_replay(ReplayFailure::EnrollmentRefused).await;
    assert!(types.is_empty(), "the refusal resets nothing: {types:?}");
    let PeerCommandError::ReplayUnavailable(message) = error else {
        panic!("refusal keeps the replay status: {error:?}");
    };
    assert!(message.contains("enrollment refused"), "{message}");
    assert!(!message.contains("collector's view"), "{message}");
}

#[tokio::test]
async fn a_refused_replay_keeps_the_running_one_and_leaves_no_new_one() {
    type Prepare = fn(&mut PeerSession, &Arc<BmpReplay>);
    let cases: [(&str, Prepare); 2] = [
        ("already pending", |session, token| {
            session.pending_replay = Some(pending(session, Arc::clone(token)));
        }),
        ("BMP rib_out_post", |session, _| {
            session.config.bmp_rib_out = false;
        }),
    ];
    for (reason, prepare) in cases {
        let (mut session, _server) = established_rib_out_session().await;
        let (running, _enrolled) = BmpReplay::new(Duration::from_mins(1));
        prepare(&mut session, &running);
        let was_pending = session.pending_replay.is_some();
        let (reply, answer) = oneshot::channel();
        session.start_outbound_replay(reply).await;
        let error = answer.await.unwrap().unwrap_err();
        // Only a running replay ends by itself; a retry never enables BMP.
        let message = match &error {
            PeerCommandError::ReplayUnavailable(message) if was_pending => message,
            PeerCommandError::ReplayUnsupported(message) if !was_pending => message,
            _ => panic!("{reason}: {error:?}"),
        };
        assert!(message.contains(reason), "{reason}: {message}");
        assert_eq!(session.pending_replay.is_some(), was_pending, "{reason}");
        assert!(running.is_valid(), "{reason}");
        assert!(!session.replay_eor_suppressed, "{reason}");
    }
}

/// The end markers of a canceled replay must not complete the next one, and
/// a replay whose writer is gone fails instead of staying pending.
#[tokio::test]
async fn replay_end_markers_count_only_for_their_own_replay_and_writer() {
    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (running, _enrolled) = BmpReplay::new(Duration::from_mins(1));
    let (canceled, _enrolled) = BmpReplay::new(Duration::from_mins(1));
    session.pending_replay = Some(pending(&session, Arc::clone(&running)));
    session.writer_bulk_tx = None;
    let mut last = empty_outbound_update();
    last.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
    last.replay = Some(canceled);
    assert!(session.enqueue_replay_terminal_slice(&last, &mut 0, 1));
    assert!(session.pending_replay.is_some() && running.is_valid());

    last.replay = Some(Arc::clone(&running));
    assert!(session.enqueue_replay_terminal_slice(&last, &mut 0, 1));
    assert!(session.pending_replay.is_none() && !running.is_valid());
}
