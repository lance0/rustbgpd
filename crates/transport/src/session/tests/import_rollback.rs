use super::*;
use crate::ImportRollbackTeardown;
use crate::import_rollback::OrderedRead;
use rustbgpd_rib::ImportRollbackTeardown as Observation;
use tokio::time::Instant as Deadline;

const ID: u64 = 71;

async fn register(session: &mut PeerSession) {
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
}

async fn captured() -> (
    PeerSession,
    mpsc::Receiver<RibUpdate>,
    ImportRollbackTeardown,
) {
    let (mut session, mut rx) = make_test_session_with_metrics_and_identity(
        BgpMetrics::new(),
        SessionIdentity::primary(ID),
    );
    register(&mut session).await;
    let peer = session.rib_peer();
    assert!(matches!(recv_peer_up_after_export_context(&mut rx).await,
        RibUpdate::PeerUp { peer: p, session_id: ID, .. } if p == peer));
    let mut epoch = session.established.rollback();
    assert!(epoch.capture(peer, ID + 1).is_none());
    assert!(epoch.capture(PeerId::UNASSIGNED, ID).is_none());
    let capture = epoch.capture(peer, ID).unwrap();
    assert!(
        epoch.capture(peer, ID).is_none(),
        "only one outstanding transaction"
    );
    drop(epoch);
    (session, rx, capture)
}

fn deadline() -> Deadline {
    Deadline::now() + Duration::from_secs(1)
}

fn fill(session: &PeerSession) {
    while session
        .rib_tx
        .try_send(placeholder_routes_received())
        .is_ok()
    {}
}

fn peer_down(peer: PeerId) -> RibUpdate {
    RibUpdate::PeerDown {
        peer,
        session_id: ID,
    }
}

fn answer(update: RibUpdate, expected: PeerId, result: Observation) {
    let RibUpdate::ConfirmImportRollbackTeardown {
        peer,
        session_id,
        reply,
    } = update
    else {
        panic!("expected ordered rollback read");
    };
    assert_eq!((peer, session_id), (expected, ID));
    reply.send(result).unwrap();
}

#[tokio::test(start_paused = true)]
async fn live_read_cannot_pass_a_held_session_end() {
    let (mut session, mut rx, proof) = captured().await;
    let peer = session.rib_peer();
    fill(&session);
    session.send_to_rib(peer_down(peer)).unwrap();
    // The transport hasn't run its admission arm yet, but a direct sender
    // would now find room. Poll the read arm first to pin that interleaving.
    while rx.try_recv().is_ok() {}
    let confirm = proof.confirm(deadline());
    let deliver = async {
        let read = OrderedRead::requested(&mut session.rollback_read).await;
        session.enqueue_rollback_read(read);
        deliver_held_rib_messages(&mut session).await;
        assert!(
            matches!(rx.try_recv(), Ok(RibUpdate::PeerDown { peer: p, session_id: ID }) if p == peer),
            "rollback read overtook the original connection's held PeerDown"
        );
        answer(
            rx.try_recv().unwrap(),
            peer,
            Observation::Confirmed {
                peer,
                session_id: ID,
            },
        );
    };
    let (confirmed, ()) = tokio::join!(confirm, deliver);
    assert!(confirmed);
    assert!(!proof.confirm(deadline()).await, "a read cannot be retried");
}

#[tokio::test(start_paused = true)]
async fn exited_read_follows_the_detached_route_and_terminal_message() {
    let (mut session, mut rx, proof) = captured().await;
    let peer = session.rib_peer();
    fill(&session);
    let mut held = placeholder_routes_received();
    if let RibUpdate::RoutesReceived {
        peer: p,
        session_id,
        ..
    } = &mut held
    {
        *p = peer;
        *session_id = ID;
    }
    session.send_to_rib(held).unwrap();
    // Drop runs the production handoff on task exit. The manager only has
    // its original capture; no command receiver or live session is required.
    let (started, running) = oneshot::channel();
    let task = tokio::spawn(async move {
        started.send(()).unwrap();
        session.run().await
    });
    running.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let deliver = async {
        let held = loop {
            let update = rx.recv().await.unwrap();
            if !matches!(update, RibUpdate::RoutesReceived { session_id: 0, .. }) {
                break update;
            }
        };
        assert!(
            matches!(held, RibUpdate::RoutesReceived { peer: p, session_id: ID, .. } if p == peer)
        );
        let end = rx.recv().await.unwrap();
        assert!(
            matches!(end, RibUpdate::LateSessionEnd(end) if matches!(*end,
            RibUpdate::PeerDown { peer: p, session_id: ID } if p == peer))
        );
        answer(
            rx.recv().await.unwrap(),
            peer,
            Observation::Confirmed {
                peer,
                session_id: ID,
            },
        );
    };
    let (confirmed, ()) = tokio::join!(proof.confirm(deadline()), deliver);
    assert!(confirmed);
}

#[tokio::test(start_paused = true)]
async fn reconnect_then_down_revokes_even_an_already_admitted_read() {
    let (mut session, mut rx, proof) = captured().await;
    let peer = session.rib_peer();
    session.send_to_rib(peer_down(peer)).unwrap();
    let deliver = async {
        let read = OrderedRead::requested(&mut session.rollback_read).await;
        session.enqueue_rollback_read(read);
        assert!(matches!(rx.try_recv(), Ok(RibUpdate::PeerDown { .. })));
        let read = rx.try_recv().unwrap();
        session.drive_fsm(Event::TcpConnectionConfirmed).await;
        register(&mut session).await;
        session.send_to_rib(peer_down(peer)).unwrap();
        answer(
            read,
            peer,
            Observation::Confirmed {
                peer,
                session_id: ID,
            },
        );
    };
    let (confirmed, ()) = tokio::join!(proof.confirm(deadline()), deliver);
    assert!(!confirmed);
    assert!(!proof.still_current());
}

/// Same task, peer, and session ID; only the actual connection's writer
/// distinguishes this queued retry from a retry on the new registration.
#[tokio::test]
async fn queued_export_retry_cannot_change_a_reconnected_primary() {
    let (mut session, mut sent) = make_test_session_with_metrics_and_identity(
        BgpMetrics::new(),
        SessionIdentity::primary(ID),
    );
    let (rib, inbox) = mpsc::channel(64);
    let (_query, queries) = mpsc::channel(1);
    let task = tokio::spawn(
        rustbgpd_rib::RibManager::new(inbox, queries, None, None, BgpMetrics::new()).run(),
    );
    let (stream, _first) = connected_stream_pair().await;
    session.test_install_stream(stream);
    establish_test_session(&mut session, 65002).await;
    let peer = session.rib_peer();
    while let Ok(msg) = sent.try_recv() {
        rib.send(msg).await.unwrap();
    }
    let original = session
        .established
        .rollback()
        .registration(peer, ID)
        .unwrap()
        .clone();
    let old = deny_export_to_peer_group("old");
    let retry = || {
        let (reply, answer) = oneshot::channel();
        (
            RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: Some(original.clone()),
                export_policy: Some(old.clone()),
                reply,
            },
            answer,
        )
    };
    let installed = || async {
        let (reply, answer) = oneshot::channel();
        rib.send(RibUpdate::QueryInstalledExportChain { peer, reply })
            .await
            .unwrap();
        answer.await.unwrap().unwrap().chain
    };
    let (same_queue, answer) = retry();
    rib.send(same_queue).await.unwrap();
    answer.await.unwrap().unwrap();
    assert_eq!(installed().await, Some(old.compiled_shared()));

    let (admission, mut held) = mpsc::channel(1);
    let (stale, answer) = retry();
    admission.send(stale).await.unwrap();
    session.drive_fsm(Event::TcpConnectionFails).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    while let Ok(msg) = sent.try_recv() {
        rib.send(msg).await.unwrap();
    }
    let (stream, _second) = connected_stream_pair().await;
    session.test_install_stream(stream);
    establish_test_session(&mut session, 65002).await;
    while let Ok(msg) = sent.try_recv() {
        rib.send(msg).await.unwrap();
    }
    let successor = session
        .established
        .rollback()
        .registration(peer, ID)
        .unwrap()
        .clone();
    assert!(successor.names(original.peer, original.session_id));
    assert!(successor.matches_writer(&session.outbound_tx));
    assert!(!original.matches_writer(&session.outbound_tx));
    assert_eq!(installed().await, None);
    rib.send(held.recv().await.unwrap()).await.unwrap();
    assert!(matches!(
        answer.await.unwrap(),
        Err(rustbgpd_rib::RibCommandError::Internal(_))
    ));
    assert_eq!(installed().await, None);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn wrong_reply_owner_truncated_epoch_and_timeout_never_confirm() {
    for wrong_session in [false, true] {
        let (mut session, mut rx, proof) = captured().await;
        let peer = session.rib_peer();
        session.send_to_rib(peer_down(peer)).unwrap();
        let deliver = async {
            let read = OrderedRead::requested(&mut session.rollback_read).await;
            session.enqueue_rollback_read(read);
            assert!(matches!(rx.try_recv(), Ok(RibUpdate::PeerDown { .. })));
            answer(
                rx.try_recv().unwrap(),
                peer,
                Observation::Confirmed {
                    peer: if wrong_session {
                        peer
                    } else {
                        PeerId::UNASSIGNED
                    },
                    session_id: if wrong_session { ID + 1 } else { ID },
                },
            );
        };
        let (confirmed, ()) = tokio::join!(proof.confirm(deadline()), deliver);
        assert!(!confirmed);
    }

    let (mut session, _rx, proof) = captured().await;
    let peer = session.rib_peer();
    fill(&session);
    session.send_to_rib(peer_down(peer)).unwrap();
    register(&mut session).await;
    drop(session); // The unseen replacement PeerUp and its tail are truncated.
    assert!(!proof.confirm(deadline()).await);

    let (mut session, _rx, proof) = captured().await;
    assert!(
        !proof.confirm(deadline()).await,
        "a still-open epoch cannot confirm"
    );
    session.send_to_rib(peer_down(session.rib_peer())).unwrap();
    assert!(
        OrderedRead::requested(&mut session.rollback_read)
            .await
            .is_none(),
        "a timed-out request must not add work to the FIFO"
    );
}

#[tokio::test(start_paused = true)]
async fn abandoned_or_expired_read_releases_the_detached_sender() {
    for request in [false, true] {
        let (session, mut rx, proof) = captured().await;
        let peer = session.rib_peer();
        drop(proof);
        let proof = session.established.rollback().capture(peer, ID).unwrap();
        while session.rib_tx.capacity() > 1 {
            session
                .rib_tx
                .try_send(placeholder_routes_received())
                .unwrap();
        }
        drop(session); // Its own end takes the last slot, leaving no room for the read.
        if request {
            assert!(!proof.confirm(deadline()).await);
        }
        drop(proof);
        tokio::time::timeout_at(deadline(), async {
            let mut ended = false;
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::RoutesReceived { .. } if !ended => {}
                    RibUpdate::LateSessionEnd(end)
                        if matches!(*end, RibUpdate::PeerDown { .. }) =>
                    {
                        ended = true;
                    }
                    _ => panic!("abandoned transaction submitted a rollback read"),
                }
            }
            assert!(ended);
        })
        .await
        .expect("detached sender outlived its transaction");
    }
}

/// Queue a terminal message and its requested read behind a full channel,
/// then admit only the terminal message. No more capacity will be returned.
async fn parked_read() -> (
    PeerSession,
    mpsc::Receiver<RibUpdate>,
    tokio::task::JoinHandle<bool>,
) {
    let (mut session, mut rx, proof) = captured().await;
    fill(&session);
    session.send_to_rib(peer_down(session.rib_peer())).unwrap();
    let confirm = tokio::spawn(async move { proof.confirm(deadline()).await });
    let read = OrderedRead::requested(&mut session.rollback_read).await;
    session.enqueue_rollback_read(read);
    rx.try_recv().unwrap();
    session.advance_rib_backlog(Err(())).await;
    assert!(matches!(
        session.rib_backlog.front(),
        Some((RibUpdate::ConfirmImportRollbackTeardown { .. }, _))
    ));
    assert_eq!(rx.capacity(), 0);
    (session, rx, confirm)
}

fn assert_end_without_read(rx: &mut mpsc::Receiver<RibUpdate>, expected: PeerId) {
    let mut ended = false;
    while let Ok(update) = rx.try_recv() {
        match update {
            RibUpdate::RoutesReceived { session_id: 0, .. } if !ended => {}
            RibUpdate::PeerDown {
                peer,
                session_id: ID,
            } if peer == expected && !ended => {
                ended = true;
            }
            _ => panic!("the abandoned read must not be admitted"),
        }
    }
    assert!(ended, "earlier terminal message must be preserved");
}

#[tokio::test(start_paused = true)]
async fn parked_read_deadline_reopens_live_reconnect_without_a_rib_slot() {
    let (mut session, mut rx, confirm) = parked_read().await;
    let (_commands, command_rx) = mpsc::channel(1);
    session.commands = command_rx;
    // Observe ManualStart (Idle -> Connect), without opening a socket.
    session.connect_task = Some(tokio::spawn(std::future::pending()));
    session.reconnect_timer = Some(Box::pin(tokio::time::sleep(Duration::ZERO)));
    session.reconnect_timer.as_mut().unwrap().as_mut().await;
    super::rib_park::poll_parked_commands(&mut session).await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Idle,
        "live request stays ordered"
    );
    assert!(!confirm.await.unwrap());
    super::rib_park::poll_parked_commands(&mut session).await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Connect,
        "expired read still gates reconnect"
    );
    session.connect_task.take().unwrap().abort();
    assert_end_without_read(&mut rx, session.rib_peer());
}

#[tokio::test(start_paused = true)]
async fn parked_read_deadline_releases_the_already_queued_detached_tail() {
    let (session, mut rx, confirm) = parked_read().await;
    let peer = session.rib_peer();
    drop(session); // The handoff takes the read as an ordinary queued RibUpdate.
    assert!(!confirm.await.unwrap());
    // Don't give the detached sender space: it must drop its sender on the
    // cancellation wake, not on a later admission.
    // With paused time the clock can advance only after all runnable tasks
    // have parked, so the detached owner has serviced the cancellation.
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(
        rx.is_closed(),
        "abandoned queued read kept the detached sender alive"
    );
    assert_end_without_read(&mut rx, peer);
}

#[tokio::test(start_paused = true)]
async fn parked_read_deadline_does_not_block_an_orderly_shutdown_flush() {
    let (mut session, mut rx, confirm) = parked_read().await;
    let (confirmed, flush) = tokio::join!(
        confirm,
        tokio::time::timeout(Duration::from_secs(2), session.flush_rib_backlog())
    );
    assert!(!confirmed.unwrap());
    flush.expect("flush must not wait for capacity after the read expires");
    assert_end_without_read(&mut rx, session.rib_peer());
}

/// An Established actor has its capture/confirm path; refuse the down read.
#[tokio::test(start_paused = true)]
async fn down_command_refuses_an_established_session() {
    let (mut session, mut rx) = make_test_session_with_metrics_and_identity(
        BgpMetrics::new(),
        SessionIdentity::primary(ID),
    );
    enter_test_fsm_established(&mut session);
    let (reply, confirmation) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::ConfirmDownImport { reply })
        .await;
    assert!(rx.try_recv().is_err());
    assert!(confirmation.await.is_err());
}

/// Pending backlog or a held reservation leaves a down actor unattestable.
#[tokio::test(start_paused = true)]
async fn down_command_refuses_a_backlog_or_held_reservation() {
    for held in ["backlog", "reservation", "tail"] {
        let (tx, mut rx) = mpsc::channel(1);
        let (mut session, _commands) = super::abort_handoff::idle_session(tx, ID, None, None);
        let _tail = (held == "tail").then(|| session.established.registration().hold_tail());
        if held == "reservation" {
            session.rib_reserve = Some(tokio_util::sync::PollSender::new(session.rib_tx.clone()));
        } else if held == "backlog" {
            session.rib_backlog.push_back((
                placeholder_routes_received(),
                super::inbound::OnRibAdmission::Nothing,
            ));
        }
        let (reply, confirmation) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::ConfirmDownImport { reply })
            .await;
        assert!(rx.try_recv().is_err(), "read bypassed {held}");
        assert!(confirmation.await.is_err());
    }
}

/// A settled down actor names its own RIB peer and session in its mailbox.
#[tokio::test(start_paused = true)]
async fn down_command_queues_a_read_naming_its_own_peer_and_session() {
    let (tx, mut rx) = mpsc::channel(8);
    let (mut session, _commands) = super::abort_handoff::idle_session(tx, ID, None, None);
    let peer = session.rib_peer();
    assert_eq!(session.fsm.state(), SessionState::Idle);
    let (reply, confirmation) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::ConfirmDownImport { reply })
        .await;
    answer(
        rx.try_recv().unwrap(),
        peer,
        Observation::Confirmed {
            peer,
            session_id: ID,
        },
    );
    assert_eq!(
        confirmation.await.unwrap(),
        Observation::Confirmed {
            peer,
            session_id: ID,
        }
    );
    assert!(rx.try_recv().is_err());
}
