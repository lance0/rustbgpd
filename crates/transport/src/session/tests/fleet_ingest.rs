//! Bulk route input queued for the RIB is bounded across all sessions. A
//! session whose message would pass the fleet-wide bound holds it in its
//! backlog, in session order, until the RIB finishes enough queued routes; a
//! small UPDATE from a session with little unfinished takes no fleet rows,
//! so it never waits for other sessions' bulk input to be admitted.
//!
//! The tests stand in for the RIB: a message is finished when the test
//! drops it. Every wait is a handshake on the fleet's count or the backlog.
use super::*;
use rustbgpd_rib::ingest_budget::{
    FLEET_BYPASS_ROWS, FLEET_INGEST_ROUTES, FleetIngest, IngestBudget,
};

/// Rows per bulk message: a member answering a Route Refresh with a full
/// standard UPDATE of /24s, below its own session budget.
const BULK: usize = 1500;

/// A session that charges its route messages to its own budget and shares
/// `rib_tx` and `fleet` with every other session.
fn fleet_session(index: u8, rib_tx: &mpsc::Sender<RibUpdate>, fleet: &FleetIngest) -> PeerSession {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, index)), 179);
    let config = TransportConfig::new(peer_config, address);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        false,
    );
    session.ingest_budget = Some(IngestBudget::new());
    session.set_fleet_ingest(fleet.clone());
    session
}

/// A route message of `rows` withdrawals from `session`; `tag` names it.
fn rows_message(session: &PeerSession, tag: u8, rows: usize) -> RibUpdate {
    let withdrawn = (0..rows)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            let address = Ipv4Addr::from((u32::from(tag) << 24) | (index << 8));
            (Prefix::V4(Ipv4Prefix::new(address, 24)), 0)
        })
        .collect();
    RibUpdate::RoutesReceived {
        peer: session.rib_peer(),
        session_id: tag.into(),
        announced: vec![],
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// The tag and rows of a queued route message.
fn tag_rows(update: &RibUpdate) -> (u64, usize) {
    match update.unmetered() {
        RibUpdate::RoutesReceived {
            session_id,
            withdrawn,
            ..
        } => (*session_id, withdrawn.len()),
        _ => panic!("not a route message"),
    }
}

/// Run each session's fleet wait once, as the run loop's arm does, if it
/// has completed.
async fn pump(sessions: &mut [PeerSession]) {
    for session in sessions {
        if session.fleet_acquire.is_none() {
            continue;
        }
        let ready = std::future::poll_fn(|cx| {
            let acquire = session.fleet_acquire.as_mut().expect("armed");
            std::task::Poll::Ready(acquire.as_mut().poll(cx))
        })
        .await;
        if let std::task::Poll::Ready(acquired) = ready {
            session.admit_fleet_head(acquired);
            session.advance_rib_backlog(Err(())).await;
        }
    }
}

/// Rows the RIB would apply ahead of the idle session's one-row UPDATE when
/// `k` sessions each deliver one bulk message first.
fn rows_ahead_of_small_update(k: u8, fleet: &FleetIngest) -> usize {
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut members: Vec<_> = (1..=k).map(|i| fleet_session(i, &rib_tx, fleet)).collect();
    for (index, session) in members.iter_mut().enumerate() {
        let tag = u8::try_from(index + 1).unwrap();
        let bulk = rows_message(session, tag, BULK);
        session.deliver_routes_to_rib(bulk).unwrap();
    }
    let mut idle = fleet_session(200, &rib_tx, fleet);
    let small = rows_message(&idle, 200, 1);
    idle.deliver_routes_to_rib(small).unwrap();
    assert!(
        idle.rib_backlog.is_empty(),
        "the small UPDATE is never held"
    );
    let mut ahead = 0;
    loop {
        let update = rib_rx.try_recv().expect("the small UPDATE is queued");
        let (tag, rows) = tag_rows(&update);
        if tag == 200 {
            return ahead;
        }
        ahead += rows;
    }
}

/// Work count: the rows queued ahead of an unrelated one-row UPDATE stay
/// within the fleet bound however many sessions burst at once, where the
/// disabled bound (the behavior without fleet admission) queues them all.
#[tokio::test]
async fn rows_ahead_of_a_small_update_stay_within_the_fleet_bound() {
    let mut table = Vec::new();
    for k in [8_u8, 16, 32] {
        let bounded = rows_ahead_of_small_update(k, &FleetIngest::new());
        let unbounded = rows_ahead_of_small_update(k, &FleetIngest::disabled());
        table.push((k, unbounded, bounded));
        assert_eq!(
            unbounded,
            usize::from(k) * BULK,
            "without the bound every burst is ahead"
        );
        assert!(
            bounded <= FLEET_INGEST_ROUTES + BULK,
            "k={k}: {bounded} rows ahead of the small UPDATE"
        );
    }
    // Flat once the bound binds: the same rows ahead at 16 and 32 sessions.
    assert_eq!(table[1].2, table[2].2, "{table:?}");
    eprintln!("fleet work count (k, rows ahead unbounded, rows ahead bounded): {table:?}");
}

/// A small message never passes its own session's held bulk message, and
/// both reach the RIB in session order once the bulk message gets its rows.
#[tokio::test]
async fn a_small_message_never_passes_its_sessions_held_bulk_message() {
    // Room for the held session's bulk message and its small one together.
    let fleet = FleetIngest::with_rows(BULK + FLEET_BYPASS_ROWS);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    let mut held = fleet_session(2, &rib_tx, &fleet);
    let first = rows_message(&holder, 1, BULK + FLEET_BYPASS_ROWS);
    holder.deliver_routes_to_rib(first).unwrap();
    assert_eq!(fleet.available(), Some(0));

    let bulk = rows_message(&held, 2, BULK);
    held.deliver_routes_to_rib(bulk).unwrap();
    let small = rows_message(&held, 3, 1);
    held.deliver_routes_to_rib(small).unwrap();
    assert_eq!(
        held.rib_backlog.len(),
        2,
        "both held, the bulk message first"
    );
    let first = rib_rx.try_recv().unwrap();
    assert_eq!(tag_rows(&first), (1, BULK + FLEET_BYPASS_ROWS));
    assert!(
        rib_rx.try_recv().is_err(),
        "nothing of the held session is queued"
    );

    let mut sessions = [held];
    pump(&mut sessions).await;
    assert_eq!(sessions[0].rib_backlog.len(), 2, "no rows returned yet");
    // The holder's message stays unfinished until the RIB is done with it,
    // which here is the test dropping it.
    drop(holder);
    pump(&mut sessions).await;
    assert_eq!(
        sessions[0].rib_backlog.len(),
        2,
        "rows return only when finished"
    );
    drop(first);
    pump(&mut sessions).await;
    assert!(sessions[0].rib_backlog.is_empty());
    let order: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .map(|update| tag_rows(&update).0)
        .collect();
    assert_eq!(order, vec![2, 3], "session order");
}

/// A session may keep at most `FLEET_BYPASS_ROWS` rows queued outside the
/// bound: with its bulk message in flight, or once its own small messages
/// reach that many unfinished rows, the next small one needs fleet rows.
#[tokio::test]
async fn small_messages_bypass_only_while_the_session_has_little_unfinished() {
    let fleet = FleetIngest::with_rows(BULK);
    let (rib_tx, mut rib_rx) = mpsc::channel(256);

    // A stream of one-row messages with nothing finished.
    let mut streamer = fleet_session(1, &rib_tx, &fleet);
    let mut exhausting = fleet_session(2, &rib_tx, &fleet);
    let bulk = rows_message(&exhausting, 2, BULK);
    exhausting.deliver_routes_to_rib(bulk).unwrap();
    assert_eq!(fleet.available(), Some(0));
    for _ in 0..100 {
        let small = rows_message(&streamer, 1, 1);
        streamer.deliver_routes_to_rib(small).unwrap();
    }
    let queued: usize = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .filter(|update| tag_rows(update).0 == 1)
        .map(|update| tag_rows(&update).1)
        .sum();
    assert_eq!(queued, FLEET_BYPASS_ROWS, "the rest wait for fleet rows");
    assert_eq!(streamer.rib_backlog.len(), 100 - FLEET_BYPASS_ROWS);
}

/// Progress: a held bulk message is admitted after one return of the rows
/// ahead of it, while a steady stream of small messages keeps arriving, and
/// a later bulk message waits behind it in arrival order.
#[tokio::test]
async fn a_held_bulk_message_is_admitted_after_one_return_under_small_input() {
    let fleet = FleetIngest::with_rows(2 * BULK + BULK / 2);
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    for _ in 0..2 {
        let first = rows_message(&holder, 1, BULK);
        holder.deliver_routes_to_rib(first).unwrap();
    }
    let mut sessions = vec![
        fleet_session(2, &rib_tx, &fleet),
        fleet_session(3, &rib_tx, &fleet),
    ];
    let waiting = rows_message(&sessions[0], 2, BULK);
    sessions[0].deliver_routes_to_rib(waiting).unwrap();
    // Half a message's rows are free, but the earlier waiter has them.
    let later = rows_message(&sessions[1], 3, BULK / 2);
    sessions[1].deliver_routes_to_rib(later).unwrap();
    assert!(!sessions[0].rib_backlog.is_empty() && !sessions[1].rib_backlog.is_empty());

    let mut smalls: Vec<_> = (10..60)
        .map(|i| fleet_session(i, &rib_tx, &fleet))
        .collect();
    let mut queued = vec![rib_rx.try_recv().unwrap(), rib_rx.try_recv().unwrap()];
    for round in 0..20 {
        for (index, small) in smalls.iter_mut().enumerate() {
            let tag = u8::try_from(index + 10).unwrap();
            let message = rows_message(small, tag, 1);
            small.deliver_routes_to_rib(message).unwrap();
        }
        // The RIB finishes every small message, and nothing else.
        while let Ok(update) = rib_rx.try_recv() {
            assert!(
                tag_rows(&update).0 >= 10,
                "round {round}: only small input is queued"
            );
        }
        pump(&mut sessions).await;
        assert!(
            !sessions[0].rib_backlog.is_empty(),
            "small input returns no fleet rows"
        );
    }
    // One return: the RIB finishes the holder's message.
    drop(queued.pop());
    pump(&mut sessions).await;
    assert!(
        sessions[0].rib_backlog.is_empty(),
        "admitted after one return"
    );
    pump(&mut sessions).await;
    assert!(sessions[1].rib_backlog.is_empty());
    let order: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .map(|update| tag_rows(&update).0)
        .filter(|tag| *tag < 10)
        .collect();
    assert_eq!(order, vec![2, 3], "arrival order");
    drop(holder);
}

/// Every path that ends a message returns its fleet rows: the RIB finishing
/// it, the session dropping its held backlog when the RIB is gone, and a
/// held backlog handed to its own task when the session task ends.
#[tokio::test]
async fn every_end_of_a_message_returns_its_fleet_rows() {
    let fleet = FleetIngest::with_rows(2 * BULK);

    // Finished by the RIB.
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = fleet_session(1, &rib_tx, &fleet);
    let bulk = rows_message(&session, 1, BULK);
    session.deliver_routes_to_rib(bulk).unwrap();
    assert_eq!(fleet.available(), Some(BULK));
    drop(rib_rx.try_recv().unwrap());
    assert_eq!(fleet.available(), Some(2 * BULK), "finished");

    // Held for a full channel with its rows taken, then the RIB goes away.
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let mut session = fleet_session(2, &rib_tx, &fleet);
    rib_tx.try_send(placeholder_routes_received()).unwrap();
    let bulk = rows_message(&session, 2, BULK);
    session.deliver_routes_to_rib(bulk).unwrap();
    assert_eq!(session.rib_backlog.len(), 1);
    assert_eq!(fleet.available(), Some(BULK), "held with its rows");
    drop(rib_rx);
    session.advance_rib_backlog(Err(())).await;
    assert!(session.rib_backlog.is_empty());
    assert_eq!(fleet.available(), Some(2 * BULK), "dropped with the RIB");

    // Held for fleet rows when the session task ends: the hand-off task
    // waits in the fleet's queue and delivers it once rows return.
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut holder = fleet_session(3, &rib_tx, &fleet);
    for _ in 0..2 {
        let first = rows_message(&holder, 3, BULK);
        holder.deliver_routes_to_rib(first).unwrap();
    }
    let mut session = fleet_session(4, &rib_tx, &fleet);
    let bulk = rows_message(&session, 4, BULK);
    session.deliver_routes_to_rib(bulk).unwrap();
    assert!(session.fleet_acquire.is_some());
    session.hand_off_rib_backlog();
    drop(session);
    drop(holder);
    drop(rib_rx.try_recv().unwrap());
    drop(rib_rx.try_recv().unwrap());
    let handed = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
        .await
        .expect("the hand-off delivers once rows return")
        .unwrap();
    assert_eq!(tag_rows(&handed), (4, BULK));
    assert_eq!(
        fleet.available(),
        Some(BULK),
        "the delivered message holds its rows"
    );
    drop(handed);
    assert_eq!(fleet.available(), Some(2 * BULK));
}

/// A non-route message takes no fleet rows and keeps session order behind a
/// held route message.
#[tokio::test]
async fn a_session_end_keeps_its_place_behind_a_held_route_message() {
    let fleet = FleetIngest::with_rows(BULK);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    let first = rows_message(&holder, 1, BULK);
    holder.deliver_routes_to_rib(first).unwrap();
    let mut sessions = [fleet_session(2, &rib_tx, &fleet)];
    let bulk = rows_message(&sessions[0], 2, BULK);
    sessions[0].deliver_routes_to_rib(bulk).unwrap();
    let peer = sessions[0].rib_peer();
    sessions[0]
        .send_to_rib(RibUpdate::PeerDown {
            peer,
            session_id: 7,
        })
        .unwrap();
    assert_eq!(sessions[0].rib_backlog.len(), 2);
    drop(rib_rx.try_recv().unwrap());
    pump(&mut sessions).await;
    assert_eq!(tag_rows(&rib_rx.try_recv().unwrap()).0, 2);
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::PeerDown { session_id: 7, .. }
    ));
    drop(holder);
}

/// A reload's policy changes still apply to a session whose input is held
/// only for the fleet bound: the import change at once, and the export
/// change within the peer manager's 500 ms policy-update deadline while the
/// fleet stays exhausted, because it goes ahead of the session's own held
/// route input. (A session whose channel is also full still refuses them;
/// see below and `rib_park.rs`.)
#[tokio::test(start_paused = true)]
async fn policy_changes_apply_to_a_session_held_for_the_fleet_bound() {
    let fleet = FleetIngest::with_rows(BULK);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    let first = rows_message(&holder, 1, BULK);
    holder.deliver_routes_to_rib(first).unwrap();
    let mut sessions = [fleet_session(2, &rib_tx, &fleet)];
    let bulk = rows_message(&sessions[0], 2, BULK);
    sessions[0].deliver_routes_to_rib(bulk).unwrap();
    assert!(
        sessions[0].held_for_fleet_only(),
        "held for the fleet bound"
    );

    let (reply, mut import_reply) = oneshot::channel();
    let flow = sessions[0]
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: None,
            install: crate::ImportPolicyInstall::Change,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(
        matches!(import_reply.try_recv(), Ok(Ok(()))),
        "applied at once"
    );

    // Sustained load: nothing the fleet holds returns meanwhile.
    let (reply, export_reply) = oneshot::channel();
    let flow = sessions[0]
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: None,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    let acked = tokio::time::timeout(Duration::from_millis(500), export_reply).await;
    assert!(
        matches!(acked, Ok(Ok(Ok(())))),
        "acknowledged within the deadline"
    );
    assert!(
        sessions[0].held_for_fleet_only(),
        "the route input is still held"
    );
    assert_eq!(sessions[0].rib_backlog.len(), 1);

    assert_eq!(tag_rows(&rib_rx.try_recv().unwrap()).0, 1);
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::SetPeerSessionExportPolicy { .. }
    ));
    drop(holder);
}

/// A session whose head waits for fleet rows while the RIB channel is also
/// full is overloaded as ADR-0078 defines it, and refuses policy changes as
/// before.
#[tokio::test]
async fn policy_changes_are_refused_when_the_channel_is_also_full() {
    let fleet = FleetIngest::with_rows(BULK);
    let (rib_tx, _rib_rx) = mpsc::channel(2);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    let first = rows_message(&holder, 1, BULK);
    holder.deliver_routes_to_rib(first).unwrap();
    rib_tx.try_send(placeholder_routes_received()).unwrap();
    let mut session = fleet_session(2, &rib_tx, &fleet);
    let bulk = rows_message(&session, 2, BULK);
    session.deliver_routes_to_rib(bulk).unwrap();
    assert!(session.fleet_acquire.is_some(), "waiting for fleet rows");
    assert!(!session.held_for_fleet_only(), "and the channel is full");

    let (reply, mut export_reply) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: None,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(
        matches!(
            export_reply.try_recv(),
            Ok(Err(PeerCommandError::CommandFailed(_)))
        ),
        "refused while overloaded"
    );
    drop(holder);
}

/// An acquisition armed for one held message is never reused by a later,
/// larger one. A one-row message waits for its row (its session has a bulk
/// message unfinished); the session's end replaces its budget, so that
/// message no longer needs a row; the session task ends and hands its
/// backlog off. The bulk message behind it is still charged its own share.
#[tokio::test]
async fn an_acquisition_armed_for_one_message_is_not_reused_by_the_next() {
    let cap = 2 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = fleet_session(1, &rib_tx, &fleet);
    let first = rows_message(&session, 1, BULK);
    session.deliver_routes_to_rib(first).unwrap();
    let mut holder = fleet_session(2, &rib_tx, &fleet);
    let other = rows_message(&holder, 2, BULK);
    holder.deliver_routes_to_rib(other).unwrap();
    assert_eq!(fleet.available(), Some(0));

    let small = rows_message(&session, 3, 1);
    session.deliver_routes_to_rib(small).unwrap();
    assert!(
        session.fleet_acquire.is_some(),
        "armed for the one-row message"
    );
    let bulk = rows_message(&session, 4, BULK);
    session.deliver_routes_to_rib(bulk).unwrap();
    let peer = session.rib_peer();
    let session_id = session.session_identity.id;
    session
        .send_to_rib(RibUpdate::PeerDown { peer, session_id })
        .unwrap();
    session.hand_off_rib_backlog();
    drop(session);

    // The RIB finishes both earlier bulk messages; the hand-off delivers.
    drop(rib_rx.try_recv().unwrap());
    drop(rib_rx.try_recv().unwrap());
    let mut delivered = Vec::new();
    while delivered.len() < 3 {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the hand-off delivers")
            .unwrap();
        delivered.push(update);
    }
    assert_eq!(tag_rows(&delivered[1]), (4, BULK));
    assert_eq!(
        fleet.available(),
        Some(cap - BULK),
        "the bulk message holds its own share"
    );
    drop(holder);
}

/// A batch larger than the whole bound charges only one message's share
/// (`FLEET_BATCH_SHARE_ROUTES`): it is admitted once that much is free and
/// never holds the bound. Another peer's bulk message and an idle peer's
/// small UPDATE both move while it is in flight, and nothing from the
/// oversized batch's session passes it.
/// Red proof: charging the oversized batch its full count (capped at the
/// bound) admits it only after every other message has returned its rows,
/// and the other peer's bulk message then waits for it to finish.
#[tokio::test]
async fn an_oversized_batch_takes_a_bounded_share_and_others_progress() {
    let cap = 3 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let share = rustbgpd_rib::ingest_budget::FLEET_BATCH_SHARE_ROUTES;
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    for _ in 0..3 {
        let message = rows_message(&holder, 1, BULK);
        holder.deliver_routes_to_rib(message).unwrap();
    }
    let mut held: VecDeque<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    assert_eq!((held.len(), fleet.available()), (3, Some(0)), "exhausted");

    // The oversized batch, then a small message from the same session.
    let mut sessions = [
        fleet_session(2, &rib_tx, &fleet),
        fleet_session(3, &rib_tx, &fleet),
    ];
    let oversized = rows_message(&sessions[0], 2, 3 * cap);
    sessions[0].deliver_routes_to_rib(oversized).unwrap();
    let trailing = rows_message(&sessions[0], 4, 1);
    sessions[0].deliver_routes_to_rib(trailing).unwrap();
    // Another peer's bulk message waits behind it in the fleet's order; an
    // idle peer's small UPDATE does not wait at all.
    let bulk = rows_message(&sessions[1], 3, BULK);
    sessions[1].deliver_routes_to_rib(bulk).unwrap();
    let mut idle = fleet_session(5, &rib_tx, &fleet);
    let small = rows_message(&idle, 5, 1);
    idle.deliver_routes_to_rib(small).unwrap();
    assert_eq!(
        tag_rows(&rib_rx.try_recv().unwrap()),
        (5, 1),
        "the small UPDATE is queued"
    );

    // Returns until the oversized batch is admitted: its share, not its rows.
    // Its session's small message keeps its place behind it.
    let mut returns = 0;
    while sessions[0].rib_backlog.len() == 2 {
        assert!(
            returns < share.div_ceil(BULK),
            "admitted within its share's worth of returns"
        );
        drop(held.pop_front());
        returns += 1;
        pump(&mut sessions).await;
    }
    let mut queued: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    let tags = |queued: &[RibUpdate]| {
        queued
            .iter()
            .map(|update| tag_rows(update).0)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        tags(&queued),
        vec![2],
        "the oversized batch alone is admitted"
    );
    assert!(
        !sessions[1].rib_backlog.is_empty(),
        "the bulk message waits its turn"
    );

    // With the oversized batch still in flight, one more return admits the
    // other peer's bulk message, and the trailing small message after it.
    drop(held.pop_front());
    pump(&mut sessions).await;
    assert!(
        sessions[1].rib_backlog.is_empty(),
        "bulk moves beside the oversized batch"
    );
    assert!(sessions[0].rib_backlog.is_empty());
    queued.extend(std::iter::from_fn(|| rib_rx.try_recv().ok()));
    let tags = tags(&queued);
    assert!(tags.contains(&3), "{tags:?}");
    let position = |tag| tags.iter().position(|t| *t == tag).unwrap();
    assert!(
        position(2) < position(4),
        "nothing of its session passes it: {tags:?}"
    );

    // The oversized batch finishes and everything returns.
    drop(queued);
    drop(held);
    assert_eq!(fleet.available(), Some(cap), "finished: the fleet is full");

    drop(holder);
    drop(sessions);
    drop(idle);
}

/// An oversized batch returns its rows however its session ends: one
/// session ends while waiting for rows (part of them already assigned to its
/// acquisition), another while holding rows on a message the RIB has not
/// taken; then the RIB goes away, and the fleet is full again.
#[tokio::test]
async fn an_oversized_batch_returns_its_rows_when_its_session_ends() {
    let cap = 3 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut exhausting = fleet_session(6, &rib_tx, &fleet);
    for _ in 0..3 {
        let message = rows_message(&exhausting, 6, BULK);
        exhausting.deliver_routes_to_rib(message).unwrap();
    }
    let mut waiting = [fleet_session(7, &rib_tx, &fleet)];
    let oversized = rows_message(&waiting[0], 7, 3 * cap);
    waiting[0].deliver_routes_to_rib(oversized).unwrap();
    drop(rib_rx.try_recv().unwrap());
    pump(&mut waiting).await;
    assert!(
        waiting[0].fleet_acquire.is_some(),
        "waiting with part of its rows"
    );
    let [waiting] = waiting;
    drop(waiting);
    drop(exhausting);
    drop(rib_tx);
    drop(rib_rx);
    for _ in 0..1000 {
        if fleet.available() == Some(cap) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        fleet.available(),
        Some(cap),
        "every ended session returned its rows"
    );
}
