//! Bulk route input queued for the RIB is bounded across all sessions. A
//! session whose message would pass the fleet-wide bound holds it in its
//! backlog, in session order, until the RIB finishes enough queued routes; a
//! small UPDATE from a session with fewer than two free small UPDATEs
//! outstanding takes no fleet units, so it never waits for other sessions'
//! bulk input to be admitted.
//!
//! The tests stand in for the RIB: a message is finished when the test
//! drops it. Every wait is a handshake on the fleet's count or the backlog.
use super::*;
use rustbgpd_rib::ingest_budget::{
    FLEET_BATCH_SHARE_ROUTES, FLEET_BYPASS_ROWS, FLEET_FREE_ENVELOPES, FLEET_INGEST_ROUTES,
    FleetIngest, IngestBudget,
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

/// The first withdrawn row's index in `rows_message`'s numbering.
fn first_row(update: &RibUpdate) -> usize {
    match update.unmetered() {
        RibUpdate::RoutesReceived { withdrawn, .. } => match withdrawn.first() {
            Some((Prefix::V4(prefix), _)) => {
                usize::try_from((u32::from(prefix.addr) & 0x00ff_ffff) >> 8).unwrap()
            }
            _ => panic!("a withdrawal"),
        },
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

/// Rows, and messages, the RIB would apply ahead of a quiet session's
/// one-row UPDATE when `k` sessions each deliver one message of `rows` rows
/// first.
fn rows_ahead_of_small_update(k: u8, rows: usize, fleet: &FleetIngest) -> (usize, usize) {
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut members: Vec<_> = (1..=k).map(|i| fleet_session(i, &rib_tx, fleet)).collect();
    for (index, session) in members.iter_mut().enumerate() {
        let tag = u8::try_from(index + 1).unwrap();
        let bulk = rows_message(session, tag, rows);
        session.deliver_routes_to_rib(bulk).unwrap();
    }
    let mut idle = fleet_session(200, &rib_tx, fleet);
    let small = rows_message(&idle, 200, 1);
    idle.deliver_routes_to_rib(small).unwrap();
    assert!(
        idle.rib_backlog.is_empty(),
        "the small UPDATE is never held"
    );
    let (mut ahead, mut messages) = (0, 0);
    loop {
        let update = rib_rx.try_recv().expect("the small UPDATE is queued");
        let (tag, rows) = tag_rows(&update);
        if tag == 200 {
            return (ahead, messages);
        }
        ahead += rows;
        messages += 1;
    }
}

/// Work count: the rows queued ahead of an unrelated one-row UPDATE stay
/// within the fleet bound however many sessions burst at once, where the
/// disabled bound (the behavior without fleet admission) queues them all.
#[tokio::test]
async fn rows_ahead_of_a_small_update_stay_within_the_fleet_bound() {
    let mut table = Vec::new();
    for k in [8_u8, 16, 32] {
        let (bounded, _) = rows_ahead_of_small_update(k, BULK, &FleetIngest::new());
        let (unbounded, _) = rows_ahead_of_small_update(k, BULK, &FleetIngest::disabled());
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

/// With an exhausted fleet, only the source's two free envelopes get in.
#[tokio::test]
async fn only_two_small_envelopes_per_epoch_bypass_the_fleet() {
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
    assert_eq!(
        queued, FLEET_FREE_ENVELOPES,
        "the rest wait for fleet units"
    );
    assert_eq!(streamer.rib_backlog.len(), 100 - FLEET_FREE_ENVELOPES);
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
            limits: None,
            policy: None,
            install: crate::ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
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
            ticket: crate::CommandTicket::default(),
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
/// full is overloaded as ADR-0078 defines it: it refuses a new import policy
/// as before, and takes an export policy, which waits for nothing held.
#[tokio::test]
async fn import_changes_are_refused_when_the_channel_is_also_full() {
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

    let policy = Some(deny_export_to_peer_group("members"));
    let (reply, mut import_reply) = oneshot::channel();
    let import = PeerCommand::UpdateImportPolicy {
        limits: None,
        policy: policy.clone().map(Box::new),
        install: crate::ImportPolicyInstall::Change,
        ticket: crate::CommandTicket::default(),
        reply,
    };
    let (reply, mut export_reply) = oneshot::channel();
    let export = PeerCommand::UpdateExportPolicy {
        policy: policy.clone().map(Box::new),
        ticket: crate::CommandTicket::default(),
        reply,
    };
    for command in [import, export] {
        assert!(session.handle_command(command).await.is_continue());
    }
    assert_eq!(
        import_reply.try_recv(),
        Ok(Err(PeerCommandError::PendingRibAdmission)),
        "refused while overloaded"
    );
    assert_eq!(session.import_policy, None);
    assert_eq!(export_reply.try_recv(), Ok(Ok(())));
    assert_eq!(session.export_policy, policy);
    drop(holder);
}

/// Detached delivery keeps the acquisition already armed for the first
/// held message. The next message must acquire its own share.
#[tokio::test]
async fn an_acquisition_armed_for_one_message_is_not_reused_by_the_next() {
    let cap = 2 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = fleet_session(1, &rib_tx, &fleet);
    // Two small envelopes still queued take the session's free slots.
    let free: Vec<_> = (0..FLEET_FREE_ENVELOPES)
        .map(|_| {
            let small = rows_message(&session, 5, 1);
            session.deliver_routes_to_rib(small).unwrap();
            rib_rx.try_recv().unwrap()
        })
        .collect();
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
    assert_eq!(tag_rows(&delivered[0]), (3, 1));
    assert!(matches!(delivered[2], RibUpdate::LateSessionEnd(_)));
    assert_eq!(tag_rows(&delivered[1]), (4, BULK));
    assert_eq!(
        fleet.available(),
        Some(cap - BULK - FLEET_BYPASS_ROWS),
        "the old small envelope and the bulk envelope hold their own shares"
    );
    drop((delivered, free));
    assert_eq!(fleet.available(), Some(cap));
    drop(holder);
}

/// Rows in one RFC 8654 Extended Message of /24 withdrawals: the most one
/// decoded UPDATE carries.
const EXTENDED: usize = 16_373;

/// Work count: with every session queuing one Extended Message, the rows
/// admitted ahead of an unrelated one-row UPDATE stay within the bound plus
/// the bypass, flat from 8 to 32 sessions. Each message is admitted in
/// chunks charged their actual rows.
/// Red on the parent: there each message was charged at most 1,536 rows and
/// sent whole, so about ten whole messages (about 164k rows) were ahead.
#[tokio::test]
async fn rows_ahead_of_a_small_update_stay_within_the_bound_with_extended_messages() {
    let mut table = Vec::new();
    for k in [8_u8, 16, 32] {
        let (bounded, messages) = rows_ahead_of_small_update(k, EXTENDED, &FleetIngest::new());
        table.push((k, bounded, messages));
        assert!(
            bounded <= FLEET_INGEST_ROUTES + FLEET_BYPASS_ROWS,
            "k={k}: {bounded} rows ahead of the small UPDATE in {messages} messages"
        );
    }
    assert!(
        table.windows(2).all(|pair| pair[0].1 == pair[1].1),
        "flat in the session count: {table:?}"
    );
    eprintln!("extended work count (k, rows ahead, messages ahead): {table:?}");
    // Unpaced input keeps its message boundaries: nothing is split.
    assert_eq!(
        rows_ahead_of_small_update(8, EXTENDED, &FleetIngest::disabled()),
        (8 * EXTENDED, 8)
    );
}

/// Progress and order: an Extended Message is admitted chunk by chunk, each
/// chunk taking its own rows in the fleet's arrival order. Another peer's
/// bulk message, which asks after the batch's first chunk, is admitted
/// before the batch's second; an idle peer's small UPDATE does not wait at
/// all; the chunks reach the RIB in order, each carrying at most one chunk
/// of rows; and nothing later from the batch's session passes them.
/// Red without chunking: the whole message is admitted at once for its
/// share, so the other peer's message comes after all of its rows.
#[tokio::test]
async fn an_extended_message_is_admitted_in_chunks_beside_another_peer() {
    let cap = 3 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let chunk = fleet.chunk_rows().expect("paced");
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    for _ in 0..3 {
        let message = rows_message(&holder, 1, BULK);
        holder.deliver_routes_to_rib(message).unwrap();
    }
    let mut held: VecDeque<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    assert_eq!((held.len(), fleet.available()), (3, Some(0)), "exhausted");

    let mut sessions = [
        fleet_session(2, &rib_tx, &fleet),
        fleet_session(3, &rib_tx, &fleet),
    ];
    let extended = rows_message(&sessions[0], 2, EXTENDED);
    sessions[0].deliver_routes_to_rib(extended).unwrap();
    let trailing = rows_message(&sessions[0], 4, 1);
    sessions[0].deliver_routes_to_rib(trailing).unwrap();
    let bulk = rows_message(&sessions[1], 3, BULK);
    sessions[1].deliver_routes_to_rib(bulk).unwrap();
    let mut idle = fleet_session(5, &rib_tx, &fleet);
    let small = rows_message(&idle, 5, 1);
    idle.deliver_routes_to_rib(small).unwrap();
    assert_eq!(
        tag_rows(&rib_rx.try_recv().unwrap()),
        (5, 1),
        "the small UPDATE is queued at once"
    );

    // The RIB finishes each message as it receives it; when it has nothing,
    // one of the holder's messages finishes.
    let mut order = Vec::new();
    for _ in 0..1000 {
        if sessions
            .iter()
            .all(|session| session.rib_backlog.is_empty())
        {
            break;
        }
        let mut received = false;
        while let Ok(update) = rib_rx.try_recv() {
            let (tag, rows) = tag_rows(&update);
            order.push((tag, first_row(&update), rows));
            received = true;
        }
        if !received {
            assert!(held.pop_front().is_some(), "stalled: {order:?}");
        }
        pump(&mut sessions).await;
    }
    order.extend(std::iter::from_fn(|| rib_rx.try_recv().ok()).map(|update| {
        let (tag, rows) = tag_rows(&update);
        (tag, first_row(&update), rows)
    }));
    assert!(order.iter().all(|&(_, _, rows)| rows <= chunk), "{order:?}");
    let chunks: Vec<_> = order
        .iter()
        .filter(|(tag, _, _)| *tag == 2)
        .map(|&(_, first, rows)| (first, rows))
        .collect();
    let expected: Vec<_> = (0..EXTENDED)
        .step_by(chunk)
        .map(|first| (first, chunk.min(EXTENDED - first)))
        .collect();
    assert_eq!(chunks, expected, "every chunk, in order");
    let position = |tag| order.iter().position(|(t, _, _)| *t == tag).unwrap();
    let second_chunk = order
        .iter()
        .position(|&(tag, first, _)| tag == 2 && first == chunk)
        .unwrap();
    assert!(
        position(3) < second_chunk,
        "the other peer moves beside the batch: {order:?}"
    );
    let last_chunk = order.iter().rposition(|(tag, _, _)| *tag == 2).unwrap();
    assert!(
        position(4) > last_chunk,
        "nothing of its session passes it: {order:?}"
    );
    drop(held);
    assert_eq!(fleet.available(), Some(cap), "finished: the fleet is full");
    drop((holder, sessions, idle));
}

/// Cancellation mid-batch: an Extended Message has its first chunk in the
/// RIB, its second waiting with part of its rows already assigned, and the
/// rest held. The session sends its end and its task is dropped. The
/// hand-off delivers the remaining chunks in order, each taking its own
/// rows, then the session end; once the RIB finishes them the fleet and the
/// session's budget are whole. A second batch, cancelled the same way after
/// the RIB is gone, returns everything at once.
#[tokio::test]
async fn cancelling_a_partly_admitted_batch_returns_every_row() {
    let cap = 3 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let chunk = fleet.chunk_rows().expect("paced");
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    let bulk = rows_message(&holder, 1, BULK);
    holder.deliver_routes_to_rib(bulk).unwrap();
    let held = rib_rx.try_recv().unwrap();

    let mut session = fleet_session(2, &rib_tx, &fleet);
    let budget = session.ingest_budget.clone().unwrap();
    let extended = rows_message(&session, 2, EXTENDED);
    session.deliver_routes_to_rib(extended).unwrap();
    let admitted = rib_rx.try_recv().unwrap();
    assert_eq!((tag_rows(&admitted), first_row(&admitted)), ((2, chunk), 0));
    assert!(session.fleet_acquire.is_some(), "the second chunk waits");
    assert_eq!(session.rib_backlog.len(), EXTENDED.div_ceil(chunk) - 1);
    assert_eq!(
        fleet.available(),
        Some(0),
        "the waiting chunk holds what is free"
    );
    let peer = session.rib_peer();
    let session_id = session.session_identity.id;
    session
        .send_to_rib(RibUpdate::PeerDown { peer, session_id })
        .unwrap();
    drop(session);

    drop((held, admitted));
    let mut handed = Vec::new();
    loop {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the hand-off delivers")
            .unwrap();
        if matches!(update, RibUpdate::LateSessionEnd(_)) {
            break;
        }
        let (tag, rows) = tag_rows(&update);
        handed.push((tag, first_row(&update), rows));
    }
    let expected: Vec<_> = (chunk..EXTENDED)
        .step_by(chunk)
        .map(|first| (2, first, chunk.min(EXTENDED - first)))
        .collect();
    assert_eq!(handed, expected, "the rest of the batch, in order");
    assert_eq!(
        fleet.available(),
        Some(cap),
        "every chunk returned its rows"
    );
    assert_eq!(budget.unfinished(), 0, "and its session budget");

    // The RIB is gone: the hand-off ends and the held chunks return at once.
    let bulk = rows_message(&holder, 1, BULK);
    holder.deliver_routes_to_rib(bulk).unwrap();
    let mut session = fleet_session(3, &rib_tx, &fleet);
    let budget = session.ingest_budget.clone().unwrap();
    let extended = rows_message(&session, 3, EXTENDED);
    session.deliver_routes_to_rib(extended).unwrap();
    assert!(session.fleet_acquire.is_some(), "a chunk waits");
    drop(session);
    drop(rib_rx);
    for _ in 0..1000 {
        if fleet.available() == Some(cap) && budget.unfinished() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        fleet.available(),
        Some(cap),
        "every chunk returned its rows"
    );
    assert_eq!(budget.unfinished(), 0, "and its session budget");
    drop(holder);
}

/// Every prefix of length 0 to `max_len`, then `extra` one bit longer.
fn shortest(max_len: u8, extra: u32) -> Vec<(u8, u128)> {
    let mut all: Vec<_> = (0..=max_len)
        .flat_map(|len| (0..1_u128 << len).map(move |bits| (len, bits)))
        .collect();
    all.extend((0..u128::from(extra)).map(|bits| (max_len + 1, bits)));
    all
}

/// Splitting counts rows, not bytes: a standard-size UPDATE of short
/// prefixes can carry more rows than one chunk. This one is 3,617 bytes and
/// withdraws 511 distinct IPv4 prefixes (/0 to /8) and 1,026 distinct IPv6
/// prefixes (/0 to /9 and three /10s), 1,537 rows in all. It reaches the RIB
/// as two chunks, every row exactly once and no prefix in both.
#[tokio::test]
async fn a_standard_size_update_of_short_prefixes_is_split_by_rows() {
    use rustbgpd_wire::{Ipv4NlriEntry, MpUnreachNlri, NlriEntry};
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    session.ingest_budget = Some(IngestBudget::new());
    let fleet = FleetIngest::new();
    session.set_fleet_ingest(fleet.clone());

    let v4: Vec<_> = shortest(8, 0)
        .into_iter()
        .map(|(len, bits)| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(
                Ipv4Addr::from(
                    u32::try_from(bits)
                        .unwrap()
                        .checked_shl(32 - u32::from(len))
                        .unwrap_or(0),
                ),
                len,
            ),
        })
        .collect();
    let v6: Vec<_> = shortest(9, 3)
        .into_iter()
        .map(|(len, bits)| NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::from(bits.checked_shl(128 - u32::from(len)).unwrap_or(0)),
                len,
            )),
        })
        .collect();
    assert_eq!((v4.len(), v6.len()), (511, 1_026));
    let attrs = vec![PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        withdrawn: v6,
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    }))];
    let update = UpdateMessage::build(&[], &v4, &attrs, true, false, Ipv4UnicastMode::Body);
    let wire = rustbgpd_wire::encode_message(&Message::Update(update.clone())).unwrap();
    assert_eq!(wire.len(), 3_617, "a standard-size message");
    session.process_update(update).await;

    let chunks: Vec<Vec<Prefix>> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .filter_map(|update| match update.unmetered() {
            RibUpdate::RoutesReceived { withdrawn, .. } => {
                Some(withdrawn.iter().map(|(prefix, _)| *prefix).collect())
            }
            _ => None,
        })
        .collect();
    let sizes: Vec<_> = chunks.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![1_536, 1], "split by rows");
    let all: std::collections::HashSet<_> = chunks.iter().flatten().collect();
    assert_eq!(all.len(), 1_537, "every row once");
}

/// End-of-RIB and End-of-RIB-Refresh sent after an Extended Message queue
/// behind its held chunks and reach the RIB after the last one, so a
/// deadline the RIB runs meanwhile sees the markers only once every chunk
/// is applied.
#[tokio::test]
async fn markers_after_an_extended_message_follow_its_last_chunk() {
    let cap = 3 * BULK;
    let fleet = FleetIngest::with_rows(cap);
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    for _ in 0..3 {
        let message = rows_message(&holder, 1, BULK);
        holder.deliver_routes_to_rib(message).unwrap();
    }
    let mut held: VecDeque<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    let mut sessions = [fleet_session(2, &rib_tx, &fleet)];
    let extended = rows_message(&sessions[0], 2, EXTENDED);
    sessions[0].deliver_routes_to_rib(extended).unwrap();
    let peer = sessions[0].rib_peer();
    let session_id = sessions[0].session_identity.id;
    sessions[0]
        .send_to_rib(RibUpdate::EndOfRib {
            peer,
            session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .unwrap();
    sessions[0]
        .send_to_rib(RibUpdate::EndRouteRefresh {
            peer,
            session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .unwrap();
    let mut order = Vec::new();
    for _ in 0..1000 {
        let mut received = false;
        while let Ok(update) = rib_rx.try_recv() {
            order.push(match update.unmetered() {
                RibUpdate::RoutesReceived { .. } => "chunk",
                RibUpdate::EndOfRib { .. } => "end-of-rib",
                RibUpdate::EndRouteRefresh { .. } => "end-of-rib-refresh",
                _ => "other",
            });
            received = true;
        }
        if sessions[0].rib_backlog.is_empty() && !received {
            break;
        }
        if !received {
            drop(held.pop_front());
        }
        pump(&mut sessions).await;
    }
    let chunks = EXTENDED.div_ceil(FLEET_BATCH_SHARE_ROUTES);
    let mut expected = vec!["chunk"; chunks];
    expected.extend(["end-of-rib", "end-of-rib-refresh"]);
    assert_eq!(order, expected);
    drop((held, holder));
}

/// A route message withdrawing `paths` Add-Path IDs of each prefix in
/// `prefixes`, a prefix group of `paths` rows each.
fn paths_message(session: &PeerSession, tag: u8, prefixes: u8, paths: u32) -> RibUpdate {
    let mut update = rows_message(session, tag, 0);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
        for prefix in 0..prefixes {
            let address = Ipv4Addr::new(tag, prefix, 0, 0);
            let prefix = Prefix::V4(Ipv4Prefix::new(address, 24));
            withdrawn.extend((0..paths).map(|path_id| (prefix, path_id)));
        }
    }
    update
}

/// A prefix group larger than a chunk is charged its actual rows, so two of
/// them from one session queue no more rows than they hold, and another
/// peer's bulk message is admitted as soon as one returns. A group larger
/// than the whole bound takes all of it: it is admitted alone, after the
/// rows ahead of it return, and a later peer waits for it to finish.
/// Red when an oversized group is charged one chunk's share: the two groups
/// hold 3,072 rows for 4,096 queued, and the group above the bound shares
/// the bound with the later peer.
#[tokio::test]
async fn an_oversized_prefix_group_is_charged_its_actual_rows() {
    let paths = 2_048;
    let cap = 5_000;
    let fleet = FleetIngest::with_rows(cap);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut sessions = [
        fleet_session(1, &rib_tx, &fleet),
        fleet_session(2, &rib_tx, &fleet),
    ];
    let groups = paths_message(&sessions[0], 1, 2, paths);
    sessions[0].deliver_routes_to_rib(groups).unwrap();
    let queued: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    let rows: Vec<_> = queued.iter().map(|update| tag_rows(update).1).collect();
    assert_eq!(rows, vec![2_048, 2_048], "one chunk per prefix group");
    assert_eq!(
        fleet.available(),
        Some(cap - 2 * 2_048),
        "the rows charged are the rows queued"
    );
    let bulk = rows_message(&sessions[1], 3, BULK);
    sessions[1].deliver_routes_to_rib(bulk).unwrap();
    assert_eq!(sessions[1].rib_backlog.len(), 1, "waits for rows");
    let mut queued = VecDeque::from(queued);
    drop(queued.pop_front());
    pump(&mut sessions).await;
    assert_eq!(
        tag_rows(&rib_rx.try_recv().unwrap()),
        (3, BULK),
        "the other peer moves once one group returns"
    );
    drop(queued);
    assert_eq!(fleet.available(), Some(cap), "every row returned");

    // A group larger than the whole bound.
    let cap = 3_000;
    let fleet = FleetIngest::with_rows(cap);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut holder = fleet_session(1, &rib_tx, &fleet);
    let first = rows_message(&holder, 1, BULK);
    holder.deliver_routes_to_rib(first).unwrap();
    let first = rib_rx.try_recv().unwrap();
    let mut sessions = [
        fleet_session(2, &rib_tx, &fleet),
        fleet_session(3, &rib_tx, &fleet),
    ];
    let group = paths_message(&sessions[0], 2, 1, 4_000);
    sessions[0].deliver_routes_to_rib(group).unwrap();
    let later = rows_message(&sessions[1], 3, BULK);
    sessions[1].deliver_routes_to_rib(later).unwrap();
    assert!(
        sessions
            .iter()
            .all(|session| !session.rib_backlog.is_empty())
    );
    drop(first);
    pump(&mut sessions).await;
    let group = rib_rx.try_recv().expect("the group is admitted");
    assert_eq!(tag_rows(&group), (2, 4_000));
    assert_eq!(fleet.available(), Some(0), "it holds the whole bound");
    assert!(rib_rx.try_recv().is_err(), "admitted alone");
    assert!(!sessions[1].rib_backlog.is_empty(), "the later peer waits");
    drop(group);
    pump(&mut sessions).await;
    assert_eq!(
        tag_rows(&rib_rx.try_recv().unwrap()),
        (3, BULK),
        "then moves"
    );
    drop((holder, sessions));
}

/// Every chunk of a split UPDATE is marked, so the RIB coalesces admitted
/// chunks past its window bounds; an unsplit message is not marked.
#[tokio::test]
async fn every_chunk_of_a_split_update_is_marked() {
    // Observe both messages in one drain: the unsplit trailer pays the minimum.
    let fleet = FleetIngest::with_rows(EXTENDED + FLEET_BYPASS_ROWS);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = fleet_session(1, &rib_tx, &fleet);
    let extended = rows_message(&session, 1, EXTENDED);
    session.deliver_routes_to_rib(extended).unwrap();
    let after = rows_message(&session, 2, 10);
    session.deliver_routes_to_rib(after).unwrap();
    let marks: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .map(|update| match update {
            RibUpdate::SessionRoutes { permit, .. } => permit.split_chunk(),
            _ => panic!("a metered message"),
        })
        .collect();
    let mut expected = vec![true; EXTENDED.div_ceil(FLEET_BATCH_SHARE_ROUTES)];
    expected.push(false);
    assert_eq!(marks, expected);
}

/// A message over a chunk that `into_row_chunks` returns whole, here one
/// Add-Path prefix group, is delivered as one message and not marked, so
/// the RIB keeps it under its normal window bounds. Red when every output
/// of a split attempt is marked.
#[tokio::test]
async fn a_message_that_does_not_split_is_not_marked() {
    let fleet = FleetIngest::new();
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = fleet_session(1, &rib_tx, &fleet);
    let rows = FLEET_BATCH_SHARE_ROUTES + 464;
    let group = paths_message(&session, 1, 1, u32::try_from(rows).unwrap());
    session.deliver_routes_to_rib(group).unwrap();
    let update = rib_rx.try_recv().expect("delivered");
    assert!(rib_rx.try_recv().is_err(), "delivered whole");
    assert_eq!(tag_rows(&update), (1, rows));
    match update {
        RibUpdate::SessionRoutes { permit, .. } => assert!(!permit.split_chunk()),
        _ => panic!("a metered message"),
    }
}

mod epoch;
mod quiet_source;
