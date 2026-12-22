use super::*;
use std::future::{Future, poll_fn};
use std::task::Poll;

fn send_rows(session: &mut PeerSession, epoch: u8, count: usize) {
    let update = rows_message(session, epoch, count);
    session.deliver_routes_to_rib(update).unwrap();
}

fn holds_units(update: &RibUpdate) -> bool {
    let RibUpdate::SessionRoutes { permit, .. } = update else {
        panic!("expected a metered route envelope");
    };
    permit.holds_fleet_rows()
}

/// Cancel the wait, not the sender or its head. No timer or sleep is needed:
/// the full semaphore or channel guarantees the first poll cannot finish.
async fn cancel_pending_flush(session: &mut PeerSession) {
    let flush = session.flush_rib_backlog();
    tokio::pin!(flush);
    assert!(
        poll_fn(|cx| Poll::Ready(flush.as_mut().poll(cx)))
            .await
            .is_pending()
    );
}

/// Hold the first two messages as a distribution window does. All the
/// refresh senders join the fleet FIFO before the third small UPDATE.
async fn refresh_rows_before_third(k: u8) -> usize {
    const ROWS: usize = 572;
    let fleet = FleetIngest::with_rows(ROWS);
    let (tx, mut rx) = mpsc::channel(64);
    let mut source = fleet_session(200, &tx, &fleet);
    send_rows(&mut source, 201, 1);
    send_rows(&mut source, 202, 1);
    let first = rx.try_recv().unwrap();
    let second = rx.try_recv().unwrap();
    let mut clients: Vec<_> = (1..=k).map(|i| fleet_session(i, &tx, &fleet)).collect();
    for (i, client) in (1..=k).zip(&mut clients) {
        send_rows(client, i, ROWS);
    }
    send_rows(&mut source, 203, 1);
    assert!(source.fleet_acquire.is_some());
    assert_eq!(rx.len(), 1);
    drop(first);

    let mut ahead = 0;
    for _ in 0..=k {
        pump(&mut clients).await;
        pump(std::slice::from_mut(&mut source)).await;
        let next = rx.try_recv().expect("refresh or probe must make progress");
        let (tag, rows) = tag_rows(&next);
        if tag == 203 {
            assert_eq!(rows, 1);
            drop(second);
            return ahead;
        }
        assert_eq!(rows, ROWS);
        ahead += rows;
    }
    panic!("probe never admitted");
}

#[tokio::test]
async fn third_small_update_waits_only_for_already_admitted_refresh_rows() {
    let counts = [
        refresh_rows_before_third(8).await,
        refresh_rows_before_third(32).await,
    ];
    assert_eq!(counts, [572, 572], "refresh rows ahead at 8 and 32 clients");
}

#[tokio::test]
async fn simultaneous_grants_use_one_free_place_and_return_the_fleet_grant() {
    let fleet = FleetIngest::with_rows(FLEET_BYPASS_ROWS);
    let (tx, mut rx) = mpsc::channel(4);
    let mut session = fleet_session(1, &tx, &fleet);
    let budget = session.ingest_budget.clone().unwrap();
    let paid = fleet.acquire(16).await.unwrap();
    send_rows(&mut session, 1, 1);
    send_rows(&mut session, 2, 1);
    send_rows(&mut session, 3, FLEET_BYPASS_ROWS);
    cancel_pending_flush(&mut session).await;
    // Both grants are ready before the same poll, paid even arrived first.
    drop(paid);
    drop(rx.try_recv().unwrap());
    pump(std::slice::from_mut(&mut session)).await;
    let second = rx.try_recv().unwrap();
    let third = rx.try_recv().unwrap();
    assert_eq!(tag_rows(&third), (3, FLEET_BYPASS_ROWS));
    assert!(!holds_units(&third));
    assert_eq!(budget.free_outstanding(), 2);
    assert_eq!(fleet.available(), Some(FLEET_BYPASS_ROWS));
    drop((second, third));
    assert_eq!((budget.free_outstanding(), budget.unfinished()), (0, 0));
}

#[tokio::test]
async fn a_replaced_sessions_tail_wakes_on_its_own_return_before_peer_down() {
    let fleet = FleetIngest::with_rows(BULK);
    let (tx, mut rx) = mpsc::channel(8);
    let paid = fleet.acquire(u32::try_from(BULK).unwrap()).await.unwrap();
    let mut session = fleet_session(1, &tx, &fleet);
    let old = session.ingest_budget.clone().unwrap();
    session.rib_epoch = Some(session.rib_peer());
    for tag in 1..=3 {
        send_rows(&mut session, tag, 1);
    }
    let first = rx.try_recv().unwrap();
    let second = rx.try_recv().unwrap();
    cancel_pending_flush(&mut session).await;
    // Observe the detached task installing its own waker, not the canceled
    // flush's. Neither grant can be ready until we return the first place.
    let mut armed = session.fleet_acquire.take().unwrap();
    let (pending, polled) = tokio::sync::oneshot::channel();
    let mut pending = Some(pending);
    session.fleet_acquire = Some(Box::pin(poll_fn(move |cx| {
        let result = armed.as_mut().poll(cx);
        if let Some(signal) = pending.take() {
            assert!(result.is_pending());
            signal.send(()).unwrap();
        }
        result
    })));
    session.hand_off_rib_backlog();
    drop(session);
    tokio::time::timeout(Duration::from_secs(5), polled)
        .await
        .expect("detached delivery polled the armed head")
        .unwrap();

    let mut replacement = fleet_session(1, &tx, &fleet);
    send_rows(&mut replacement, 4, 1);
    drop(rx.try_recv().unwrap());
    assert_eq!(old.free_outstanding(), 2);
    drop(first);
    let head = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("old free place wakes the hand-off without fleet credit")
        .unwrap();
    assert_eq!(tag_rows(&head), (3, 1));
    assert!(!holds_units(&head));
    assert!(matches!(rx.try_recv(), Ok(RibUpdate::LateSessionEnd(_))));
    drop((head, second, paid));
    assert_eq!((old.free_outstanding(), old.unfinished()), (0, 0));
    assert_eq!(fleet.available(), Some(BULK));
}

#[tokio::test]
async fn recycling_small_places_does_not_delay_a_large_head() {
    let cap = FLEET_BYPASS_ROWS + 1;
    let fleet = FleetIngest::with_rows(cap);
    let (tx, mut rx) = mpsc::channel(8);
    let held = fleet.acquire(9).await.unwrap();
    let mut small = fleet_session(1, &tx, &fleet);
    let mut large = fleet_session(2, &tx, &fleet);
    for session in [&mut small, &mut large] {
        send_rows(session, 1, 1);
        send_rows(session, 1, 1);
    }
    // The small head gets a partial grant. The large head waits behind it.
    send_rows(&mut small, 1, 1);
    send_rows(&mut large, 2, cap);
    let mut oldest = rx.try_recv().unwrap();
    let mut newer = rx.try_recv().unwrap();
    drop(rx.try_recv().unwrap());
    drop(rx.try_recv().unwrap());
    for _ in 0..32 {
        drop(oldest);
        pump(std::slice::from_mut(&mut small)).await;
        oldest = newer;
        newer = rx.try_recv().expect("small head reused a free place");
        assert_eq!(tag_rows(&newer), (1, 1));
        send_rows(&mut small, 1, 1);
        pump(std::slice::from_mut(&mut large)).await;
        assert!(rx.is_empty(), "17 rows cannot use a returned free place");
    }
    // The original eight units must have returned to the large waiter.
    drop(held);
    pump(std::slice::from_mut(&mut small)).await;
    pump(std::slice::from_mut(&mut large)).await;
    let bulk = rx.try_recv().expect("large head gets the first paid turn");
    assert_eq!(tag_rows(&bulk), (2, cap));
    assert!(holds_units(&bulk));
    drop((oldest, newer));
    pump(std::slice::from_mut(&mut small)).await;
    drop(rx.try_recv().unwrap());
    drop(bulk);
    assert_eq!(fleet.available(), Some(cap));
}

#[tokio::test]
async fn a_canceled_flush_keeps_the_old_heads_wait_across_reconnect() {
    let cap = 2 * FLEET_BYPASS_ROWS;
    let fleet = FleetIngest::with_rows(cap);
    let (tx, mut rx) = mpsc::channel(8);
    let mut holder = fleet_session(1, &tx, &fleet);
    send_rows(&mut holder, 1, cap);
    let all_units = rx.try_recv().unwrap();
    let mut session = fleet_session(2, &tx, &fleet);
    session.session_identity = SessionIdentity::primary(2);
    let old = session.ingest_budget.clone().unwrap();
    send_rows(&mut session, 2, 1);
    send_rows(&mut session, 2, 1);
    let first = [rx.try_recv().unwrap(), rx.try_recv().unwrap()];
    send_rows(&mut session, 2, 2);
    cancel_pending_flush(&mut session).await;
    session
        .send_to_rib(RibUpdate::PeerDown {
            peer: session.rib_peer(),
            session_id: 2,
        })
        .unwrap();
    session.session_identity = SessionIdentity::primary(3);
    let new = session.ingest_budget.clone().unwrap();
    send_rows(&mut session, 3, 3);
    send_rows(&mut session, 3, 4);
    send_rows(&mut session, 3, 5);
    cancel_pending_flush(&mut session).await;
    assert!(
        rx.try_recv().is_err(),
        "the new epoch cannot unblock the old"
    );
    drop(first);
    cancel_pending_flush(&mut session).await;
    let old_head = rx.try_recv().unwrap();
    assert_eq!(tag_rows(&old_head), (2, 2));
    assert!(!holds_units(&old_head));
    assert_eq!((old.free_outstanding(), new.free_outstanding()), (1, 2));
    assert!(matches!(
        rx.try_recv(),
        Ok(RibUpdate::PeerDown { session_id: 2, .. })
    ));
    let new_free = [rx.try_recv().unwrap(), rx.try_recv().unwrap()];
    assert!(rx.try_recv().is_err(), "new head still needs credit");
    drop(all_units);
    tokio::time::timeout(Duration::from_secs(5), session.flush_rib_backlog())
        .await
        .expect("new paid head fits");
    let new_paid = rx.try_recv().unwrap();
    assert_eq!(tag_rows(&new_free[0]), (3, 3));
    assert_eq!(tag_rows(&new_free[1]), (3, 4));
    assert!(!new_free.iter().any(holds_units));
    assert_eq!(tag_rows(&new_paid), (3, 5));
    assert!(holds_units(&new_paid));
    drop((old_head, new_free));
    assert_eq!((old.unfinished(), new.unfinished()), (0, 5));
    assert_eq!((old.free_outstanding(), new.free_outstanding()), (0, 0));
    assert_eq!(fleet.available(), Some(FLEET_BYPASS_ROWS));
    drop(new_paid);
    assert_eq!((new.unfinished(), fleet.available()), (0, Some(cap)));
}

#[tokio::test]
async fn channel_retry_preserves_the_free_head_and_closure_returns_the_paid_tail() {
    let fleet = FleetIngest::with_rows(FLEET_BYPASS_ROWS);
    let (tx, mut rx) = mpsc::channel(1);
    let mut session = fleet_session(2, &tx, &fleet);
    let budget = session.ingest_budget.clone().unwrap();
    // The first free envelope fills the channel; the second is the free head.
    send_rows(&mut session, 2, 1);
    send_rows(&mut session, 2, 1);
    send_rows(&mut session, 2, 2);
    cancel_pending_flush(&mut session).await;
    // Free the channel slot but keep both free places occupied until the
    // tail takes paid credit. A later return cannot change that grant.
    let in_flight = rx.try_recv().unwrap();
    cancel_pending_flush(&mut session).await;
    drop(in_flight);
    let first = rx.try_recv().expect("the free head was sent");
    assert_eq!(tag_rows(&first), (2, 1));
    assert!(!holds_units(&first));
    assert_eq!(fleet.available(), Some(0), "the unsent tail owns its units");
    drop(rx);
    tokio::time::timeout(Duration::from_secs(5), session.flush_rib_backlog())
        .await
        .expect("closure releases the tail");
    assert_eq!(
        (budget.unfinished(), fleet.available()),
        (1, Some(FLEET_BYPASS_ROWS))
    );
    drop(first);
    assert_eq!(budget.unfinished(), 0);
}
