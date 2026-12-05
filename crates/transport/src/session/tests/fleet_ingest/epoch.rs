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

#[tokio::test]
async fn a_canceled_fleet_wait_keeps_its_original_charge_across_reconnect() {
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
    drop(first);
    cancel_pending_flush(&mut session).await;
    assert!(
        rx.try_recv().is_err(),
        "neither reset nor the first permit's return frees the old paid head"
    );
    assert_eq!((old.unfinished(), new.unfinished()), (2, 12));

    drop(all_units);
    tokio::time::timeout(Duration::from_secs(5), session.flush_rib_backlog())
        .await
        .expect("both paid heads fit");
    let old_paid = rx.try_recv().unwrap();
    assert_eq!(tag_rows(&old_paid), (2, 2));
    assert!(holds_units(&old_paid));
    assert!(matches!(
        rx.try_recv(),
        Ok(RibUpdate::PeerDown { session_id: 2, .. })
    ));
    let new_free = [rx.try_recv().unwrap(), rx.try_recv().unwrap()];
    let new_paid = rx.try_recv().unwrap();
    assert_eq!(tag_rows(&new_free[0]), (3, 3));
    assert_eq!(tag_rows(&new_free[1]), (3, 4));
    assert!(!new_free.iter().any(holds_units));
    assert_eq!(tag_rows(&new_paid), (3, 5));
    assert!(holds_units(&new_paid));
    assert_eq!(fleet.available(), Some(0));
    drop(old_paid);
    assert_eq!((old.unfinished(), new.unfinished()), (0, 12));
    assert_eq!(fleet.available(), Some(FLEET_BYPASS_ROWS));
    drop((new_free, new_paid));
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
    drop(rx.try_recv().unwrap());
    // Resume the canceled reservation; the paid tail now waits for the same slot.
    cancel_pending_flush(&mut session).await;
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
