//! Saved refresh, export and graceful-shutdown work of a disconnected dynamic
//! neighbor: the dead-letter entry survives undone changes, ends on final
//! removal, and is delivered after reconnection.

use super::*;

/// `(pending_refresh, pending_export_apply, graceful_shutdown)`.
type Saved = (bool, bool, bool);

async fn flags(walk: &Intent, dead: bool) -> Option<Saved> {
    let (send, seen) = oneshot::channel();
    let addr = router().ip();
    walk.call(move |mgr| {
        let flags = if dead {
            mgr.dead_lettered_pending
                .get(&addr)
                .map(|p| (p.refresh, p.export_apply, p.graceful_shutdown))
        } else {
            mgr.peers.get(&key(addr)).map(|p| {
                (
                    p.pending_refresh,
                    p.pending_export_apply,
                    p.advertise_graceful_shutdown,
                )
            })
        };
        send.send(flags).unwrap();
    })
    .await;
    seen.await.unwrap()
}

async fn live(walk: &Intent) -> Option<Saved> {
    flags(walk, false).await
}

async fn saved(walk: &Intent) -> Option<Saved> {
    flags(walk, true).await
}

/// Start at the failed acknowledgement; the real disconnect, handoff and
/// policy retry follow. Neither kind of work implies the other.
async fn owe(walk: &Intent, refresh: bool, export: bool) {
    let addr = router().ip();
    walk.call(move |mgr| {
        let peer = mgr.peers.get_mut(&key(addr)).expect("listed neighbor");
        peer.pending_refresh = refresh;
        peer.pending_export_apply = export;
    })
    .await;
}

fn both(f: Option<Saved>) -> Option<(bool, bool)> {
    f.map(|s| (s.0, s.1))
}

async fn start() -> Intent {
    Intent::new(START, 0, Arc::new(AtomicUsize::new(0)), SETTLE).await
}

/// Through rolled-back range and static changes the dead-letter entry keeps
/// the saved refresh and export work; final static removal ends it.
#[tokio::test(start_paused = true)]
async fn a_departed_members_saved_work_follows_the_documented_owner() {
    for how in [How::Api, How::Reload, How::Transaction] {
        let mut walk = start().await;
        walk.event(Event::Connect).await.unwrap();
        owe(&walk, true, true).await;
        walk.event(Event::Close).await.unwrap();
        assert_eq!(both(saved(&walk).await), Some((true, true)));
        let remove_range = change(How::Transaction, Edit::Range(Range::Wide, false));
        walk.step(&remove_range).await.unwrap();
        walk.step(&Step::End(End::Abort)).await.unwrap();
        assert_eq!(both(saved(&walk).await), Some((true, true)));
        walk.change(How::Transaction, Edit::Fixed(Some(UP)), false, false, &[])
            .await
            .unwrap();
        assert_eq!(both(saved(&walk).await), Some((true, true)));
        let remove = change(How::Transaction, Edit::Fixed(None));
        walk.step(&remove).await.unwrap();
        walk.step(&Step::End(End::Abort)).await.unwrap();
        assert_eq!(both(saved(&walk).await), Some((true, true)));
        if how == How::Transaction {
            walk.step(&remove).await.unwrap();
            walk.step(&Step::End(End::Confirm)).await.unwrap();
        } else {
            walk.step(&change(how, Edit::Fixed(None))).await.unwrap();
        }
        assert_eq!(both(saved(&walk).await), None, "{how:?}");
        walk.event(Event::Connect).await.unwrap();
        assert_eq!(both(live(&walk).await), Some((false, false)), "{how:?}");
        walk.daemon.rib_task.abort();
    }
}

/// A new connection during the delete sees none of the old member's work.
/// Leaving without new requests must not consume it either.
#[tokio::test(start_paused = true)]
async fn a_reconnect_during_an_undone_static_delete_leaves_saved_work_alone() {
    for end in [End::Abort, End::Expire] {
        let mut walk = start().await;
        walk.event(Event::Connect).await.unwrap();
        walk.event(Event::Drain(true)).await.unwrap();
        owe(&walk, true, true).await;
        walk.event(Event::Close).await.unwrap();
        let original = Some((true, true, true));
        assert_eq!(saved(&walk).await, original);
        walk.step(&change(How::Api, Edit::Fixed(Some(UP))))
            .await
            .unwrap();
        walk.step(&change(How::Transaction, Edit::Fixed(None)))
            .await
            .unwrap();
        walk.event(Event::Connect).await.unwrap();
        assert_eq!(live(&walk).await, Some((false, false, false)));
        walk.event(Event::Close).await.unwrap();
        walk.end(end).await.unwrap();
        assert_eq!(saved(&walk).await, original);
        walk.daemon.rib_task.abort();
    }
}

/// The restored refresh and export work is settled by the next generation
/// reload, and an all-peers drain change leaves it alone. The new session
/// started under the installed policy, so the client is asked for nothing.
#[tokio::test(start_paused = true)]
async fn clearing_a_drain_keeps_the_members_policy_retries() {
    for (refresh, export) in [(true, false), (false, true), (true, true)] {
        let mut walk = start().await;
        walk.event(Event::Connect).await.unwrap();
        walk.event(Event::Drain(true)).await.unwrap();
        owe(&walk, refresh, export).await;
        walk.event(Event::Close).await.unwrap();
        assert_eq!(saved(&walk).await, Some((refresh, export, true)));
        walk.event(Event::DrainAll(false)).await.unwrap();
        assert_eq!(saved(&walk).await, Some((refresh, export, false)));
        walk.event(Event::Connect).await.unwrap();
        assert_eq!(live(&walk).await, Some((refresh, export, false)));
        let traffic = Arc::clone(&walk.link.as_ref().unwrap().traffic);
        let before = traffic.sent.load(Ordering::SeqCst);
        let next = config(START, true);
        let daemon = &walk.daemon;
        assert!(
            Box::pin(reload(
                &daemon.peers,
                &daemon.internal,
                &daemon.rib_tx,
                next
            ))
            .await
            .unwrap()
        );
        walk.settle().await.unwrap();
        assert_eq!(live(&walk).await, Some((false, false, false)));
        // It would answer a refresh with BoRR, its UPDATE and EoRR.
        assert_eq!(traffic.sent.load(Ordering::SeqCst), before);
        walk.daemon.rib_task.abort();
    }
}

/// A listed disabled or latched member keeps its saved refresh and export
/// work while a transaction removes and restores its range.
#[tokio::test(start_paused = true)]
async fn listed_member_keeps_saved_work_through_undone_range_removal() {
    for setup in [Event::Disable, Event::Exceed] {
        let mut walk = start().await;
        if setup == Event::Disable {
            walk.event(Event::Connect).await.unwrap();
        }
        walk.event(setup).await.unwrap();
        owe(&walk, true, true).await;
        assert_eq!(both(live(&walk).await), Some((true, true)), "{setup:?}");
        let remove = change(How::Transaction, Edit::Range(Range::Wide, false));
        walk.step(&remove).await.unwrap();
        assert_eq!(both(live(&walk).await), Some((true, true)), "{setup:?}");
        assert_eq!(saved(&walk).await, None, "{setup:?}");
        walk.step(&Step::End(End::Abort)).await.unwrap();
        assert_eq!(both(live(&walk).await), Some((true, true)), "{setup:?}");
        walk.daemon.rib_task.abort();
    }
}
