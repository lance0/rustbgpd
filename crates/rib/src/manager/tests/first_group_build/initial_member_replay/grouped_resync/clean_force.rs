use super::*;
use std::future::{Future, poll_fn};

fn settled(
    pages: u16,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Inventory,
) {
    let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut manager, tx, expected) = fixture(rows / 2);
    manager.first_group_build_min_routes = usize::MAX;
    let mut rx = join(&mut manager, receiver(1), 1, &DUAL);
    let mut announced = 0;
    while let Ok(page) = rx.try_recv() {
        announced += page.announce.len();
    }
    assert_eq!(announced, expected.len());
    manager.initial_member_replays.min_routes = Some(1);
    (manager, tx, rx, expected)
}

#[tokio::test(start_paused = true)]
async fn clean_force_bounds_each_actor_poll_from_8_to_32_pages() {
    let mut peak = 0;
    for pages in [8, 32] {
        let (manager, tx, mut rx, mut expected) = settled(pages);
        let (reply, mut response) = oneshot::channel();
        tx.try_send(RibUpdate::RefreshPeerOutbound {
            peer: receiver(1),
            reply,
        })
        .unwrap();
        let mut tx = Some(tx);
        let mut actor = Box::pin(manager.run_actor());
        let before = work("capture_mask_words");
        let keys = work("capture_pool_keys");
        let mut peak_rows = 0;
        let mut peak_visits = 0;
        let run = poll_fn(|cx| {
            let visits = work("initial_member_replay_visits");
            let result = actor.as_mut().poll(cx);
            peak_visits = peak_visits.max(work("initial_member_replay_visits") - visits);
            let mut sent = 0;
            while let Ok(page) = rx.try_recv() {
                assert_eq!(page.end_of_rib, []);
                assert!(page.unicast_withdrawals().next().is_none());
                for row in page.announce.iter() {
                    assert_eq!(
                        expected.remove(&row.prefix),
                        Some((row.peer, row.local_pref()))
                    );
                    sent += 1;
                }
            }
            peak_rows = peak_rows.max(sent);
            if tx.is_some()
                && let Ok(answer) = response.try_recv()
            {
                answer.unwrap();
                assert!(
                    expected.is_empty(),
                    "refresher released before the final row"
                );
                drop(tx.take());
                cx.waker().wake_by_ref();
            }
            result
        });
        let manager = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .unwrap();
        assert!(tx.is_none());
        let words = work("capture_mask_words") - before;
        let keys = work("capture_pool_keys") - keys;
        eprintln!(
            "pages={pages} capture keys={keys} words={words} peak rows={peak_rows} peak visits={peak_visits}"
        );
        assert_eq!(keys, usize::from(pages) * REGISTRATION_PAGE_SIZE);
        assert_eq!(
            words,
            (usize::from(pages) * REGISTRATION_PAGE_SIZE).div_ceil(64)
        );
        assert!(!manager.pending_group_admitted.contains_key(&receiver(1)));
        peak = peak.max(peak_rows).max(peak_visits);
    }
    assert!(peak <= REGISTRATION_PAGE_SIZE, "peak per poll {peak}");
}

pub(super) fn request(
    manager: &mut RibManager,
    peer: PeerId,
) -> oneshot::Receiver<Result<(), crate::update::RibCommandError>> {
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound { peer, reply });
    response
}

// The refresher sends the next request only after the previous answer.
// Holding a page's latch must not release it, but ending the session or
// handing back the replay must not hold up a different neighbor.
#[test]
fn clean_force_releases_the_next_client_at_each_exit() {
    use crate::manager::initial_member_replay::PacedFallbackCause;
    use tokio::sync::oneshot::error::TryRecvError;

    enum Exit {
        Complete,
        Teardown,
        Full,
        Fallback,
    }
    for exit in [Exit::Complete, Exit::Teardown, Exit::Full, Exit::Fallback] {
        let (mut manager, _tx, mut rx, expected) = settled(4);
        let peer = receiver(1);
        let next = receiver(2);
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        let mut other = join(&mut manager, next, 1, &DUAL);
        while other.try_recv().is_ok() {}
        manager.initial_member_replays.min_routes = Some(1);
        let mut answer = request(&mut manager, peer);
        let page = first_page(&mut manager, &mut rx);
        manager.advance_pending_initial_registration();
        assert!(matches!(answer.try_recv(), Err(TryRecvError::Empty)));
        assert!(other.is_empty());
        let mut sent = page.announce.len();
        drop(page);
        manager.wake_initial_member_replay();
        let mut held = Vec::new();
        match exit {
            Exit::Complete => {
                for _ in 0..100 {
                    manager.advance_pending_initial_registration();
                    while let Ok(page) = rx.try_recv() {
                        sent += page.announce.len();
                    }
                    manager.wake_initial_member_replay();
                    if !manager.is_initial_member_replay(peer) {
                        break;
                    }
                    assert!(matches!(answer.try_recv(), Err(TryRecvError::Empty)));
                }
                assert_eq!(sent, expected.len());
            }
            Exit::Teardown => {
                manager.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: 1,
                });
                drain_source_departure(&mut manager);
                assert!(!manager.force_outbound_peers.contains(&peer));
            }
            Exit::Full => {
                let sender = &manager.outbound_peers[&peer];
                held.extend(std::iter::from_fn(|| {
                    sender.clone().try_reserve_owned().ok()
                }));
                manager.advance_pending_initial_registration();
                assert!(manager.is_initial_member_replay(peer));
            }
            Exit::Fallback => {
                assert!(
                    !manager.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof)
                );
                assert!(manager.force_outbound_peers.contains(&peer));
                assert!(manager.dirty_peers.contains(&peer));
            }
        }
        answer.try_recv().expect("refresher still waiting").unwrap();
        let _next_answer = request(&mut manager, next);
        assert!(manager.is_initial_member_replay(next));
        let _page = first_page(&mut manager, &mut other);
        assert!(rx.is_empty());
    }
}
