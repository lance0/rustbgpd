//! The FIB's view of a family that a selection hold freezes after some of its
//! routes were selected.

use super::*;

const FIRST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const AWAITED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 4);

/// The next hops that the FIB reconciler reads for the only prefix.
async fn hops(tx: &mpsc::Sender<RibUpdate>) -> Vec<String> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryFibInstallCandidatesPage {
        after: None,
        max_paths: 2,
        relax: false,
        weighted: false,
        deadline: full_snapshot_query_deadline(),
        reply,
    })
    .await
    .unwrap();
    let page = response.await.unwrap().unwrap();
    assert!(page.candidates.len() == 1 && page.next_cursor.is_none());
    let hops = page.candidates[0].next_hops.iter();
    hops.map(|hop| hop.next_hop.to_string()).collect()
}

/// Two neighbors outside the restart roster have equal paths to one prefix
/// and connect before the first awaited neighbor does. `lost`, if any, leaves
/// during the hold. Returns the FIB's next hops after each step and whether
/// it was told to read them again.
async fn hold_over_two_paths(lost: Option<Ipv4Addr>) -> Vec<(Vec<String>, bool)> {
    let family = (Afi::Ipv4, Safi::Unicast);
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(120),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(AWAITED).into(),
                families: vec![family],
            }],
        })
        .with_eager_dataplane_prefix_index();
    super::distribution_window::untimed_window(&mut manager);
    let mut fib = manager.fib_candidate_changes_tx.subscribe();
    let mut events = manager.route_events_tx.subscribe();
    let actor = tokio::spawn(manager.run());
    let mut seen = Vec::new();
    let mut look = async |tx: &mpsc::Sender<RibUpdate>| {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut woken = fib.has_changed().unwrap();
        fib.borrow_and_update();
        while events.try_recv().is_ok() {
            woken = true;
        }
        seen.push((hops(tx).await, woken));
    };
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    for source in [FIRST, SECOND] {
        let up = registering_peer_up(peer_v4(source), 1);
        tx.send(up).await.unwrap();
        let route = make_multipath_route(prefix, source, vec![65_001], 100);
        let received = super::timer_cutoffs::received(source, 1, vec![route]);
        tx.send(received).await.unwrap();
    }
    look(&tx).await;
    for message in receive_only_waiter(peer_v4(AWAITED), 1, &[family]) {
        tx.send(message).await.unwrap();
    }
    look(&tx).await;
    if let Some(lost) = lost {
        let down = RibUpdate::PeerDown {
            peer: peer_v4(lost),
            session_id: 1,
        };
        tx.send(down).await.unwrap();
    }
    look(&tx).await;
    let end = RibUpdate::EndOfRib {
        peer: peer_v4(AWAITED),
        session_id: 1,
        afi: family.0,
        safi: family.1,
    };
    tx.send(end).await.unwrap();
    look(&tx).await;
    drop(tx);
    actor.await.unwrap();
    seen
}

/// A hold leaves the FIB only the frozen best path of a prefix. The FIB must
/// hear of it when the hold begins: the hold hides that another path is lost,
/// and the kernel would keep that next hop until the periodic pass.
#[tokio::test(start_paused = true)]
async fn the_fib_hears_that_a_hold_leaves_only_the_best_path() {
    let (first, second) = (FIRST.to_string(), SECOND.to_string());
    for (lost, at_the_end) in [
        (None, vec![first.clone(), second.clone()]),
        (Some(SECOND), vec![first.clone()]),
        (Some(FIRST), vec![second.clone()]),
    ] {
        let seen = hold_over_two_paths(lost).await;
        let mut installed = Vec::new();
        for (step, (hops, woken)) in seen.iter().enumerate() {
            if *woken {
                installed.clone_from(hops);
            }
            assert_eq!(&installed, hops, "lost {lost:?}, step {step}");
        }
        assert_eq!(installed, at_the_end, "lost {lost:?}");
    }
}
