//! Both honor commands install the combined import, but each retries only
//! its own change. An intermediate snapshot is not the supplier's policy.
use super::*;

// (honor_graceful_shutdown, honor_blackhole)
type Settings = (bool, bool);
const OFF: Settings = (false, false);
const BOTH: Settings = (true, true);
const BLACKHOLE: Settings = (false, true);
const GRACEFUL: Settings = (true, false);

#[tokio::test]
async fn blackhole_reverted_while_live_then_graceful_after_retirement() {
    Box::pin(exercise(&[BLACKHOLE, BOTH, GRACEFUL], OFF, false)).await;
}

#[tokio::test]
async fn graceful_reverted_while_live_then_blackhole_after_retirement() {
    Box::pin(exercise(&[GRACEFUL, BOTH, BLACKHOLE], OFF, false)).await;
}

#[tokio::test]
async fn reverting_both_at_once_keeps_the_original_deadline() {
    Box::pin(exercise(&[BOTH], OFF, false)).await;
}

#[tokio::test]
async fn reverting_only_one_still_withdraws() {
    for remaining in [GRACEFUL, BLACKHOLE] {
        Box::pin(exercise(&[BOTH], remaining, false)).await;
    }
}

#[tokio::test]
async fn another_groups_policy_edit_neither_consumes_nor_creates_a_retry() {
    Box::pin(exercise(&[BLACKHOLE, BOTH, GRACEFUL], OFF, true)).await;
    Box::pin(exercise(&[BOTH], BLACKHOLE, true)).await;
}

#[tokio::test]
async fn enabling_both_after_retirement_waits_for_one_confirmed_end() {
    let (mut mgr, real, rib) = manager_with_rib();
    let mut runtime = Box::pin(configure_supplier(&mut mgr, false)).await;
    let peer = keep(&mut mgr, MEMBER, 1).await;
    let through = mgr.retained_dynamic[&key(MEMBER)].last_session.unwrap();
    let mut held = hold_rib(&mut mgr);
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let mut desired = runtime.clone();
    desired.global.honor_graceful_shutdown = true;
    desired.global.honor_blackhole = true;
    let mut redrive = HonorRedrive::default();
    let mut reload = Box::pin(sighup(&tx, &internal, &mut runtime, &desired, &mut redrive));
    let mut confirmed = false;
    loop {
        tokio::select! {
            completion = &mut reload => {
                assert!(confirmed, "reload completed before the RIB reply");
                assert!(matches!(completion, SighupCompletion::Complete), "{completion:?}");
                break;
            }
            update = held.recv() => {
                let update = update.unwrap();
                // The manager must not need a background sweep between commands.
                if matches!(update, RibUpdate::QueryPeerRetentions { .. }) {
                    continue;
                }
                if let RibUpdate::EndRetainedThrough {
                    peer: target,
                    through: bound,
                    before_redial: None,
                    reply,
                } = update {
                    assert!(!confirmed, "second honor step repeated the withdrawal");
                    assert_eq!((target, bound), (peer, through));
                    let (respond, answer) = oneshot::channel();
                    real.send(RibUpdate::EndRetainedThrough {
                        peer,
                        through,
                        before_redial: None,
                        reply: respond,
                    }).await.unwrap();
                    let result = answer.await.unwrap();
                    assert_eq!(result, rustbgpd_rib::RetainedEnd::Ended { routes: 1 });
                    assert!(futures::poll!(&mut reload).is_pending());
                    reply.send(result).unwrap();
                    confirmed = true;
                } else {
                    real.send(update).await.unwrap();
                }
            }
        }
    }
    assert_eq!(loc_rib_count(&real).await, 0);
    actor.abort();
    rib.abort();
}

async fn exercise(live: &[Settings], final_settings: Settings, edit_other: bool) {
    let (mut mgr, real, rib) = manager_with_rib();
    let mut runtime = Box::pin(configure_supplier(&mut mgr, false)).await;
    let roster = mgr.import_roster();
    let (relay, mut ends) = relay_ends(&mut mgr, false);
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let mut redrive = HonorRedrive::default();
    let (client, peer, through) = original_supplier(&tx, &real, &roster).await;
    let mut desired = runtime.clone();
    for &(graceful, blackhole) in live {
        desired.global.honor_graceful_shutdown = graceful;
        desired.global.honor_blackhole = blackhole;
        let result = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
        let SighupCompletion::KnownPartial { failures } = result else {
            panic!("expected a refused import: {result:?}");
        };
        assert!(failures.iter().all(|failure| {
            failure.target == key(MEMBER).to_string()
                && failure.error.to_string().contains("Route Refresh")
        }));
    }
    assert!(redrive.graceful_shutdown && redrive.blackhole);
    drop(client);
    let (_, before) = until_retention(&real, peer, |n, r| {
        n == 1 && r.stale_routes == 1 && roster.load().peers().is_empty()
    })
    .await;
    assert!(before.next_deadline.is_some());
    if edit_other {
        desired.peer_groups =
            load_test_config(&CONFIG.replace("[\"unrelated\"]", "[\"block\"]")).peer_groups;
        let edit = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
        assert!(matches!(edit, SighupCompletion::Complete), "{edit:?}");
        assert!(redrive.graceful_shutdown && redrive.blackhole);
        assert_eq!(
            retention(&real, peer).await.next_deadline,
            before.next_deadline
        );
    }
    assert!(ends.is_empty());
    (
        desired.global.honor_graceful_shutdown,
        desired.global.honor_blackhole,
    ) = final_settings;
    let retry = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
    assert!(matches!(retry, SighupCompletion::Complete), "{retry:?}");
    assert_eq!(redrive, HonorRedrive::default());
    let after = retention(&real, peer).await;
    assert_eq!(after.stale_routes, usize::from(final_settings == OFF));
    assert_eq!(loc_rib_count(&real).await, after.stale_routes);
    if final_settings == OFF {
        assert_eq!(after.next_deadline, before.next_deadline);
    } else {
        assert_eq!(ends.try_recv(), Ok((peer, through)));
    }
    assert!(ends.is_empty());
    actor.abort();
    relay.abort();
    rib.abort();
}
