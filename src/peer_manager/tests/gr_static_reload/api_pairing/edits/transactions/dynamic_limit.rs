use super::*;

fn limit_config(bound: u32) -> Config {
    let mut config = range_config("permit-all");
    config.peer_groups.get_mut("edge").unwrap().max_prefixes = Some(bound);
    config
}

#[tokio::test]
async fn refused_dynamic_limit_keeps_the_original_session() {
    let prior = limit_config(4);
    let (f, mut socket) = Box::pin(range_client(prior.clone())).await;
    let mut daemon = run(f);
    let failed = daemon.apply(&limit_config(1), "", async { false }).await;
    assert!(
        format!("{failed:?}").contains("refused by the test"),
        "{failed:?}"
    );
    assert_eq!(
        daemon.plan(&prior).await.status,
        RuntimeConfigTransactionStatus::Noop
    );
    for octet in [1, 2] {
        send_bgp_message(&mut socket, &peer_update([10, octet, 0, 0], None)).await;
    }
    await_loc_rib_count(&daemon.rib_tx, 2).await;
    let info = daemon.info().await;
    assert_eq!(info.state, SessionState::Established);
    assert_eq!(info.max_prefixes, Some(4));
    daemon.stop();
}

/// A missing range member cannot take a disable. Its first stop after it
/// returns must still be judged against the restored limit.
#[tokio::test]
async fn a_refused_disable_does_not_block_restart_on_abort() {
    let (f, socket) = Box::pin(range_client(limit_config(4))).await;
    let mut daemon = run(f);
    daemon
        .apply(&limit_config(1), "undo", async { true })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (reply, done) = oneshot::channel();
            daemon
                .peers
                .send(PeerManagerCommand::GetPeerState {
                    peer: key(SOURCE),
                    reply,
                })
                .await
                .unwrap();
            if done.await.unwrap().is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the old member left");
    let error = disable_timeout::disable(&daemon.peers).await.unwrap_err();
    assert!(matches!(error, PeerLifecycleError::NotFound(peer) if peer == key(SOURCE)));

    let mut member = Box::pin(range_members::reconnect(&daemon, socket)).await;
    for octet in [1, 2] {
        assert!(member.send(&peer_update([10, octet, 0, 0], None)).await);
    }
    assert_eq!(
        static_limit::latched(&daemon.peers).await.max_prefixes,
        Some(1)
    );
    let text = Box::pin(daemon.abort("undo")).await.unwrap().human_text;
    assert!(text.contains("re-enabled"), "{text}");
    let mut restored = super::super::walk::Client::connect(&daemon.peers)
        .await
        .expect("the range admits the member again");
    for octet in [1, 2] {
        assert!(restored.send(&peer_update([10, octet, 0, 0], None)).await);
    }
    await_loc_rib_count(&daemon.rib_tx, 2).await;
    assert_eq!(daemon.info().await.max_prefixes, Some(4));
    daemon.stop();
}

#[tokio::test]
async fn expired_dynamic_limit_after_reconnect() {
    let prior = limit_config(4);
    let (f, socket) = Box::pin(range_client(prior.clone())).await;
    let mut daemon = run(f);
    let reply = daemon
        .apply_for(&limit_config(1), "undo", 3, async { true })
        .await
        .unwrap();
    assert_eq!(
        reply.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    let mut new = Box::pin(range_members::reconnect(&daemon, socket)).await;
    for octet in [1, 2] {
        assert!(new.send(&peer_update([10, octet, 0, 0], None)).await);
    }
    assert_eq!(
        static_limit::latched(&daemon.peers).await.max_prefixes,
        Some(1)
    );
    static_limit::expire(&mut daemon).await;
    assert_eq!(
        daemon.plan(&prior).await.status,
        RuntimeConfigTransactionStatus::Noop
    );
    let (reply, done) = oneshot::channel();
    daemon
        .peers
        .send(PeerManagerCommand::GetPeerState {
            peer: key(SOURCE),
            reply,
        })
        .await
        .unwrap();
    if let Some(info) = done.await.unwrap() {
        assert!(
            info.enabled,
            "{:?}, bound={:?}",
            info.admin_down_reason, info.max_prefixes
        );
    }
    let mut restored = super::super::walk::Client::connect(&daemon.peers)
        .await
        .unwrap();
    for octet in [1, 2] {
        assert!(restored.send(&peer_update([10, octet, 0, 0], None)).await);
    }
    await_loc_rib_count(&daemon.rib_tx, 2).await;
    assert_eq!(daemon.info().await.max_prefixes, Some(4));
    daemon.stop();
}

/// The trial changes only the restart timer. The stopped member follows the
/// timer of the range it returns to.
#[tokio::test]
async fn aborted_dynamic_restart_timer() {
    for (old, new) in [(None, Some(600)), (Some(600), None)] {
        let [prior, next] = [old, new].map(|seconds| {
            let mut config = limit_config(1);
            let group = config.peer_groups.get_mut("edge").unwrap();
            group.max_prefix_restart_seconds = seconds.and_then(std::num::NonZeroU32::new);
            group.hold_time = Some(if seconds == old { 90 } else { 45 });
            config
        });
        let (f, socket) = Box::pin(range_client(prior)).await;
        let mut daemon = run(f);
        daemon.apply(&next, "undo", async { true }).await.unwrap();
        let mut client = Box::pin(range_members::reconnect(&daemon, socket)).await;
        for octet in [1, 2] {
            assert!(client.send(&peer_update([10, octet, 0, 0], None)).await);
        }
        static_limit::latched(&daemon.peers).await;
        let text = Box::pin(daemon.abort("undo")).await.unwrap().human_text;
        let info = daemon.info().await;
        assert!(!info.enabled && text.contains("remains disabled"), "{text}");
        assert_eq!(
            text.contains("timed restart still scheduled"),
            old.is_some(),
            "{text}"
        );
        assert_eq!(info.max_prefix_restart_seconds, old);
        assert_eq!(
            info.max_prefix_restart_remaining_millis.is_some(),
            old.is_some()
        );
        daemon.stop();
    }
}
