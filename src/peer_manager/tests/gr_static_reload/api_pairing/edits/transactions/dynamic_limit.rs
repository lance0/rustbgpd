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
