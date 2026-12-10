use super::*;

#[tokio::test]
async fn staged_policy_waits_for_durable_commit_before_withdrawing_retention() {
    let mut fixture = retained_source().await;
    fixture.mgr.config_snapshot_staged = true;
    let (reply, applied) = oneshot::channel();
    let _ = Box::pin(
        fixture
            .mgr
            .dispatch_command(PeerManagerCommand::ApplyPolicyImpactSnapshot {
                static_targets: vec![ResolvedPeerPolicy {
                    address: SOURCE,
                    interface: None,
                    import_policy: Some(deny_policy_chain()),
                    export_policy: None,
                }],
                dynamic_ranges: Vec::new(),
                reply,
            }),
    )
    .await;
    applied.await.unwrap().unwrap();
    assert_retention_and_advertisement_unchanged(&mut fixture).await;

    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(
        fixture
            .mgr
            .dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }),
    )
    .await;
    committed.await.unwrap().unwrap();
    fixture.observer.await_withdrawn(prefix()).await;
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}
