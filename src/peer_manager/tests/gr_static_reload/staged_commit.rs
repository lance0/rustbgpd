use super::*;

pub(super) async fn stage(mgr: &mut PeerManager, policy: PolicyChain) -> Vec<ResolvedPeerPolicy> {
    mgr.config_snapshot_staged = true;
    let (reply, applied) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: vec![ResolvedPeerPolicy {
                address: SOURCE,
                interface: None,
                vrf: None,
                import_policy: Some(policy),
                export_policy: None,
            }],
            dynamic_ranges: Vec::new(),
            reply,
        }),
    )
    .await;
    applied.await.unwrap().unwrap()
}

pub(super) async fn commit(
    mgr: &mut PeerManager,
) -> Result<(), rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode> {
    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }))
        .await;
    committed.await.unwrap()
}

#[tokio::test]
async fn staged_policy_waits_for_durable_commit_before_withdrawing_retention() {
    let mut fixture = retained_source().await;
    stage(&mut fixture.mgr, deny_policy_chain()).await;
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    commit(&mut fixture.mgr).await.unwrap();
    fixture.observer.await_withdrawn(prefix()).await;
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}
