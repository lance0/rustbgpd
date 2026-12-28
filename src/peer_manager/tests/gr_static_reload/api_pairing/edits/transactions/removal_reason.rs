//! Read the reason on the established connection, not the command queue.
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::peer_manager::tests::collision::expect_cease;

async fn plain_client() -> (Retained, TcpStream) {
    let config = static_config(90);
    let cfg = PeerManager::peer_manager_config_from_resolved(
        config.resolve_neighbor(&config.neighbors[0]).unwrap(),
        false,
    );
    let (mgr, rib, task) = manager_with_rib_for(config);
    let mut open = dual_stack_open();
    open.capabilities
        .retain(|cap| !matches!(cap, Capability::GracefulRestart { .. }));
    Box::pin(established_source_on(mgr, rib, task, cfg, open)).await
}

#[tokio::test]
async fn reload_removal_sends_peer_deconfigured() {
    let (mut f, mut socket) = Box::pin(plain_client()).await;
    let next = load_test_config(BASE);
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
    let outcome = Box::pin(f.mgr.apply_reload_generation(
        next,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    expect_cease(&mut socket, &mut BytesMut::new(), 3, &[]).await;
    f.observer.await_withdrawn(prefix()).await;
    f.rib_task.abort();
}

async fn mutate_neighbor(
    mgr: &mut PeerManager,
    mutation: OwnedNeighborMutation,
) -> OwnedNeighborMutationOutcome {
    let (reply, result) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::OwnedNeighborMutation { mutation, reply }),
    )
    .await;
    result.await.unwrap()
}

#[tokio::test]
async fn rpc_delete_hard_resets_with_peer_deconfigured() {
    let (mut f, mut socket) = Box::pin(client(&static_config(90))).await;
    let result = mutate_neighbor(&mut f.mgr, OwnedNeighborMutation::Delete(key(SOURCE))).await;
    assert!(
        matches!(result, OwnedNeighborMutationOutcome::Success),
        "{result:?}"
    );
    expect_cease(&mut socket, &mut BytesMut::new(), 9, &[6, 3]).await;
    f.observer.await_withdrawn(prefix()).await;
    await_loc_rib_count(&f.rib_tx, 0).await;
    f.rib_task.abort();
}

#[tokio::test]
async fn disable_keeps_administrative_shutdown_and_communication() {
    let (mut f, mut socket) = Box::pin(plain_client()).await;
    let text = rustbgpd_wire::notification::encode_shutdown_communication("maint");
    f.mgr.disable_peer(key(SOURCE), Some(text)).await.unwrap();
    expect_cease(&mut socket, &mut BytesMut::new(), 2, b"\x05maint").await;
    f.rib_task.abort();
}

#[tokio::test]
async fn rebuild_sends_other_configuration_change_and_retains_routes() {
    let (f, mut socket) = Box::pin(client(&static_config(90))).await;
    let mut daemon = run(f);
    daemon.commit(&static_config(45)).await;
    expect_cease(&mut socket, &mut BytesMut::new(), 6, &[]).await;
    assert_eq!(
        await_retention(&daemon.rib_tx, daemon.source_peer, 1)
            .await
            .stale_routes,
        1
    );
    daemon.stop();
}

#[tokio::test]
async fn range_delete_and_rejected_member_delete_do_not_stop_the_member() {
    let (mut f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let result = mutate_neighbor(&mut f.mgr, OwnedNeighborMutation::Delete(key(SOURCE))).await;
    assert!(
        matches!(
            result,
            OwnedNeighborMutationOutcome::RejectedNoEffect(OwnedNeighborMutationError::Peer(
                PeerLifecycleError::Precondition(_)
            ))
        ),
        "{result:?}"
    );
    let delete = OwnedNeighborMutation::DynamicDelete {
        prefix: "127.0.0.0/24".into(),
    };
    let result = mutate_neighbor(&mut f.mgr, delete).await;
    assert!(
        matches!(result, OwnedNeighborMutationOutcome::Success),
        "{result:?}"
    );
    // The same socket can still advertise. Its first Cease is the later disable.
    send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
    await_loc_rib_count(&f.rib_tx, 1).await;
    f.mgr.disable_peer(key(SOURCE), None).await.unwrap();
    expect_cease(&mut socket, &mut BytesMut::new(), 9, &[6, 2]).await;
    f.rib_task.abort();
}
