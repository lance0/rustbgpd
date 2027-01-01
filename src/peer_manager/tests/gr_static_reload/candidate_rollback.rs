//! Hold a sibling's refresh while the real TCP source advertises under the
//! candidate chain. The first generation installed deny-all successfully;
//! nothing learned under the second may survive its rollback as stale.
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::{CompensatedGeneration, ReloadGenerationOutcome};
use rustbgpd_transport::PeerCommandError;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Policy,
    HotUpdate,
    BeforeRestoredReplay,
}

fn sibling(
    mgr: &mut PeerManager,
    prior: Option<PolicyChain>,
    failure: Failure,
) -> mpsc::UnboundedReceiver<
    oneshot::Sender<Result<rustbgpd_transport::RefreshAnswer, PeerCommandError>>,
> {
    let (tx, mut rx) = mpsc::channel(8);
    let (gate, held) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut first = true;
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(REFUSING, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    if first || failure == Failure::BeforeRestoredReplay {
                        gate.send(reply).unwrap();
                    } else {
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    }
                    first = false;
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(mgr, REFUSING, PeerHandle::from_parts(tx, task), false);
    mgr.peers.get_mut(&key(REFUSING)).unwrap().import_policy = prior;
    held
}

async fn reload(mgr: &mut PeerManager, candidate: Config) -> ReloadGenerationOutcome {
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    Box::pin(mgr.apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default()))
        .await
}

async fn read_refresh(source: &mut TcpStream, buf: &mut BytesMut) {
    while !matches!(
        read_bgp_message(source, buf).await,
        Message::RouteRefresh(_)
    ) {}
}

fn generations() -> (Config, Config, Config) {
    let mut prior = load_test_config(GROUP_RELOAD_TOML);
    prior.policy.definitions.insert(
        "allow".into(),
        toml::from_str("default_action='permit'").unwrap(),
    );
    prior
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .import_policy_chain = vec!["deny-all".into()];
    let mut initial = prior.clone();
    initial
        .neighbors
        .all_mut()
        .next()
        .unwrap()
        .import_policy_chain = vec!["allow".into()];
    let mut candidate = prior.clone();
    candidate
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .import_policy_chain = vec!["allow".into()];
    candidate
        .neighbors
        .all_mut()
        .find(|n| n.address == REFUSING.to_string())
        .unwrap()
        .max_prefixes = Some(1000);
    (initial, prior, candidate)
}

async fn rollback(llgr: bool, failure: Failure) {
    let (initial, prior, candidate) = generations();
    let mut config = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    config.llgr_stale_time = if llgr { 300 } else { 0 };
    let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial);
    mgr.add_peer(config).await.unwrap();
    let old = PeerManager::peer_manager_config_from_resolved(
        prior.resolve_neighbor(&prior.neighbors[0]).unwrap(),
        false,
    )
    .import_policy;
    let mut held = sibling(&mut mgr, old.clone(), failure);
    let first = reload(&mut mgr, prior).await;
    assert!(
        matches!(first, ReloadGenerationOutcome::Applied(_)),
        "{first:?}"
    );
    assert_eq!(mgr.peers[&key(SOURCE)].import_policy, old);

    let mut observer = Observer {
        updates: register_observer_with(&rib_tx, vec![(Afi::Ipv4, Safi::Unicast)]).await,
        routes: BTreeSet::new(),
        withdrawn: BTreeSet::new(),
    };
    let mut open = if llgr {
        graceful_open_llgr(SOURCE_ASN)
    } else {
        graceful_open(SOURCE_ASN)
    };
    open.capabilities.push(Capability::RouteRefresh);
    let (mut source, _) = establish_source_with(&mut mgr, open).await;
    let source_peer = mgr.rib_peer_of(&key(SOURCE));
    send_bgp_message(&mut source, &restart_reconnect::end_of_rib()).await;
    mgr.inject_hot_update_refusals.insert(key(REFUSING));
    let drive = async {
        let mut reply = held.recv().await.unwrap();
        let mut buf = BytesMut::new();
        read_refresh(&mut source, &mut buf).await;
        send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
        observer.await_advertised(prefix()).await;
        if failure == Failure::BeforeRestoredReplay {
            reply
                .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
                .unwrap();
            reply = held.recv().await.unwrap();
            read_refresh(&mut source, &mut buf).await;
        }
        drop(source);
        if failure != Failure::BeforeRestoredReplay {
            await_retention(&rib_tx, source_peer, 1).await;
        }
        reply
            .send(if failure == Failure::Policy {
                Err(PeerCommandError::RouteRefreshUnsupported)
            } else {
                Ok(rustbgpd_transport::RefreshAnswer::Requested)
            })
            .unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(reload(&mut mgr, candidate), drive)
    })
    .await
    .unwrap();
    let reason = if failure == Failure::Policy {
        "policy snapshot"
    } else {
        "hot update"
    };
    assert!(
        matches!(result, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error: ref why, .. }) if why.contains(reason)),
        "{result:?}"
    );
    assert_eq!(mgr.peers[&key(SOURCE)].import_policy, old);
    observer.await_withdrawn(prefix()).await;
    assert_eq!(peer_retention(&rib_tx, source_peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    assert_eq!(advertised_count(&rib_tx, observer_peer()).await, 0);
    rib_task.abort();
}

#[tokio::test]
async fn policy_failure_proves_teardown_after_purging_candidate_routes() {
    for llgr in [false, true] {
        Box::pin(rollback(llgr, Failure::Policy)).await;
    }
}

#[tokio::test]
async fn hot_update_failure_purges_candidate_routes() {
    for llgr in [false, true] {
        Box::pin(rollback(llgr, Failure::HotUpdate)).await;
    }
}

#[tokio::test]
async fn disconnect_after_restore_request_cannot_retain_candidate_routes() {
    for llgr in [false, true] {
        Box::pin(rollback(llgr, Failure::BeforeRestoredReplay)).await;
    }
}
